"""VLD-F05 (KOV-1076): Independent Oracle Adapter Registry, Version Lock & Pure-Python RFC 8259 Reference."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vld.comparator import Observation
from vld.worker import IsolatedWorkerClient


class RFC8259ParseError(ValueError):
    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category


class _RFC8259Parser:
    """Independent strict RFC 8259 JSON parser (zero dependency on Python's stdlib json)."""

    def __init__(
        self,
        text: str,
        *,
        max_depth: int = 128,
        reject_duplicate_keys: bool = False,
    ) -> None:
        self.text = text
        self.n = len(text)
        self.pos = 0
        self.max_depth = max_depth
        self.reject_duplicate_keys = reject_duplicate_keys
        self.duplicate_keys_seen = False
        self.numeric_lexemes: list[str] = []

    def parse(self) -> Any:
        self._skip_ws()
        if self.pos >= self.n:
            raise RFC8259ParseError("empty_input", "empty JSON input")
        val = self._parse_value(0)
        self._skip_ws()
        if self.pos != self.n:
            raise RFC8259ParseError("trailing_garbage", f"unexpected trailing char at {self.pos}")
        return val

    def _skip_ws(self) -> None:
        while self.pos < self.n and self.text[self.pos] in (" ", "\t", "\n", "\r"):
            self.pos += 1

    def _parse_value(self, depth: int) -> Any:
        if depth > self.max_depth:
            raise RFC8259ParseError("depth_limit", f"nesting depth exceeded {self.max_depth}")
        self._skip_ws()
        if self.pos >= self.n:
            raise RFC8259ParseError("truncated_input", "unexpected EOF")
        ch = self.text[self.pos]
        if ch == "{":
            return self._parse_object(depth + 1)
        if ch == "[":
            return self._parse_array(depth + 1)
        if ch == '"':
            return self._parse_string()
        if ch == "t":
            return self._parse_literal("true", True)
        if ch == "f":
            return self._parse_literal("false", False)
        if ch == "n":
            return self._parse_literal("null", None)
        if ch == "-" or ("0" <= ch <= "9"):
            return self._parse_number()
        raise RFC8259ParseError("syntax_error", f"unexpected char {ch!r} at {self.pos}")

    def _parse_literal(self, lit: str, value: Any) -> Any:
        if self.text.startswith(lit, self.pos):
            self.pos += len(lit)
            return value
        raise RFC8259ParseError("syntax_error", f"expected {lit!r} at {self.pos}")

    def _parse_object(self, depth: int) -> dict[str, Any]:
        self.pos += 1  # '{'
        self._skip_ws()
        obj: dict[str, Any] = {}
        if self.pos < self.n and self.text[self.pos] == "}":
            self.pos += 1
            return obj
        while True:
            self._skip_ws()
            if self.pos >= self.n or self.text[self.pos] != '"':
                raise RFC8259ParseError("syntax_error", f"expected object key at {self.pos}")
            key = self._parse_string()
            self._skip_ws()
            if self.pos >= self.n or self.text[self.pos] != ":":
                raise RFC8259ParseError("syntax_error", f"expected ':' at {self.pos}")
            self.pos += 1
            val = self._parse_value(depth)
            if key in obj:
                self.duplicate_keys_seen = True
                if self.reject_duplicate_keys:
                    raise RFC8259ParseError("duplicate_key", f"duplicate object key {key!r}")
            obj[key] = val
            self._skip_ws()
            if self.pos >= self.n:
                raise RFC8259ParseError("truncated_input", "unterminated object")
            ch = self.text[self.pos]
            if ch == "}":
                self.pos += 1
                return obj
            if ch == ",":
                self.pos += 1
                continue
            raise RFC8259ParseError("syntax_error", f"expected ',' or '}}' at {self.pos}")

    def _parse_array(self, depth: int) -> list[Any]:
        self.pos += 1  # '['
        self._skip_ws()
        arr: list[Any] = []
        if self.pos < self.n and self.text[self.pos] == "]":
            self.pos += 1
            return arr
        while True:
            arr.append(self._parse_value(depth))
            self._skip_ws()
            if self.pos >= self.n:
                raise RFC8259ParseError("truncated_input", "unterminated array")
            ch = self.text[self.pos]
            if ch == "]":
                self.pos += 1
                return arr
            if ch == ",":
                self.pos += 1
                continue
            raise RFC8259ParseError("syntax_error", f"expected ',' or ']' at {self.pos}")

    def _parse_string(self) -> str:
        self.pos += 1  # opening '"'
        out: list[str] = []
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch == '"':
                self.pos += 1
                return "".join(out)
            if ord(ch) < 0x20:
                raise RFC8259ParseError("unescaped_control", f"unescaped control U+{ord(ch):04X}")
            if ch == "\\":
                self.pos += 1
                if self.pos >= self.n:
                    raise RFC8259ParseError("truncated_input", "unterminated escape")
                esc = self.text[self.pos]
                self.pos += 1
                simple = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
                if esc in simple:
                    out.append(simple[esc])
                elif esc == "u":
                    code = self._read_hex4()
                    if 0xD800 <= code <= 0xDBFF:
                        if not self.text.startswith("\\u", self.pos):
                            raise RFC8259ParseError("lone_surrogate", "unpaired high surrogate")
                        self.pos += 2
                        low = self._read_hex4()
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise RFC8259ParseError("lone_surrogate", "invalid low surrogate")
                        cp = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                        out.append(chr(cp))
                    elif 0xDC00 <= code <= 0xDFFF:
                        raise RFC8259ParseError("lone_surrogate", "unpaired low surrogate")
                    else:
                        out.append(chr(code))
                else:
                    raise RFC8259ParseError("invalid_escape", f"invalid escape \\{esc}")
            else:
                out.append(ch)
                self.pos += 1
        raise RFC8259ParseError("truncated_input", "unterminated string")

    def _read_hex4(self) -> int:
        if self.pos + 4 > self.n:
            raise RFC8259ParseError("truncated_input", "truncated \\uXXXX escape")
        h = self.text[self.pos : self.pos + 4]
        if not all(c in "0123456789abcdefABCDEF" for c in h):
            raise RFC8259ParseError("invalid_escape", f"invalid hex escape {h!r}")
        self.pos += 4
        return int(h, 16)

    def _parse_number(self) -> int | float:
        start = self.pos
        if self.text[self.pos] == "-":
            self.pos += 1
            if self.pos >= self.n or not ("0" <= self.text[self.pos] <= "9"):
                raise RFC8259ParseError("invalid_number", "expected digit after '-'")
        if self.text[self.pos] == "0":
            self.pos += 1
            if self.pos < self.n and ("0" <= self.text[self.pos] <= "9"):
                raise RFC8259ParseError("leading_zero", "leading zero forbidden in RFC 8259")
        else:
            while self.pos < self.n and ("0" <= self.text[self.pos] <= "9"):
                self.pos += 1
        is_float = False
        if self.pos < self.n and self.text[self.pos] == ".":
            is_float = True
            self.pos += 1
            if self.pos >= self.n or not ("0" <= self.text[self.pos] <= "9"):
                raise RFC8259ParseError("invalid_number", "expected digit after '.'")
            while self.pos < self.n and ("0" <= self.text[self.pos] <= "9"):
                self.pos += 1
        if self.pos < self.n and self.text[self.pos] in ("e", "E"):
            is_float = True
            self.pos += 1
            if self.pos < self.n and self.text[self.pos] in ("+", "-"):
                self.pos += 1
            if self.pos >= self.n or not ("0" <= self.text[self.pos] <= "9"):
                raise RFC8259ParseError("invalid_number", "expected digit in exponent")
            while self.pos < self.n and ("0" <= self.text[self.pos] <= "9"):
                self.pos += 1
        lexeme = self.text[start : self.pos]
        self.numeric_lexemes.append(lexeme)
        if not is_float:
            return int(lexeme, 10)
        return float(lexeme)


def eval_pure_rfc8259(
    raw_bytes: bytes,
    *,
    reject_duplicate_keys: bool = False,
) -> Observation:
    """Evaluate raw JSON bytes using the independent pure-Python RFC 8259 reference parser."""
    oracle_id = "pure-python-rfc8259-strict" if reject_duplicate_keys else "pure-python-rfc8259"
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        return Observation(
            oracle_id=oracle_id,
            outcome="reject",
            error_category="invalid_utf8",
            detail=str(exc),
        )
    parser = _RFC8259Parser(text, reject_duplicate_keys=reject_duplicate_keys)
    try:
        val = parser.parse()
    except RFC8259ParseError as exc:
        return Observation(
            oracle_id=oracle_id,
            outcome="reject",
            error_category=exc.category,
            detail=str(exc),
        )
    return Observation(
        oracle_id=oracle_id,
        outcome="ok",
        value=val,
        duplicate_keys_seen=parser.duplicate_keys_seen,
        numeric_lexemes=tuple(parser.numeric_lexemes),
    )


@dataclass(frozen=True)
class OracleDescriptor:
    oracle_id: str
    language: str
    version: str
    license: str
    underlying_impl: str
    source_sha256: str
    command: tuple[str, ...] | None = None


class OracleRegistry:
    """Registry of locked, independent oracles with shared-implementation detection."""

    def __init__(self) -> None:
        self._oracles: dict[str, OracleDescriptor] = {}

    def register(self, desc: OracleDescriptor) -> None:
        self._oracles[desc.oracle_id] = desc

    def has(self, oracle_id: str) -> bool:
        return oracle_id in self._oracles

    def get(self, oracle_id: str) -> OracleDescriptor:
        if oracle_id not in self._oracles:
            raise KeyError(f"unknown oracle_id: {oracle_id}")
        return self._oracles[oracle_id]

    def list_oracles(self) -> list[OracleDescriptor]:
        return list(self._oracles.values())

    def detect_shared_implementations(self, oracle_ids: list[str]) -> list[tuple[str, str, str]]:
        """Warn when two selected oracles share the same underlying implementation."""
        conflicts: list[tuple[str, str, str]] = []
        seen: dict[str, str] = {}
        for oid in oracle_ids:
            impl = self.get(oid).underlying_impl
            if impl in seen:
                conflicts.append((seen[impl], oid, impl))
            else:
                seen[impl] = oid
        return conflicts

    def lock_manifest(self) -> dict[str, Any]:
        return {
            "schema_version": "kova.vld.oracle_lock.v1",
            "oracles": {
                oid: {
                    "language": d.language,
                    "version": d.version,
                    "license": d.license,
                    "underlying_impl": d.underlying_impl,
                    "source_sha256": d.source_sha256,
                }
                for oid, d in sorted(self._oracles.items())
            },
        }


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def resolve_kova_binary(kova_binary: Path | None = None) -> Path | None:
    if kova_binary is not None:
        return kova_binary.resolve() if kova_binary.is_file() else None
    found = shutil.which("kova")
    if found:
        return Path(found)
    return None


def build_default_json_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_json_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_json_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_json_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)

    reg.register(
        OracleDescriptor(
            oracle_id="pure-python-rfc8259",
            language="python",
            version="1.0.0",
            license="Apache-2.0 OR MIT",
            underlying_impl="kova-validation-rfc8259-rd",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="python-stdlib-json",
            language="python",
            version=f"cpython-{sys.version_info.major}.{sys.version_info.minor}",
            license="PSF-2.0",
            underlying_impl="cpython-json-scanner",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    if node_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="node-v8-json",
                language="javascript",
                version="node-v8",
                license="MIT",
                underlying_impl="v8-json-parser",
                source_sha256=_file_sha256(node_worker),
                command=("node", str(node_worker)),
            )
        )
    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-std-json",
                language="kova",
                version="nightly",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-pure-std-json",
                source_sha256=_file_sha256(resolved_kova),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    return reg


def execute_json_worker(client: IsolatedWorkerClient, oracle_id: str, raw_bytes: bytes) -> Observation:
    """Run raw JSON bytes through a binary-framed worker and decode its Observation envelope."""
    res = client.execute(raw_bytes)
    if res.outcome in ("crash", "timeout", "infra_error"):
        return Observation(
            oracle_id=oracle_id,
            outcome=res.outcome,
            detail=res.error_detail,
        )
    if res.outcome == "reject":
        text = res.payload.decode("utf-8", errors="replace")
        cat, _, detail = text.partition(":")
        return Observation(
            oracle_id=oracle_id,
            outcome="reject",
            error_category=cat or "worker_reject",
            detail=detail or text,
        )
    try:
        envelope = json.loads(res.payload.decode("utf-8"))
    except Exception as exc:
        return Observation(
            oracle_id=oracle_id,
            outcome="infra_error",
            detail=f"invalid worker response envelope: {exc}",
        )
    if envelope.get("status") != "ok":
        return Observation(
            oracle_id=oracle_id,
            outcome="reject",
            error_category=str(envelope.get("error_category", "syntax_error")),
            detail=str(envelope.get("detail", "")),
        )
    return Observation(
        oracle_id=oracle_id,
        outcome="ok",
        value=envelope.get("value"),
        duplicate_keys_seen=bool(envelope.get("duplicate_keys_seen", False)),
        numeric_lexemes=tuple(envelope.get("numeric_lexemes", ())),
    )
