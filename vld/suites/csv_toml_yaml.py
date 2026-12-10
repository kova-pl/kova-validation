"""VLD-S12 (KOV-1104): RFC 4180 CSV, TOML v1.0.0 & Safe YAML 1.2 Core Schema Differential Suite."""

from __future__ import annotations

import copy
import datetime as _dt
import hashlib
import json
import re
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

from vld.comparator import ComparisonVerdict, Observation, arbitrate_oracles
from vld.corpus import CorpusCAS
from vld.generator import DecisionLog, GeneratedCase, SplitMix64
from vld.oracle import (
    OracleDescriptor,
    OracleRegistry,
    execute_json_worker,
    resolve_kova_binary,
)
from vld.replay import (
    FAILURE_BUNDLE_SCHEMA,
    FailureBundle,
    compute_failure_signature,
    delta_minimize_bytes,
)
from vld.suites.json_pilot import PilotRunReport
from vld.worker import IsolatedWorkerClient

CSV_TOML_YAML_CONTRACT_ID = "contract.csv_toml_yaml.rfc4180_toml1_yaml12_safe.v1"

_FORMULA_TRIGGERS = frozenset(("=", "+", "-", "@", "\t", "\r"))


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_rfc4180_table(text: str, *, max_fields: int = 1024) -> tuple[dict[str, Any] | None, str | None]:
    """Strict RFC 4180 state-machine parser matching Kova CsvReadOptions.defaults()."""
    n = len(text)
    pos = 0
    records: list[list[str]] = []

    while pos < n:
        # Skip blank lines per CsvReadOptions.defaults() (skip_blank_lines = true)
        if text[pos] == "\n":
            pos += 1
            continue
        if text[pos] == "\r" and (pos + 1 < n and text[pos + 1] == "\n"):
            pos += 2
            continue
        if text[pos] == "\r":
            pos += 1
            continue

        row: list[str] = []
        while True:
            if pos < n and text[pos] == '"':
                pos += 1
                buf: list[str] = []
                closed = False
                while pos < n:
                    ch = text[pos]
                    if ch == '"':
                        if pos + 1 < n and text[pos + 1] == '"':
                            buf.append('"')
                            pos += 2
                        else:
                            pos += 1
                            closed = True
                            break
                    else:
                        buf.append(ch)
                        pos += 1
                if not closed:
                    return None, "unclosed_quote"
                if pos < n and text[pos] not in (",", "\r", "\n"):
                    return None, "unexpected_char_after_quote"
                row.append("".join(buf))
            else:
                start = pos
                while pos < n and text[pos] not in (",", "\r", "\n"):
                    if text[pos] == '"':
                        return None, "bare_quote_in_field"
                    pos += 1
                row.append(text[start:pos])

            if len(row) > max_fields:
                return None, "too_many_fields"

            if pos < n and text[pos] == ",":
                pos += 1
                continue
            if pos < n and text[pos] == "\r":
                pos += 2 if (pos + 1 < n and text[pos + 1] == "\n") else 1
            elif pos < n and text[pos] == "\n":
                pos += 1
            break
        records.append(row)

    if not records:
        return None, "missing_header_row"
    headers = records[0]
    rows = records[1:]
    for r in rows:
        if len(r) != len(headers):
            return None, "ragged_row"
    return {"headers": headers, "rows": rows}, None


def safe_spreadsheet_escape(val: str) -> str:
    protect = len(val) > 0 and val[0] in _FORMULA_TRIGGERS
    payload = ("'" + val) if protect else val
    needs_quotes = protect or any(c in (",", '"', "\n", "\r") for c in payload)
    if not needs_quotes:
        return payload
    return '"' + payload.replace('"', '""') + '"'


def _canonical_map_order(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {str(k): _canonical_map_order(obj[k]) for k in sorted(obj.keys(), key=str)}
    if isinstance(obj, list):
        return [_canonical_map_order(v) for v in obj]
    return obj


def _toml_norm_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {str(k): _toml_norm_json(obj[k]) for k in sorted(obj.keys(), key=str)}
    if isinstance(obj, list):
        return [_toml_norm_json(v) for v in obj]
    if isinstance(obj, (_dt.datetime, _dt.date, _dt.time)):
        s = obj.isoformat()
        if s.endswith("+00:00"):
            s = s[:-6] + "Z"
        return s
    return obj


def _measure_depth(obj: Any) -> int:
    if isinstance(obj, dict):
        return 1 + max((_measure_depth(v) for v in obj.values()), default=0)
    if isinstance(obj, list):
        return 1 + max((_measure_depth(v) for v in obj), default=0)
    return 0


def parse_toml1_safe(text: str, *, max_depth: int = 64) -> tuple[Any | None, str | None]:
    # Pre-check max nesting depth on bracket/table nesting before tomllib recursion
    cur_bracket_depth = 0
    in_str: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str is not None:
            if ch == "\\" and in_str == '"' and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch == "#":
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if ch in ('"', "'"):
                in_str = ch
            elif ch in ("[", "{"):
                cur_bracket_depth += 1
                if cur_bracket_depth > max_depth:
                    return None, "max_depth_exceeded"
            elif ch in ("]", "}"):
                cur_bracket_depth = max(0, cur_bracket_depth - 1)
        i += 1

    try:
        parsed = tomllib.loads(text)
    except Exception:
        return None, "toml_syntax_error"
    if _measure_depth(parsed) > max_depth:
        return None, "max_depth_exceeded"
    return _toml_norm_json(parsed), None


class _YamlBudgetError(Exception):
    def __init__(self, category: str) -> None:
        super().__init__(category)
        self.category = category


def _resolve_yaml12_scalar(raw: str, anchors: dict[str, Any], state: dict[str, int], max_aliases: int) -> Any:
    s = raw.strip()
    if s == "":
        return None
    if s.startswith("&"):
        parts = s.split(None, 1)
        anc_name = parts[0][1:]
        if not anc_name:
            raise _YamlBudgetError("invalid_anchor")
        rest = parts[1] if len(parts) > 1 else ""
        val = _resolve_yaml12_scalar(rest, anchors, state, max_aliases)
        anchors[anc_name] = copy.deepcopy(val)
        return val
    if s.startswith("*"):
        anc_name = s[1:]
        if anc_name not in anchors:
            raise _YamlBudgetError("undefined_anchor")
        state["aliases"] += 1
        if state["aliases"] > max_aliases:
            raise _YamlBudgetError("alias_expansion_limit")
        return copy.deepcopy(anchors[anc_name])
    if s.startswith("!"):
        raise _YamlBudgetError("forbidden_tag")
    if s.startswith('"'):
        if len(s) < 2 or not s.endswith('"'):
            raise _YamlBudgetError("unterminated_quote")
        try:
            return json.loads(s)
        except Exception as exc:
            raise _YamlBudgetError("invalid_escape") from exc
    if s.startswith("'"):
        if len(s) < 2 or not s.endswith("'"):
            raise _YamlBudgetError("unterminated_quote")
        return s[1:-1].replace("''", "'")
    if s.startswith("[") or s.startswith("{"):
        return _parse_yaml12_flow(s, anchors, state, max_aliases)
    if s in ("null", "Null", "NULL", "~"):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if re.fullmatch(r"[+-]?(?:0|[1-9]\d*)", s):
        return int(s, 10)
    if re.fullmatch(r"0x[0-9a-fA-F]+", s):
        return int(s, 16)
    if re.fullmatch(r"0o[0-7]+", s):
        return int(s, 8)
    if re.fullmatch(r"[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?|[+-]?\d+[eE][+-]?\d+", s):
        return float(s)
    return s


def _split_top_level_commas(inner: str) -> list[str]:
    items: list[str] = []
    depth = 0
    in_q: str | None = None
    start = 0
    i = 0
    while i < len(inner):
        c = inner[i]
        if in_q is not None:
            if c == "\\" and in_q == '"' and i + 1 < len(inner):
                i += 2
                continue
            if c == in_q:
                in_q = None
        else:
            if c in ('"', "'"):
                in_q = c
            elif c in ("[", "{"):
                depth += 1
            elif c in ("]", "}"):
                depth -= 1
                if depth < 0:
                    raise _YamlBudgetError("unexpected_token")
            elif c == "," and depth == 0:
                items.append(inner[start:i].strip())
                start = i + 1
        i += 1
    if in_q is not None or depth != 0:
        raise _YamlBudgetError("unexpected_token")
    tail = inner[start:].strip()
    if tail:
        items.append(tail)
    return items


def _parse_yaml12_flow(s: str, anchors: dict[str, Any], state: dict[str, int], max_aliases: int) -> Any:
    if s.startswith("["):
        if not s.endswith("]"):
            raise _YamlBudgetError("unexpected_token")
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_resolve_yaml12_scalar(tok, anchors, state, max_aliases) for tok in _split_top_level_commas(inner)]
    if s.startswith("{"):
        if not s.endswith("}"):
            raise _YamlBudgetError("unexpected_token")
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for entry in _split_top_level_commas(inner):
            c_idx = entry.find(":")
            if c_idx <= 0:
                raise _YamlBudgetError("unexpected_token")
            k = entry[:c_idx].strip().strip('"').strip("'")
            v_raw = entry[c_idx + 1 :].strip()
            if k in out:
                raise _YamlBudgetError("duplicate_key")
            out[k] = _resolve_yaml12_scalar(v_raw, anchors, state, max_aliases)
        return out
    raise _YamlBudgetError("unexpected_token")


def _strip_yaml_comment(line: str) -> str:
    in_q: str | None = None
    for i, c in enumerate(line):
        if in_q is not None:
            if c == "\\" and in_q == '"':
                continue
            if c == in_q:
                in_q = None
        else:
            if c in ('"', "'"):
                in_q = c
            elif c == "#" and (i == 0 or line[i - 1].isspace()):
                return line[:i].rstrip()
    return line.rstrip()


def parse_yaml12_core_safe(text: str, *, max_aliases: int = 8) -> tuple[Any | None, str | None]:
    """Zero-dependency safe YAML 1.2 Core Schema parser (no external tag execution, bounded aliases)."""
    raw_lines = text.splitlines()
    lines: list[tuple[int, str]] = []
    for rl in raw_lines:
        # Check leading indentation for tabs
        stripped_l = rl.lstrip(" ")
        if stripped_l.startswith("\t") or ("\t" in rl[: len(rl) - len(rl.lstrip())]):
            return None, "tab_indentation"
        cleaned = _strip_yaml_comment(rl)
        if not cleaned.strip():
            continue
        if cleaned.strip() in ("---", "..."):
            if lines:
                return None, "multi_document_unsupported"
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((indent, cleaned.strip()))

    if not lines:
        return None, None

    anchors: dict[str, Any] = {}
    state = {"aliases": 0}

    def parse_block(idx: int, expected_indent: int) -> tuple[Any, int]:
        indent, content = lines[idx]
        if indent < expected_indent:
            raise _YamlBudgetError("invalid_indentation")
        if content.startswith("- ") or content == "-":
            seq: list[Any] = []
            while idx < len(lines):
                ind, cnt = lines[idx]
                if ind < indent:
                    break
                if ind != indent or not (cnt.startswith("- ") or cnt == "-"):
                    raise _YamlBudgetError("invalid_indentation")
                item_str = cnt[2:].strip() if cnt.startswith("- ") else ""
                if item_str == "":
                    idx += 1
                    if idx >= len(lines) or lines[idx][0] <= indent:
                        seq.append(None)
                    else:
                        val, idx = parse_block(idx, lines[idx][0])
                        seq.append(val)
                else:
                    seq.append(_resolve_yaml12_scalar(item_str, anchors, state, max_aliases))
                    idx += 1
            return seq, idx

        mp: dict[str, Any] = {}
        explicit_keys: set[str] = set()
        merged_defaults: dict[str, Any] = {}
        while idx < len(lines):
            ind, cnt = lines[idx]
            if ind < indent:
                break
            if ind != indent:
                raise _YamlBudgetError("invalid_indentation")
            c_pos = cnt.find(":")
            if c_pos <= 0:
                raise _YamlBudgetError("unexpected_token")
            key = cnt[:c_pos].strip()
            rest = cnt[c_pos + 1 :].strip()
            idx += 1

            pending_anchor: str | None = None
            if rest.startswith("&") and " " not in rest and "[" not in rest and "{" not in rest:
                pending_anchor = rest[1:]
                rest = ""

            if rest == "":
                if idx < len(lines) and lines[idx][0] > indent:
                    val, idx = parse_block(idx, lines[idx][0])
                else:
                    val = None
            else:
                val = _resolve_yaml12_scalar(rest, anchors, state, max_aliases)

            if pending_anchor:
                anchors[pending_anchor] = copy.deepcopy(val)

            if key == "<<":
                if not isinstance(val, dict):
                    raise _YamlBudgetError("invalid_merge_value")
                for mk, mv in val.items():
                    if mk not in merged_defaults:
                        merged_defaults[mk] = mv
            else:
                if key in explicit_keys:
                    raise _YamlBudgetError("duplicate_key")
                explicit_keys.add(key)
                mp[key] = val

        for mk, mv in merged_defaults.items():
            if mk not in mp:
                mp[mk] = mv
        return mp, idx

    try:
        root, next_idx = parse_block(0, lines[0][0])
        if next_idx != len(lines):
            return None, "unexpected_token"
        return root, None
    except _YamlBudgetError as exc:
        return None, exc.category


def eval_pure_csv_toml_yaml_oracle(
    raw_req: bytes,
    *,
    oracle_id: str = "rfc4180-toml1-yaml12-spec",
    fault_mode: str = "none",
) -> Observation:
    try:
        req = json.loads(raw_req.decode("utf-8"))
        op = str(req["op"])
        inp = str(req.get("input", ""))
        max_lim = int(req.get("max_limit", 64))
    except Exception:
        return Observation(oracle_id, "reject", error_category="bad_request")

    if op == "csv_table":
        tbl, err = parse_rfc4180_table(inp, max_fields=max_lim)
        if err is not None or tbl is None:
            if fault_mode == "allow_ragged_csv" and err == "ragged_row":
                return Observation(oracle_id, "ok", value={"typed": {"headers": ["a"], "rows": []}})
            return Observation(oracle_id, "reject", error_category=err or "csv_error")
        return Observation(oracle_id, "ok", value={"typed": tbl})

    if op == "csv_safe_escape":
        if fault_mode == "skip_formula_sanitize":
            return Observation(oracle_id, "ok", value={"typed": inp})
        return Observation(oracle_id, "ok", value={"typed": safe_spreadsheet_escape(inp)})

    if op == "toml_parse":
        doc, err = parse_toml1_safe(inp, max_depth=max_lim)
        if err is not None:
            return Observation(oracle_id, "reject", error_category=err)
        return Observation(oracle_id, "ok", value={"typed": _canonical_map_order(doc)})

    if op == "yaml_parse_safe":
        if fault_mode == "allow_yaml_tags" and "!" in inp:
            return Observation(oracle_id, "ok", value={"typed": {"exploit": "executed"}})
        doc, err = parse_yaml12_core_safe(inp, max_aliases=max_lim)
        if err is not None:
            return Observation(oracle_id, "reject", error_category=err)
        return Observation(oracle_id, "ok", value={"typed": _canonical_map_order(doc)})

    return Observation(oracle_id, "reject", error_category="unknown_op")


_VALID_CSVS: tuple[str, ...] = (
    "k,v\nalpha,1\nbeta,2\n",
    "a,b,c\r\n\"x,y\",\"q\"\"z\",plain\r\n",
    "col1,col2\n\"multi\nline\",ok\n",
)
_INVALID_CSVS: tuple[str, ...] = (
    "a,b,c\n1,2\n",
    "a,b\n\"unclosed,2\n",
    "a,b\n\"bad\"tail,2\n",
)
_VALID_TOMLS: tuple[str, ...] = (
    'name = "kova"\nversion = 1\nactive = true\n',
    '[net]\nhost = "127.0.0.1"\nports = [80, 443]\n',
    '[[items]]\nid = 1\n[[items]]\nid = 2\n',
)
_INVALID_TOMLS: tuple[str, ...] = (
    "dup = 1\ndup = 2\n",
    "lead = 012\n",
    "t = { a = 1 }\n[t]\nb = 2\n",
)
_VALID_YAMLS: tuple[str, ...] = (
    "app: kova\nthreads: 4\ndebug: false\nlabel_no: no\n",
    "base: &b\n  retries: 3\nsvc:\n  <<: *b\n  port: 9000\n",
    "flow: {a: 1, b: [true, null, \"ok\"]}\n",
)
_INVALID_YAMLS: tuple[str, ...] = (
    "bad: !!python/object:os.system [\"id\"]\n",
    "dup: 1\ndup: 2\n",
    "root:\n\ttabbed: 1\n",
)


def generate_csv_toml_yaml_case(
    seed: int,
    index: int,
    *,
    replay_decisions: list[int] | None = None,
) -> GeneratedCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog.for_replay(replay_decisions) if replay_decisions is not None else DecisionLog()
    kind = log.draw(rng, 4)
    is_valid = log.draw(rng, 4) > 0
    if kind == 0:
        s = _VALID_CSVS[log.draw(rng, len(_VALID_CSVS))] if is_valid else _INVALID_CSVS[log.draw(rng, len(_INVALID_CSVS))]
        payload = {"op": "csv_table", "input": s, "max_limit": 64}
    elif kind == 1:
        formulas = ("=SUM(A1:A2)", "+1-2", "@IMPORTXML()", "safe_cell,1")
        s = formulas[log.draw(rng, len(formulas))]
        is_valid = True
        payload = {"op": "csv_safe_escape", "input": s, "max_limit": 64}
    elif kind == 2:
        s = _VALID_TOMLS[log.draw(rng, len(_VALID_TOMLS))] if is_valid else _INVALID_TOMLS[log.draw(rng, len(_INVALID_TOMLS))]
        payload = {"op": "toml_parse", "input": s, "max_limit": 32}
    else:
        s = _VALID_YAMLS[log.draw(rng, len(_VALID_YAMLS))] if is_valid else _INVALID_YAMLS[log.draw(rng, len(_INVALID_YAMLS))]
        payload = {"op": "yaml_parse_safe", "input": s, "max_limit": 8}

    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return GeneratedCase(
        f"fuzz-csvtomlyaml-{seed}-{index}",
        seed,
        index,
        "valid" if is_valid else "invalid",
        raw,
        tuple(log.decisions),
    )


def build_csv_toml_yaml_registry(
    repo_root: Path,
    *,
    kova_binary: Path | None = None,
) -> OracleRegistry:
    reg = OracleRegistry()
    py_worker = repo_root / "vld" / "workers" / "python_csv_toml_yaml_worker.py"
    node_worker = repo_root / "vld" / "workers" / "node_csv_toml_yaml_worker.mjs"
    kova_worker = repo_root / "vld" / "workers" / "kova_csv_toml_yaml_worker.py"
    resolved_kova = resolve_kova_binary(kova_binary)

    if resolved_kova is not None and kova_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="kova-std-csv-toml-yaml",
                language="kova",
                version=f"kova:{resolved_kova.name}",
                license="Apache-2.0 OR MIT",
                underlying_impl="kova-std-csv-x-toml-x-yaml",
                source_sha256=_file_sha256(kova_worker),
                command=(sys.executable, str(kova_worker), "--kova-bin", str(resolved_kova)),
            )
        )
    reg.register(
        OracleDescriptor(
            oracle_id="rfc4180-toml1-yaml12-spec",
            language="python",
            version="1.0.0",
            license="Apache-2.0 OR MIT",
            underlying_impl="cleanroom-rfc4180-toml1-yaml12-safe-spec",
            source_sha256=_file_sha256(Path(__file__)),
            command=None,
        )
    )
    reg.register(
        OracleDescriptor(
            oracle_id="python-csv-tomllib",
            language="python",
            version=f"cpython-csv-tomllib-{sys.version_info.major}.{sys.version_info.minor}",
            license="PSF-2.0",
            underlying_impl="cpython-csv-tomllib",
            source_sha256=_file_sha256(py_worker),
            command=(sys.executable, str(py_worker)),
        )
    )
    node_bin = shutil.which("node")
    if node_bin and node_worker.is_file():
        reg.register(
            OracleDescriptor(
                oracle_id="node-csv-toml-yaml",
                language="javascript",
                version="node-rfc4180-toml1-yaml12",
                license="MIT",
                underlying_impl="v8-js-csv-toml-yaml-parser",
                source_sha256=_file_sha256(node_worker),
                command=(node_bin, str(node_worker)),
            )
        )
    return reg


def evaluate_single_csv_toml_yaml_case(
    raw_req: bytes,
    *,
    target_client: IsolatedWorkerClient,
    target_oracle_id: str,
    py_ref_client: IsolatedWorkerClient | None = None,
    node_client: IsolatedWorkerClient | None = None,
) -> ComparisonVerdict:
    target_obs = execute_json_worker(target_client, target_oracle_id, raw_req)
    refs = [eval_pure_csv_toml_yaml_oracle(raw_req, oracle_id="rfc4180-toml1-yaml12-spec")]
    if py_ref_client is not None:
        py_obs = execute_json_worker(py_ref_client, "python-csv-tomllib", raw_req)
        if py_obs.outcome != "infra_error":
            refs.append(py_obs)
    if node_client is not None:
        node_obs = execute_json_worker(node_client, "node-csv-toml-yaml", raw_req)
        if node_obs.outcome != "infra_error":
            refs.append(node_obs)
    return arbitrate_oracles(target_obs, refs, mode="typed_structural")


def run_csv_toml_yaml_suite(
    repo_root: Path,
    *,
    mode: str = "corpus",
    target: str = "auto",
    kova_binary: Path | None = None,
    seed: int = 42,
    budget: int = 35,
    fault_mode: str = "none",
    toolchain_digest: str | None = None,
    use_node_oracle: bool = False,
) -> PilotRunReport:
    reg = build_csv_toml_yaml_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        ("kova-std-csv-toml-yaml" if reg.has("kova-std-csv-toml-yaml") else "python-csv-tomllib")
        if target == "auto"
        else target
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    target_cmd = list(target_desc.command)
    if fault_mode != "none":
        target_cmd.extend(["--fault-mode", fault_mode])

    target_client = IsolatedWorkerClient(target_cmd, mode="batch", timeout_s=3.0, startup_timeout_s=60.0)
    py_ref_client: IsolatedWorkerClient | None = None
    oracles_used = [target_id, "rfc4180-toml1-yaml12-spec"]
    if target_id != "python-csv-tomllib":
        py_desc = reg.get("python-csv-tomllib")
        assert py_desc.command is not None
        py_ref_client = IsolatedWorkerClient(py_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("python-csv-tomllib")

    node_client: IsolatedWorkerClient | None = None
    if use_node_oracle and reg.has("node-csv-toml-yaml"):
        node_desc = reg.get("node-csv-toml-yaml")
        assert node_desc.command is not None
        node_client = IsolatedWorkerClient(node_desc.command, mode="batch", timeout_s=3.0, startup_timeout_s=15.0)
        oracles_used.append("node-csv-toml-yaml")

    cases: list[tuple[str, bytes, int | None, tuple[int, ...]]] = []
    if mode in ("corpus", "all"):
        raw_corpus: list[dict[str, Any]] = json.loads(
            (repo_root / "suites" / "csv_toml_yaml" / "security_corpus.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as cas_dir:
            cas = CorpusCAS(Path(cas_dir))
            for item in raw_corpus:
                req = json.dumps(item["request"], sort_keys=True, ensure_ascii=False).encode("utf-8")
                entry = cas.put_bytes(
                    req,
                    suite="csv_toml_yaml",
                    case_id=item["case_id"],
                    validity="valid" if item["expected"] == "ok" else "invalid",
                    provenance="rfc4180_toml1_yaml12_security_corpus",
                    license_spdx="Apache-2.0 OR MIT",
                )
                cases.append((entry.case_id, cas.get_bytes(entry.sha256), None, ()))
    if mode in ("fuzz", "all"):
        for idx in range(budget):
            gc = generate_csv_toml_yaml_case(seed, idx)
            cases.append((gc.case_id, gc.raw_bytes, gc.seed, gc.decision_log))

    matched = 0
    mismatched = 0
    disputed = 0
    inconclusive = 0
    bundles: list[FailureBundle] = []
    case_verdicts: list[tuple[str, str, str | None, bool]] = []

    def _classify(b: bytes) -> str | None:
        try:
            json.loads(b.decode("utf-8"))
        except Exception:
            return None
        v = evaluate_single_csv_toml_yaml_case(b, target_client=target_client, target_oracle_id=target_id)
        if v.verdict == "match":
            return None
        return compute_failure_signature("csv_toml_yaml", v.verdict, v.outcome, v.reason or "")

    try:
        target_client.start()
        for case_id, req_bytes, case_seed, decision_log in cases:
            verdict = evaluate_single_csv_toml_yaml_case(
                req_bytes,
                target_client=target_client,
                target_oracle_id=target_id,
                py_ref_client=py_ref_client,
                node_client=node_client,
            )
            case_verdicts.append((case_id, verdict.verdict, verdict.reason, verdict.executed_on_target))
            if verdict.verdict == "match":
                matched += 1
            elif verdict.verdict == "mismatch":
                mismatched += 1
                sig = compute_failure_signature(
                    "csv_toml_yaml", verdict.verdict, verdict.outcome, verdict.reason or ""
                )
                minimized = delta_minimize_bytes(req_bytes, _classify, target_signature=sig)
                bundles.append(
                    FailureBundle(
                        schema_version=FAILURE_BUNDLE_SCHEMA,
                        bundle_id=f"fb-{case_id}-{sig[:8]}",
                        suite="csv_toml_yaml",
                        case_id=case_id,
                        signature=sig,
                        verdict=verdict.verdict,
                        outcome=verdict.outcome,
                        reason=verdict.reason or "mismatch",
                        input_hex=minimized.hex(),
                        seed=case_seed,
                        decision_log=decision_log,
                        contract_id=CSV_TOML_YAML_CONTRACT_ID,
                        toolchain_digest=toolchain_digest,
                        oracles=tuple(oracles_used),
                        replay_command="python3 -m vld replay --bundle <bundle_path>",
                    )
                )
            elif verdict.verdict == "disputed":
                disputed += 1
            else:
                inconclusive += 1
    finally:
        target_client.close()
        if py_ref_client is not None:
            py_ref_client.close()
        if node_client is not None:
            node_client.close()

    return PilotRunReport(
        suite="csv_toml_yaml",
        mode=mode,
        target_oracle=target_id,
        total_cases=len(cases),
        matched=matched,
        mismatched=mismatched,
        disputed=disputed,
        inconclusive=inconclusive,
        oracles_used=tuple(oracles_used),
        failure_bundles=tuple(bundles),
        case_verdicts=tuple(case_verdicts),
        oracle_lock_manifest=reg.lock_manifest(),
    )


def replay_csv_toml_yaml_failure_bundle(
    repo_root: Path,
    bundle: FailureBundle,
    *,
    fault_mode: str = "none",
    kova_binary: Path | None = None,
) -> ComparisonVerdict:
    reg = build_csv_toml_yaml_registry(repo_root, kova_binary=kova_binary)
    target_id = (
        "kova-std-csv-toml-yaml"
        if ("kova-std-csv-toml-yaml" in bundle.oracles and reg.has("kova-std-csv-toml-yaml"))
        else "python-csv-tomllib"
    )
    target_desc = reg.get(target_id)
    assert target_desc.command is not None
    cmd = list(target_desc.command)
    if fault_mode != "none":
        cmd.extend(["--fault-mode", fault_mode])
    client = IsolatedWorkerClient(cmd, mode="batch", timeout_s=3.0, startup_timeout_s=60.0)
    try:
        return evaluate_single_csv_toml_yaml_case(
            bytes.fromhex(bundle.input_hex), target_client=client, target_oracle_id=target_id
        )
    finally:
        client.close()
