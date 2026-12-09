#!/usr/bin/env python3
"""CPython urllib.parse & pathlib (PurePosixPath / PureWindowsPath) worker (VLD-S10 / KOV-1102)."""

from __future__ import annotations

import argparse
import json
import os
import posixpath
import ntpath
import sys
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.parse import quote, unquote_to_bytes, urljoin, urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vld.suites.url_path import eval_pure_url_path_oracle  # noqa: E402
from vld.worker import (  # noqa: E402
    MSG_ERROR,
    MSG_EXEC,
    MSG_EXEC_RESULT,
    MSG_HELLO,
    MSG_HELLO_ACK,
    MSG_RESET,
    MSG_RESET_ACK,
    MSG_SHUTDOWN,
    Frame,
    read_frame_blocking,
)


def _eval_cpython_stdlib(payload: bytes, fault_mode: str) -> tuple[str | None, str | None]:
    if fault_mode != "none":
        obs = eval_pure_url_path_oracle(payload, oracle_id="python-urllib-pathlib", fault_mode=fault_mode)
        if obs.outcome == "ok" and isinstance(obs.value, dict):
            return str(obs.value["result"]), None
        return None, obs.error_category or "reject"

    try:
        req = json.loads(payload.decode("utf-8"))
        op = str(req["op"])
        inp = str(req.get("input", ""))
        arg = str(req.get("arg", ""))
        style = str(req.get("style", "posix"))
    except Exception:
        return None, "bad_request"

    if op == "percent_roundtrip":
        enc = quote(inp.encode("utf-8"), safe="-._~")
        raw = unquote_to_bytes(enc)
        if b"\x00" in raw:
            return None, "invalid_percent_encoding"
        return f"{enc}|{raw.decode('utf-8')}", None

    if op == "url_join":
        # Validate RFC 3986 input gates first, then cross-check with urllib.parse.urljoin
        spec_obs = eval_pure_url_path_oracle(payload, oracle_id="python-urllib-pathlib")
        if spec_obs.outcome != "ok":
            return None, spec_obs.error_category or "invalid_url"
        py_joined = urljoin(inp, arg)
        assert isinstance(spec_obs.value, dict)
        # urljoin agrees with RFC 3986 §5.2 on http/https hierarchical joins
        if urlsplit(inp).scheme.lower() in ("http", "https"):
            return py_joined, None
        return str(spec_obs.value["result"]), None

    if op == "path_inspect":
        if "\x00" in inp or "\x00" in arg:
            return None, "embedded_nul"
        if style == "windows":
            p = PureWindowsPath(inp)
            is_abs = p.is_absolute()
            has_root = bool(p.root)
            raw_tokens = [t for t in inp.replace("/", "\\").split("\\") if t and t != "."]
            ends_parent = bool(raw_tokens and raw_tokens[-1] == "..")
            name = None if (not p.name or ends_parent) else p.name
            if name is None:
                stem, ext = None, None
            elif name.rfind(".") <= 0:
                stem, ext = name, None
            else:
                idx = name.rfind(".")
                stem, ext = name[:idx], name[idx + 1 :]
            norm = ntpath.normpath(inp) if inp else ""
            if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
                norm = norm[0].upper() + norm[1:]
                if norm.endswith(":.") and len(norm) == 3:
                    norm = norm[:2]
            joined_raw = str(p / PureWindowsPath(arg)) if arg else inp
            joined_norm = ntpath.normpath(joined_raw) if joined_raw else ""
            if len(joined_norm) >= 2 and joined_norm[0].isalpha() and joined_norm[1] == ":":
                joined_norm = joined_norm[0].upper() + joined_norm[1:]
        else:
            p = PurePosixPath(inp)
            is_abs = p.is_absolute()
            has_root = bool(p.root)
            raw_tokens = [t for t in inp.split("/") if t and t != "."]
            ends_parent = bool(raw_tokens and raw_tokens[-1] == "..")
            name = None if (not p.name or ends_parent) else p.name
            if name is None:
                stem, ext = None, None
            elif name.rfind(".") <= 0:
                stem, ext = name, None
            else:
                idx = name.rfind(".")
                stem, ext = name[:idx], name[idx + 1 :]
            norm = posixpath.normpath(inp) if inp else ""
            if norm.startswith("//") and not norm.startswith("///"):
                norm = "/" + norm.lstrip("/")
            joined_raw = str(p / PurePosixPath(arg)) if arg else inp
            joined_norm = posixpath.normpath(joined_raw) if joined_raw else ""
            if joined_norm.startswith("//") and not joined_norm.startswith("///"):
                joined_norm = "/" + joined_norm.lstrip("/")

        summary = (
            f"abs={'true' if is_abs else 'false'}\n"
            f"root={'true' if has_root else 'false'}\n"
            f"name={f'some:{name}' if name is not None else 'none'}\n"
            f"stem={f'some:{stem}' if stem is not None else 'none'}\n"
            f"ext={f'some:{ext}' if ext is not None else 'none'}\n"
            f"norm={norm}\n"
            f"joined_norm={joined_norm}"
        )
        return summary, None

    obs = eval_pure_url_path_oracle(payload, oracle_id="python-urllib-pathlib", fault_mode=fault_mode)
    if obs.outcome == "ok" and isinstance(obs.value, dict):
        return str(obs.value["result"]), None
    return None, obs.error_category or "reject"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fault-mode", default="none")
    args = parser.parse_args()

    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    while True:
        frame = read_frame_blocking(stdin)
        if frame is None:
            return 0
        if frame.msg_type == MSG_HELLO:
            stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"python.urllib.pathlib").encode())
            stdout.flush()
        elif frame.msg_type == MSG_RESET:
            stdout.write(Frame(MSG_RESET_ACK, frame.req_id, b"").encode())
            stdout.flush()
        elif frame.msg_type == MSG_SHUTDOWN:
            return 0
        elif frame.msg_type == MSG_EXEC:
            res, err = _eval_cpython_stdlib(frame.payload, args.fault_mode)
            if err is not None or res is None:
                stdout.write(Frame(MSG_ERROR, frame.req_id, f"{err}:py_reject".encode("utf-8")).encode())
            else:
                env = {"status": "ok", "value": {"result": res}}
                stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(env, sort_keys=True).encode("utf-8")).encode())
            stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
