#!/usr/bin/env python3
"""CPython real tempfile sandbox directory + io.BytesIO + OrderedDict worker (VLD-S15 / KOV-1107)."""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vld.suites.cache_io_fs import _valid_confined_rel_path, eval_pure_vfs_cache_model  # noqa: E402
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


def _eval_cpython_real_osfs(steps: list[dict[str, Any]]) -> list[str]:
    root = Path(tempfile.mkdtemp(prefix="vld-py-osfs-"))
    trace: list[str] = []
    try:
        for st in steps:
            op = str(st.get("op", ""))
            p = str(st.get("p", ""))
            c = str(st.get("c", ""))
            mx = int(st.get("max", 0))
            if op in ("exists", "is_file", "is_dir"):
                if not _valid_confined_rel_path(p):
                    trace.append("bool:false")
                    continue
                target = root / p
                hit = target.exists() if op == "exists" else (target.is_file() if op == "is_file" else target.is_dir())
                trace.append("bool:true" if hit else "bool:false")
                continue

            if not _valid_confined_rel_path(p):
                trace.append("err:permission_denied")
                continue
            target = root / p
            if op == "mkdir_all":
                try:
                    target.mkdir(parents=True, exist_ok=True)
                    trace.append("ok")
                except OSError:
                    trace.append("err:other")
            elif op == "write_atomic":
                if not target.parent.is_dir() or target.is_dir():
                    trace.append("err:not_found" if not target.parent.is_dir() else "err:other")
                else:
                    tmp = target.parent / f".tmp_{os.getpid()}"
                    tmp.write_text(c, encoding="utf-8")
                    tmp.replace(target)
                    trace.append("ok")
            elif op == "read_str":
                if mx < 0:
                    trace.append("err:limit_exceeded")
                elif not target.exists():
                    trace.append("err:not_found")
                elif target.is_dir():
                    trace.append("err:other")
                else:
                    raw = target.read_bytes()
                    if len(raw) > mx:
                        trace.append("err:limit_exceeded")
                    else:
                        trace.append("ok:" + raw.decode("utf-8"))
            elif op == "remove":
                if not target.exists():
                    trace.append("err:not_found")
                elif target.is_dir():
                    try:
                        target.rmdir()
                        trace.append("ok")
                    except OSError:
                        trace.append("err:other")
                else:
                    target.unlink()
                    trace.append("ok")
            else:
                trace.append("err:unknown")
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return trace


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
            stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"python.osfs.bytesio.lru").encode())
            stdout.flush()
        elif frame.msg_type == MSG_RESET:
            stdout.write(Frame(MSG_RESET_ACK, frame.req_id, b"").encode())
            stdout.flush()
        elif frame.msg_type == MSG_SHUTDOWN:
            return 0
        elif frame.msg_type == MSG_EXEC:
            try:
                req = json.loads(frame.payload.decode("utf-8"))
            except Exception:
                stdout.write(Frame(MSG_ERROR, frame.req_id, b"bad_request:py_reject").encode())
                stdout.flush()
                continue

            if args.fault_mode == "none" and req.get("domain") == "sandbox_osfs":
                tr = _eval_cpython_real_osfs(list(req.get("steps") or []))
                env = {"status": "ok", "value": {"trace": tr}}
                stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(env, sort_keys=True).encode("utf-8")).encode())
                stdout.flush()
                continue

            obs = eval_pure_vfs_cache_model(
                frame.payload, oracle_id="python-osfs-io-worker", fault_mode=args.fault_mode
            )
            if obs.outcome != "ok" or not isinstance(obs.value, dict):
                stdout.write(Frame(MSG_ERROR, frame.req_id, f"{obs.error_category or 'err'}:py_reject".encode("utf-8")).encode())
            else:
                env = {"status": "ok", "value": obs.value}
                stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(env, sort_keys=True).encode("utf-8")).encode())
            stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
