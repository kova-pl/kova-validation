#!/usr/bin/env python3
"""Binary-framed native Kova std.json worker (compiles kova_json_harness.kova once per session)."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vld.oracle import eval_pure_rfc8259  # noqa: E402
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


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--kova-bin", required=True)
    parser.add_argument("--fault-mode", default="none")
    args = parser.parse_args()

    harness_src = Path(__file__).resolve().parent / "kova_json_harness.kova"
    work_dir = Path(tempfile.mkdtemp(prefix="vld-kova-json-"))
    cache_dir = work_dir / "kova-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    bin_path = work_dir / "kova_json_harness_bin"

    try:
        build_proc = subprocess.run(
            [
                args.kova_bin,
                "build",
                "--global-cache-dir",
                str(cache_dir),
                str(harness_src),
                "-o",
                str(bin_path),
            ],
            capture_output=True,
            text=True,
            timeout=25,
        )
        if build_proc.returncode != 0 or not bin_path.is_file():
            sys.stderr.write(f"kova build failed: {build_proc.stderr}\n")
            return 2

        stdin = sys.stdin.buffer
        stdout = sys.stdout.buffer
        io_dir = work_dir / "io"
        io_dir.mkdir(parents=True, exist_ok=True)
        in_file = io_dir / "in.bin"
        out_file = io_dir / "out.txt"

        while True:
            frame = read_frame_blocking(stdin)
            if frame is None:
                return 0
            if frame.msg_type == MSG_HELLO:
                stdout.write(
                    Frame(MSG_HELLO_ACK, frame.req_id, b"kova.std.json,roundtrip,reset,batch").encode()
                )
                stdout.flush()
                continue
            if frame.msg_type == MSG_RESET:
                stdout.write(Frame(MSG_RESET_ACK, frame.req_id, b"").encode())
                stdout.flush()
                continue
            if frame.msg_type == MSG_SHUTDOWN:
                return 0
            if frame.msg_type == MSG_EXEC:
                if args.fault_mode == "wrong_value":
                    bad = json.dumps(
                        {"status": "ok", "value": "__INJECTED_BUG__", "duplicate_keys_seen": False, "numeric_lexemes": []}
                    ).encode("utf-8")
                    stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, bad).encode())
                    stdout.flush()
                    continue

                in_file.write_bytes(frame.payload)
                if out_file.exists():
                    out_file.unlink()
                run_proc = subprocess.run(
                    [str(bin_path), str(io_dir), "in.bin", "out.txt"],
                    capture_output=True,
                    timeout=5,
                )
                if run_proc.returncode != 0:
                    err_text = out_file.read_text(encoding="utf-8", errors="replace") if out_file.exists() else "ERR:crash"
                    if err_text.startswith("ERR:"):
                        cat = err_text[4:].strip() or "syntax_error"
                    else:
                        cat = "syntax_error"
                    stdout.write(Frame(MSG_ERROR, frame.req_id, f"{cat}:{err_text}".encode("utf-8")).encode())
                    stdout.flush()
                    continue

                compact_bytes = out_file.read_bytes()
                parsed_compact = eval_pure_rfc8259(compact_bytes, reject_duplicate_keys=True)
                if parsed_compact.outcome != "ok":
                    stdout.write(
                        Frame(
                            MSG_ERROR,
                            frame.req_id,
                            f"invalid_minified_output:{parsed_compact.detail}".encode("utf-8"),
                        ).encode()
                    )
                    stdout.flush()
                    continue

                resp = {
                    "status": "ok",
                    "value": parsed_compact.value,
                    "duplicate_keys_seen": False,
                    "numeric_lexemes": list(parsed_compact.numeric_lexemes),
                }
                stdout.write(
                    Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(resp, ensure_ascii=False).encode("utf-8")).encode()
                )
                stdout.flush()
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
