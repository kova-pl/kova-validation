#!/usr/bin/env python3
"""Binary-framed native Kova std.collections worker (VLD-S03 / KOV-1089)."""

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

    harness_src = Path(__file__).resolve().parent / "kova_collections_harness.kova"
    work_dir = Path(tempfile.mkdtemp(prefix="vld-kova-coll-"))
    cache_dir = work_dir / "kova-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    bin_path = work_dir / "kova_collections_harness_bin"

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
        in_file = io_dir / "trace.txt"
        out_file = io_dir / "out.txt"

        while True:
            frame = read_frame_blocking(stdin)
            if frame is None:
                return 0
            if frame.msg_type == MSG_HELLO:
                stdout.write(
                    Frame(MSG_HELLO_ACK, frame.req_id, b"kova.std.collections,reset,batch").encode()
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
                    bad = json.dumps({"status": "ok", "value": ["__INJECTED_COLLECTION_BUG__"]}).encode("utf-8")
                    stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, bad).encode())
                    stdout.flush()
                    continue

                in_file.write_bytes(frame.payload)
                if out_file.exists():
                    out_file.unlink()
                run_proc = subprocess.run(
                    [str(bin_path), str(io_dir), "trace.txt", "out.txt"],
                    capture_output=True,
                    timeout=5,
                )
                if run_proc.returncode != 0:
                    err_text = out_file.read_text(encoding="utf-8", errors="replace") if out_file.exists() else "ERR:crash"
                    cat = err_text[4:].split(":", 1)[0].strip() if err_text.startswith("ERR:") else "invalid_trace"
                    stdout.write(Frame(MSG_ERROR, frame.req_id, f"{cat}:{err_text}".encode("utf-8")).encode())
                    stdout.flush()
                    continue

                rendered = out_file.read_text(encoding="utf-8")
                steps = rendered.split("\n") if rendered else []
                resp = {"status": "ok", "value": steps}
                stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(resp).encode("utf-8")).encode())
                stdout.flush()
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
