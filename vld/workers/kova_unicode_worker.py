#!/usr/bin/env python3
"""Native Kova std.unicode.text isolated worker (VLD-S06 / KOV-1092).

Wire request format:
  `<op>\t<min_ucd_version>\t<arg1>\n<raw_utf8_or_malformed_bytes>`
"""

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

from vld.kova_mod_builder import build_cached_kova_mod_harness  # noqa: E402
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

    harness_src = Path(__file__).resolve().parent / "kova_unicode_harness.kova"
    try:
        bin_path = build_cached_kova_mod_harness(
            args.kova_bin,
            harness_src,
            mod_name="vld_kova_unicode_harness",
            timeout_s=180.0,
        )
    except Exception as exc:
        sys.stderr.write(f"{exc}\n")
        return 2

    work_dir = Path(tempfile.mkdtemp(prefix="vld-kova-unicode-io-"))
    try:
        in_file = work_dir / "in.bin"
        out_file = work_dir / "out.txt"
        err_file = work_dir / "err.txt"
        stdin = sys.stdin.buffer
        stdout = sys.stdout.buffer

        while True:
            frame = read_frame_blocking(stdin)
            if frame is None:
                return 0
            if frame.msg_type == MSG_HELLO:
                stdout.write(
                    Frame(MSG_HELLO_ACK, frame.req_id, b"kova.std.unicode,ucd16.0.0,uax15,uax29,rfc3629").encode()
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
                nl = frame.payload.find(b"\n")
                if nl < 0:
                    stdout.write(Frame(MSG_ERROR, frame.req_id, b"bad_request:missing_header").encode())
                    stdout.flush()
                    continue
                parts = frame.payload[:nl].decode("utf-8", errors="replace").split("\t")
                if len(parts) != 3:
                    stdout.write(Frame(MSG_ERROR, frame.req_id, b"bad_request:bad_header").encode())
                    stdout.flush()
                    continue
                op, _min_ucd, arg1 = parts
                body = frame.payload[nl + 1 :]

                if args.fault_mode == "skip_nfc":
                    envelope = {"status": "ok", "value": {"result": body.hex()}}
                    stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(envelope).encode("utf-8")).encode())
                    stdout.flush()
                    continue

                in_file.write_bytes(body)
                for p in (out_file, err_file):
                    if p.exists():
                        p.unlink()

                proc = subprocess.run(
                    [str(bin_path), str(work_dir), op, arg1, "in.bin", "out.txt", "err.txt"],
                    capture_output=True,
                    timeout=5,
                )
                if proc.returncode != 0:
                    tag = (
                        err_file.read_text(encoding="utf-8", errors="replace").strip()
                        if err_file.exists()
                        else "kova_error"
                    )
                    stdout.write(Frame(MSG_ERROR, frame.req_id, f"{tag}:kova_reject".encode("utf-8")).encode())
                    stdout.flush()
                    continue

                res_str = out_file.read_text(encoding="utf-8", errors="replace")
                envelope = {"status": "ok", "value": {"result": res_str}}
                stdout.write(
                    Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(envelope, sort_keys=True).encode("utf-8")).encode()
                )
                stdout.flush()
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
