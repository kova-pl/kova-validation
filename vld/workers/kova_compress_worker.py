#!/usr/bin/env python3
"""Binary-framed native Kova std.compress worker (VLD-S04 / KOV-1090).

Binary request payload (6-byte header + raw bytes):
  - byte 0: op (1 = compress, 2 = decompress, 3 = validate_path)
  - byte 1: codec (1 = deflate, 2 = zlib, 3 = gzip, 4 = archive)
  - bytes 2..6: max_output_bytes (uint32 big-endian)
  - bytes 6..end: raw payload bytes
"""

from __future__ import annotations

import argparse
import shutil
import struct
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

_OPS = {1: "compress", 2: "decompress", 3: "validate_path"}
_CODECS = {1: "deflate", 2: "zlib", 3: "gzip", 4: "archive"}
_REQ_HDR = struct.Struct("!BBI")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--kova-bin", required=True)
    parser.add_argument("--fault-mode", default="none")
    args = parser.parse_args()

    harness_src = Path(__file__).resolve().parent / "kova_compress_harness.kova"
    work_dir = Path(tempfile.mkdtemp(prefix="vld-kova-comp-"))
    cache_dir = work_dir / "kova-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    bin_path = work_dir / "kova_compress_harness_bin"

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
        out_file = io_dir / "out.bin"
        err_file = io_dir / "err.txt"

        while True:
            frame = read_frame_blocking(stdin)
            if frame is None:
                return 0
            if frame.msg_type == MSG_HELLO:
                stdout.write(
                    Frame(MSG_HELLO_ACK, frame.req_id, b"kova.std.compress,deflate,zlib,gzip,archive_path").encode()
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
                if len(frame.payload) < _REQ_HDR.size:
                    stdout.write(Frame(MSG_ERROR, frame.req_id, b"bad_request:short_header").encode())
                    stdout.flush()
                    continue
                op_code, codec_code, max_out = _REQ_HDR.unpack(frame.payload[: _REQ_HDR.size])
                body = frame.payload[_REQ_HDR.size :]
                op = _OPS.get(op_code)
                codec = _CODECS.get(codec_code)
                if op is None or codec is None:
                    stdout.write(Frame(MSG_ERROR, frame.req_id, b"bad_request:invalid_op_or_codec").encode())
                    stdout.flush()
                    continue

                if args.fault_mode == "wrong_value":
                    stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, b"__CORRUPTED_BYTES__").encode())
                    stdout.flush()
                    continue

                in_file.write_bytes(body)
                for p in (out_file, err_file):
                    if p.exists():
                        p.unlink()

                run_proc = subprocess.run(
                    [
                        str(bin_path),
                        str(io_dir),
                        op,
                        codec,
                        str(max_out),
                        "in.bin",
                        "out.bin",
                        "err.txt",
                    ],
                    capture_output=True,
                    timeout=5,
                )
                if run_proc.returncode != 0:
                    err_tag = err_file.read_text(encoding="utf-8", errors="replace").strip() if err_file.exists() else "crash"
                    stdout.write(Frame(MSG_ERROR, frame.req_id, f"{err_tag}:kova_reject".encode("utf-8")).encode())
                    stdout.flush()
                    continue

                stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, out_file.read_bytes()).encode())
                stdout.flush()
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
