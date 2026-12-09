#!/usr/bin/env python3
"""Native Kova std.bytes / std.encoding / std.encoding.bases / std.hash worker (VLD-S05 / KOV-1091)."""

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

    wdir = Path(__file__).resolve().parent
    try:
        bases_bin = build_cached_kova_mod_harness(
            args.kova_bin, wdir / "kova_bases_harness.kova", mod_name="vld_kova_bases_harness"
        )
        bytes_bin = build_cached_kova_mod_harness(
            args.kova_bin, wdir / "kova_bytes_harness.kova", mod_name="vld_kova_bytes_harness"
        )
    except Exception as exc:
        sys.stderr.write(f"{exc}\n")
        return 2

    work_dir = Path(tempfile.mkdtemp(prefix="vld-kova-bytes-io-"))
    try:
        in_file = work_dir / "in.bin"
        out_file = work_dir / "out.bin"
        err_file = work_dir / "err.txt"
        stdin = sys.stdin.buffer
        stdout = sys.stdout.buffer

        while True:
            frame = read_frame_blocking(stdin)
            if frame is None:
                return 0
            if frame.msg_type == MSG_HELLO:
                stdout.write(
                    Frame(MSG_HELLO_ACK, frame.req_id, b"kova.std.bytes,rfc4648,varint,crc32,xxh3").encode()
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
                hdr_parts = frame.payload[:nl].decode("utf-8", errors="replace").split("\t")
                if len(hdr_parts) != 3:
                    stdout.write(Frame(MSG_ERROR, frame.req_id, b"bad_request:bad_header_fields").encode())
                    stdout.flush()
                    continue
                op, variant, arg1 = hdr_parts
                body = frame.payload[nl + 1 :]

                if args.fault_mode == "wrong_value":
                    payload = json.dumps({"status": "ok", "value": {"hex": "deadbeef"}}, sort_keys=True).encode("utf-8")
                    stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, payload).encode())
                    stdout.flush()
                    continue

                if op in ("base_encode", "base_decode"):
                    var_map = {'b16_lower': '0', 'b16_upper': '1', 'b32_pad': '2', 'b32_nopad': '3', 'b32hex_pad': '4', 'b32hex_nopad': '5', 'b64_pad': '6', 'b64_nopad': '7', 'b64url_pad': '8', 'b64url_nopad': '9'}
                    vdigit = var_map.get(variant, "?")
                    op_ch = "E" if op == "base_encode" else "D"
                    proc = subprocess.run(
                        [str(bases_bin)],
                        input=f"{op_ch}{vdigit}{body.hex()}\n",
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    line = proc.stdout.strip()
                    if proc.returncode != 0 or not line.startswith("O"):
                        err_map = {"1": "invalid_length", "2": "invalid_alphabet", "3": "invalid_padding", "4": "invalid_trailing_bits"}
                        tag = err_map.get(line[1:2], "kova_error") if line.startswith("X") else "kova_error"
                        stdout.write(Frame(MSG_ERROR, frame.req_id, f"{tag}:kova_reject".encode("utf-8")).encode())
                        stdout.flush()
                        continue
                    res = {"hex": line[1:]}
                    stdout.write(
                        Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps({"status": "ok", "value": res}, sort_keys=True).encode("utf-8")).encode()
                    )
                    stdout.flush()
                    continue

                in_file.write_bytes(body)
                for p in (out_file, err_file):
                    if p.exists():
                        p.unlink()

                proc = subprocess.run(
                    [str(bytes_bin), str(work_dir), op, variant, arg1, "in.bin", "out.bin", "err.txt"],
                    capture_output=True,
                    timeout=5,
                )
                if proc.returncode != 0:
                    err_tag = (
                        err_file.read_text(encoding="utf-8", errors="replace").strip()
                        if err_file.exists()
                        else "kova_error"
                    )
                    stdout.write(Frame(MSG_ERROR, frame.req_id, f"{err_tag}:kova_reject".encode("utf-8")).encode())
                    stdout.flush()
                    continue

                raw_out = out_file.read_bytes()
                res = {"result": raw_out.decode("utf-8", errors="replace")}
                stdout.write(
                    Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps({"status": "ok", "value": res}, sort_keys=True).encode("utf-8")).encode()
                )
                stdout.flush()
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
