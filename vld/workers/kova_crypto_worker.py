#!/usr/bin/env python3
"""Native Kova std.crypto & std.crypto.ed25519 isolated worker (VLD-S08 / KOV-1094).

Wire request format (JSON UTF-8 object):
  `{"op": "...", "b1": "<hex>", "b2": "<hex>", "b3": "<hex>", "b4": "<hex>", "arg4": "..."}`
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

    harness_src = Path(__file__).resolve().parent / "kova_crypto_harness.kova"
    try:
        bin_path = build_cached_kova_mod_harness(
            args.kova_bin, harness_src, mod_name="vld_kova_crypto_harness"
        )
    except Exception as exc:
        sys.stderr.write(f"{exc}\n")
        return 2

    work_dir = Path(tempfile.mkdtemp(prefix="vld-kova-crypto-io-"))
    try:
        f1 = work_dir / "f1.bin"
        f2 = work_dir / "f2.bin"
        f3 = work_dir / "f3.bin"
        f4 = work_dir / "f4.bin"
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
                    Frame(MSG_HELLO_ACK, frame.req_id, b"kova.std.crypto,sha256,blake3,hkdf,chacha20poly1305,ed25519,jws").encode()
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
                try:
                    req = json.loads(frame.payload.decode("utf-8"))
                    op = str(req["op"])
                    f1.write_bytes(bytes.fromhex(req.get("b1", "")))
                    f2.write_bytes(bytes.fromhex(req.get("b2", "")))
                    f3.write_bytes(bytes.fromhex(req.get("b3", "")))
                    f4.write_bytes(bytes.fromhex(req.get("b4", "")))
                    arg4 = str(req.get("arg4", "0"))
                except Exception:
                    stdout.write(Frame(MSG_ERROR, frame.req_id, b"bad_request:malformed_json").encode())
                    stdout.flush()
                    continue

                for p in (out_file, err_file):
                    if p.exists():
                        p.unlink()

                proc = subprocess.run(
                    [str(bin_path), str(work_dir), op, "f1.bin", "f2.bin", "f3.bin", arg4, "out.txt", "err.txt"],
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

                res = out_file.read_text(encoding="utf-8", errors="replace")
                envelope = {"status": "ok", "value": {"result": res}}
                stdout.write(
                    Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(envelope, sort_keys=True).encode("utf-8")).encode()
                )
                stdout.flush()
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
