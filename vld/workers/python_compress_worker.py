#!/usr/bin/env python3
"""Binary-framed Python zlib/gzip/deflate compress & bounded decompress worker (VLD-S04 / KOV-1090)."""

from __future__ import annotations

import argparse
import gzip
import struct
import sys
import zlib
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

_REQ_HDR = struct.Struct("!BBI")


def _wbits(codec_code: int) -> int:
    if codec_code == 1:
        return -zlib.MAX_WBITS  # raw deflate (RFC 1951)
    if codec_code == 2:
        return zlib.MAX_WBITS  # zlib (RFC 1950)
    if codec_code == 3:
        return 16 + zlib.MAX_WBITS  # gzip (RFC 1952)
    raise ValueError(f"unknown codec_code: {codec_code}")


def _compress(codec_code: int, data: bytes) -> bytes:
    if codec_code == 3:
        return gzip.compress(data, compresslevel=6, mtime=0)
    c = zlib.compressobj(level=6, wbits=_wbits(codec_code))
    return c.compress(data) + c.flush()


def _decompress_bounded(codec_code: int, data: bytes, max_out: int) -> bytes:
    if not data:
        raise ValueError("malformed:empty_stream")
    d = zlib.decompressobj(wbits=_wbits(codec_code))
    out = d.decompress(data, max_out + 1)
    if len(out) > max_out or d.unconsumed_tail:
        raise BufferError("quota_exceeded")
    tail = d.flush()
    out += tail
    if len(out) > max_out:
        raise BufferError("quota_exceeded")
    if not d.eof:
        raise ValueError("malformed:truncated_stream")
    if d.unused_data:
        raise ValueError("malformed:trailing_bytes")
    return out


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
            stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"python.zlib,deflate,zlib,gzip").encode())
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

            if args.fault_mode == "wrong_value":
                stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, b"__BUGGY_DECOMPRESSED__").encode())
                stdout.flush()
                continue

            try:
                if op_code == 1:
                    comp = _compress(codec_code, body)
                    rt = _decompress_bounded(codec_code, comp, max(len(body) + 64, max_out))
                    if rt != body:
                        raise ValueError("self_roundtrip_mismatch")
                    stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, comp).encode())
                elif op_code == 2:
                    dec = _decompress_bounded(codec_code, body, max_out)
                    stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, dec).encode())
                else:
                    stdout.write(Frame(MSG_ERROR, frame.req_id, b"bad_request:unknown_op").encode())
            except BufferError:
                stdout.write(Frame(MSG_ERROR, frame.req_id, b"quota_exceeded:max_output_bytes").encode())
            except Exception as exc:
                msg = str(exc)
                cat = "checksum_mismatch" if "incorrect data check" in msg or "incorrect length check" in msg else "malformed"
                stdout.write(Frame(MSG_ERROR, frame.req_id, f"{cat}:{msg}".encode("utf-8")).encode())
            stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
