#!/usr/bin/env python3
"""Binary-framed JSON oracle worker (Python stdlib json + strict RFC 8259 hooks) for VLD-F04 / VLD-F05."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

# Ensure repo root is on sys.path when launched as a subprocess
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


def _eval_json_stdlib(raw: bytes) -> tuple[bool, bytes]:
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        return False, f"invalid_utf8:{exc}".encode("utf-8")

    dup_seen = False

    def pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal dup_seen
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                dup_seen = True
            out[k] = v
        return out

    def reject_constant(token: str) -> Any:
        raise ValueError(f"forbidden_constant:{token}")

    try:
        val = json.loads(
            text,
            object_pairs_hook=pairs_hook,
            parse_constant=reject_constant,
        )
    except ValueError as exc:
        msg = str(exc)
        cat = "syntax_error"
        if "forbidden_constant" in msg:
            cat = "syntax_error"
        return False, f"{cat}:{msg}".encode("utf-8")

    # Reject lone surrogates produced by \uD800..\uDFFF escapes (RFC 8259)
    try:
        json.dumps(val, ensure_ascii=False).encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        return False, f"lone_surrogate:{exc}".encode("utf-8")

    resp = {
        "status": "ok",
        "value": val,
        "duplicate_keys_seen": dup_seen,
        "numeric_lexemes": [],
    }
    return True, json.dumps(resp, ensure_ascii=False).encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--fault-mode",
        default="none",
        choices=("none", "crash", "hang", "bad_frame", "wrong_value", "stateful_leak", "accept_invalid"),
    )
    args = parser.parse_args()

    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    exec_count = 0

    while True:
        frame = read_frame_blocking(stdin)
        if frame is None:
            return 0

        if frame.msg_type == MSG_HELLO:
            stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"std.json,reset,batch").encode())
            stdout.flush()
            continue

        if frame.msg_type == MSG_RESET:
            exec_count = 0
            stdout.write(Frame(MSG_RESET_ACK, frame.req_id, b"").encode())
            stdout.flush()
            continue

        if frame.msg_type == MSG_SHUTDOWN:
            return 0

        if frame.msg_type == MSG_EXEC:
            exec_count += 1
            if args.fault_mode == "crash":
                os._exit(139)
            if args.fault_mode == "hang":
                time.sleep(30.0)
            if args.fault_mode == "bad_frame":
                stdout.write(b"NOPE" + b"\x00" * 16)
                stdout.flush()
                continue
            if args.fault_mode == "wrong_value":
                body = json.dumps(
                    {"status": "ok", "value": "__INJECTED_BUG__", "duplicate_keys_seen": False, "numeric_lexemes": []}
                ).encode("utf-8")
                stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, body).encode())
                stdout.flush()
                continue
            if args.fault_mode == "stateful_leak":
                body = json.dumps(
                    {"status": "ok", "value": exec_count, "duplicate_keys_seen": False, "numeric_lexemes": []}
                ).encode("utf-8")
                stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, body).encode())
                stdout.flush()
                continue

            ok, body = _eval_json_stdlib(frame.payload)
            if not ok and args.fault_mode == "accept_invalid":
                ok = True
                body = json.dumps({"status": "ok", "value": None, "duplicate_keys_seen": False, "numeric_lexemes": []}).encode("utf-8")
            msg_type = MSG_EXEC_RESULT if ok else MSG_ERROR
            stdout.write(Frame(msg_type, frame.req_id, body).encode())
            stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
