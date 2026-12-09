#!/usr/bin/env python3
"""CPython mpdecimal / libm worker for VLD-S07 (KOV-1093) with signed-zero fault injection."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vld.suites.math_ieee754 import eval_python_math_mpdecimal_oracle  # noqa: E402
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
    parser.add_argument("--fault-mode", default="none")
    args = parser.parse_args()

    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer

    while True:
        frame = read_frame_blocking(stdin)
        if frame is None:
            return 0
        if frame.msg_type == MSG_HELLO:
            stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"python.mpdecimal.libm,ieee754").encode())
            stdout.flush()
            continue
        if frame.msg_type == MSG_RESET:
            stdout.write(Frame(MSG_RESET_ACK, frame.req_id, b"").encode())
            stdout.flush()
            continue
        if frame.msg_type == MSG_SHUTDOWN:
            return 0
        if frame.msg_type == MSG_EXEC:
            obs = eval_python_math_mpdecimal_oracle(frame.payload, fault_mode=args.fault_mode)
            if obs.outcome == "ok":
                envelope = {"status": "ok", "value": obs.value}
                stdout.write(
                    Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(envelope, sort_keys=True).encode("utf-8")).encode()
                )
            else:
                err = f"{obs.error_category or 'error'}:{obs.detail or 'reject'}".encode("utf-8")
                stdout.write(Frame(MSG_ERROR, frame.req_id, err).encode())
            stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
