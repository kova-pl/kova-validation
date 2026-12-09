#!/usr/bin/env python3
"""OpenSSL-independent clean-room RFC 8439 / RFC 8032 / BLAKE3 / Wycheproof worker (KOV-1094)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vld.suites.crypto_wycheproof import eval_wycheproof_cleanroom_oracle  # noqa: E402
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
            stdout.write(
                Frame(MSG_HELLO_ACK, frame.req_id, b"cleanroom.wycheproof,rfc8439,rfc8032,blake3,jws").encode()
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
            obs = eval_wycheproof_cleanroom_oracle(
                frame.payload,
                oracle_id="cleanroom-crypto-worker",
                fault_mode=args.fault_mode,
            )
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
