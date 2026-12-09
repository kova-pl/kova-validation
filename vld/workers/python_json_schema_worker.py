#!/usr/bin/env python3
"""Python isolated Draft 2020-12 reference worker (VLD-S13 / KOV-1105)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vld.suites.json_schema import eval_pure_json_schema_oracle  # noqa: E402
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
            stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"python.jsonschema.draft2020_12").encode())
            stdout.flush()
        elif frame.msg_type == MSG_RESET:
            stdout.write(Frame(MSG_RESET_ACK, frame.req_id, b"").encode())
            stdout.flush()
        elif frame.msg_type == MSG_SHUTDOWN:
            return 0
        elif frame.msg_type == MSG_EXEC:
            obs = eval_pure_json_schema_oracle(
                frame.payload, oracle_id="python-jsonschema2020-worker", fault_mode=args.fault_mode
            )
            if obs.outcome != "ok" or not isinstance(obs.value, dict):
                stdout.write(Frame(MSG_ERROR, frame.req_id, f"{obs.error_category or 'reject'}:py_reject".encode("utf-8")).encode())
            else:
                env = {"status": "ok", "value": obs.value}
                stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(env, sort_keys=True).encode("utf-8")).encode())
            stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
