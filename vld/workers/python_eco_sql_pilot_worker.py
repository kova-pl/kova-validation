#!/usr/bin/env python3
"""CPython sqlite3-verified SQL lexical & positional binding reference worker (VLD-S16 / KOV-1108)."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vld.suites.ecosystem_tck import eval_pure_eco_sql_oracle  # noqa: E402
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

    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE items (id INTEGER, tag TEXT, note TEXT, owner TEXT)")
    conn.execute("CREATE TABLE orders (tenant_id TEXT, status TEXT)")
    conn.execute("CREATE TABLE users (id INTEGER, username TEXT)")

    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    while True:
        frame = read_frame_blocking(stdin)
        if frame is None:
            return 0
        if frame.msg_type == MSG_HELLO:
            stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"python.sqlite3.sql_lexical").encode())
            stdout.flush()
        elif frame.msg_type == MSG_RESET:
            stdout.write(Frame(MSG_RESET_ACK, frame.req_id, b"").encode())
            stdout.flush()
        elif frame.msg_type == MSG_SHUTDOWN:
            conn.close()
            return 0
        elif frame.msg_type == MSG_EXEC:
            obs = eval_pure_eco_sql_oracle(
                frame.payload, oracle_id="python-sqlite3-sql-worker", fault_mode=args.fault_mode
            )
            if obs.outcome != "ok" or not isinstance(obs.value, dict):
                stdout.write(Frame(MSG_ERROR, frame.req_id, f"{obs.error_category or 'reject'}:py_reject".encode("utf-8")).encode())
                stdout.flush()
                continue
            res_sql = str(obs.value["result"])
            req = json.loads(frame.payload.decode("utf-8"))
            if args.fault_mode == "none" and req.get("op") == "bind_positional":
                try:
                    # Verify bound SQL parses and executes cleanly in real SQLite C engine without injection split
                    conn.execute("EXPLAIN " + res_sql)
                except sqlite3.Error as exc:
                    stdout.write(Frame(MSG_ERROR, frame.req_id, f"sqlite_syntax:{exc}".encode("utf-8")).encode())
                    stdout.flush()
                    continue
            env = {"status": "ok", "value": {"result": res_sql}}
            stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(env, sort_keys=True).encode("utf-8")).encode())
            stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
