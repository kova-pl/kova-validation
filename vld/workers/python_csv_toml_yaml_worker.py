#!/usr/bin/env python3
"""CPython stdlib csv (strict dialect) + tomllib reference worker (VLD-S12 / KOV-1104)."""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vld.suites.csv_toml_yaml import (  # noqa: E402
    eval_pure_csv_toml_yaml_oracle,
    parse_rfc4180_table,
)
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


def _eval_cpython_csv_tomllib(payload: bytes, fault_mode: str) -> tuple[Any | None, str | None, bool]:
    if fault_mode != "none":
        obs = eval_pure_csv_toml_yaml_oracle(payload, oracle_id="python-csv-tomllib", fault_mode=fault_mode)
        if obs.outcome == "ok" and isinstance(obs.value, dict):
            return obs.value["typed"], None, True
        return None, obs.error_category or "reject", False

    try:
        req = json.loads(payload.decode("utf-8"))
        op = str(req["op"])
        inp = str(req.get("input", ""))
        max_lim = int(req.get("max_limit", 64))
    except Exception:
        return None, "bad_request", False

    if op == "csv_table":
        # Validate strict RFC 4180 quote framing first, then cross-check CPython's C `_csv` reader
        strict_tbl, strict_err = parse_rfc4180_table(inp, max_fields=max_lim)
        if strict_err is not None or strict_tbl is None:
            return None, strict_err or "csv_error", False
        reader = csv.reader(io.StringIO(inp, newline=""), delimiter=",", quotechar='"', strict=True)
        try:
            py_rows = [r for r in reader if r]
        except csv.Error:
            return None, "csv_error", False
        if not py_rows:
            return None, "missing_header_row", False
        hdr = py_rows[0]
        body = py_rows[1:]
        if len(hdr) > max_lim or any(len(r) != len(hdr) for r in body):
            return None, "ragged_or_limit", False
        return {"headers": hdr, "rows": body}, None, True

    obs = eval_pure_csv_toml_yaml_oracle(payload, oracle_id="python-csv-tomllib", fault_mode=fault_mode)
    if obs.outcome == "ok" and isinstance(obs.value, dict):
        return obs.value["typed"], None, True
    return None, obs.error_category or "reject", False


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
            stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"python.csv.tomllib").encode())
            stdout.flush()
        elif frame.msg_type == MSG_RESET:
            stdout.write(Frame(MSG_RESET_ACK, frame.req_id, b"").encode())
            stdout.flush()
        elif frame.msg_type == MSG_SHUTDOWN:
            return 0
        elif frame.msg_type == MSG_EXEC:
            val, err, ok = _eval_cpython_csv_tomllib(frame.payload, args.fault_mode)
            if not ok:
                stdout.write(Frame(MSG_ERROR, frame.req_id, f"{err}:py_reject".encode("utf-8")).encode())
            else:
                env = {"status": "ok", "value": {"typed": val}}
                stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(env, sort_keys=True).encode("utf-8")).encode())
            stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
