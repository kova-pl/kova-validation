#!/usr/bin/env python3
"""CPython http.client in-memory socket + RFC 9112 strict worker (VLD-S14 / KOV-1106)."""

from __future__ import annotations

import argparse
import io
import json
import sys
from http.client import HTTPResponse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vld.suites.http_wire import eval_pure_http_wire_oracle  # noqa: E402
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


class _InMemorySocket:
    def __init__(self, raw: bytes) -> None:
        self._fp = io.BytesIO(raw)

    def makefile(self, mode: str = "rb", *_args: object) -> io.BytesIO:
        return self._fp


def _eval_cpython_http(payload: bytes, fault_mode: str) -> tuple[str | None, str | None]:
    obs = eval_pure_http_wire_oracle(
        payload, oracle_id="python-http-client-worker", fault_mode=fault_mode
    )
    if fault_mode != "none" or obs.outcome != "ok":
        if obs.outcome == "ok" and isinstance(obs.value, dict):
            return str(obs.value["result"]), None
        return None, obs.error_category or "reject"

    req = json.loads(payload.decode("utf-8"))
    if req.get("op") == "parse_response":
        raw_b = str(req["input"]).encode("utf-8")
        resp = HTTPResponse(_InMemorySocket(raw_b))  # type: ignore[arg-type]
        resp.begin()
        body = resp.read().decode("utf-8")
        ct = resp.getheader("Content-Type") or ""
        return f"{resp.status}|{ct}|{len(body.encode('utf-8'))}|{body}", None

    assert isinstance(obs.value, dict)
    return str(obs.value["result"]), None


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
            stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"python.http.client,rfc9112").encode())
            stdout.flush()
        elif frame.msg_type == MSG_RESET:
            stdout.write(Frame(MSG_RESET_ACK, frame.req_id, b"").encode())
            stdout.flush()
        elif frame.msg_type == MSG_SHUTDOWN:
            return 0
        elif frame.msg_type == MSG_EXEC:
            res, err = _eval_cpython_http(frame.payload, args.fault_mode)
            if err is not None or res is None:
                stdout.write(Frame(MSG_ERROR, frame.req_id, f"{err}:py_reject".encode("utf-8")).encode())
            else:
                env = {"status": "ok", "value": {"result": res}}
                stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(env, sort_keys=True).encode("utf-8")).encode())
            stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
