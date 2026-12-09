#!/usr/bin/env python3
"""Binary-framed Python stdlib collections worker (HashMap / BTreeMap / RingBuf) with fault injection."""

from __future__ import annotations

import argparse
import json
import sys
from collections import deque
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


def _eval_trace(raw: bytes, *, fault_mode: str = "none") -> tuple[bool, bytes]:
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        return False, f"invalid_utf8:{exc}".encode("utf-8")

    raw_lines = text.splitlines()
    if not raw_lines:
        return False, b"empty_trace:empty"

    hdr = raw_lines[0].strip().split("\t")
    if len(hdr) < 3 or hdr[0] != "KIND":
        return False, b"invalid_header:missing KIND header"
    kind = hdr[1]
    try:
        cap = int(hdr[2], 10)
    except ValueError:
        return False, b"invalid_capacity:not an integer"

    out: list[str] = []
    if kind == "hashmap":
        m: dict[str, str] = {}
        for line in raw_lines[1:]:
            s = line.strip()
            if not s:
                continue
            cols = s.split("\t")
            op = cols[0]
            k = cols[1] if len(cols) > 1 else ""
            v = cols[2] if len(cols) > 2 else ""
            if op == "insert":
                prev = m.get(k)
                m[k] = v
                out.append(f"some:{prev}" if prev is not None else "none")
            elif op == "get":
                cur = m.get(k)
                if fault_mode == "wrong_value" and cur is not None:
                    out.append("some:__BUGGY_VAL__")
                else:
                    out.append(f"some:{cur}" if cur is not None else "none")
            elif op == "contains":
                out.append("true" if k in m else "false")
            elif op == "remove":
                prev = m.pop(k, None)
                out.append(f"some:{prev}" if prev is not None else "none")
            elif op == "len":
                out.append(f"len:{len(m)}")
            elif op == "clear":
                m.clear()
                out.append("cleared")
            else:
                return False, f"unknown_op:{op}".encode("utf-8")

    elif kind == "btreemap":
        bm: dict[str, str] = {}
        for line in raw_lines[1:]:
            s = line.strip()
            if not s:
                continue
            cols = s.split("\t")
            op = cols[0]
            k = cols[1] if len(cols) > 1 else ""
            v = cols[2] if len(cols) > 2 else ""
            if op == "insert":
                prev = bm.get(k)
                bm[k] = v
                out.append(f"some:{prev}" if prev is not None else "none")
            elif op == "get":
                cur = bm.get(k)
                out.append(f"some:{cur}" if cur is not None else "none")
            elif op == "contains":
                out.append("true" if k in bm else "false")
            elif op == "remove":
                prev = bm.pop(k, None)
                out.append(f"some:{prev}" if prev is not None else "none")
            elif op == "first_key":
                sk = sorted(bm.keys())
                out.append(f"some:{sk[0]}" if sk else "none")
            elif op == "last_key":
                sk = sorted(bm.keys())
                out.append(f"some:{sk[-1]}" if sk else "none")
            elif op == "keys":
                sk = sorted(bm.keys(), reverse=(fault_mode in ("wrong_value", "reverse_btree_order")))
                out.append("keys:" + ",".join(sk))
            elif op == "len":
                out.append(f"len:{len(bm)}")
            elif op == "clear":
                bm.clear()
                out.append("cleared")
            else:
                return False, f"unknown_op:{op}".encode("utf-8")

    elif kind == "ringbuf":
        if cap <= 0:
            return False, b"invalid_capacity:non_positive"
        rb: deque[str] = deque()
        for line in raw_lines[1:]:
            s = line.strip()
            if not s:
                continue
            cols = s.split("\t")
            op = cols[0]
            v = cols[1] if len(cols) > 1 else ""
            if op == "try_push_back":
                if len(rb) >= cap:
                    out.append("false")
                else:
                    rb.append(v)
                    out.append("true")
            elif op == "try_push_front":
                if len(rb) >= cap:
                    out.append("false")
                else:
                    rb.appendleft(v)
                    out.append("true")
            elif op == "push_overwrite":
                evicted: str | None = None
                if len(rb) >= cap:
                    evicted = rb.pop() if fault_mode == "wrong_value" else rb.popleft()
                rb.append(v)
                out.append(f"some:{evicted}" if evicted is not None else "none")
            elif op == "pop_front":
                out.append(f"some:{rb.popleft()}" if rb else "none")
            elif op == "pop_back":
                out.append(f"some:{rb.pop()}" if rb else "none")
            elif op == "peek_front":
                out.append(f"some:{rb[0]}" if rb else "none")
            elif op == "peek_back":
                out.append(f"some:{rb[-1]}" if rb else "none")
            elif op == "len":
                out.append(f"len:{len(rb)}")
            elif op == "clear":
                rb.clear()
                out.append("cleared")
            else:
                return False, f"unknown_op:{op}".encode("utf-8")
    else:
        return False, f"unknown_kind:{kind}".encode("utf-8")

    return True, json.dumps({"status": "ok", "value": out}).encode("utf-8")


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
            stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"std.collections,reset,batch").encode())
            stdout.flush()
            continue
        if frame.msg_type == MSG_RESET:
            stdout.write(Frame(MSG_RESET_ACK, frame.req_id, b"").encode())
            stdout.flush()
            continue
        if frame.msg_type == MSG_SHUTDOWN:
            return 0
        if frame.msg_type == MSG_EXEC:
            ok, payload = _eval_trace(frame.payload, fault_mode=args.fault_mode)
            stdout.write(Frame(MSG_EXEC_RESULT if ok else MSG_ERROR, frame.req_id, payload).encode())
            stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
