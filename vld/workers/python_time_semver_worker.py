#!/usr/bin/env python3
"""CPython datetime + zoneinfo.ZoneInfo.from_file reference worker (VLD-S11 / KOV-1103)."""

from __future__ import annotations

import argparse
import io
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vld.suites.time_semver import (  # noqa: E402
    NANOS_PER_SEC,
    RFC3339_MAX_EPOCH_S,
    RFC3339_MIN_EPOCH_S,
    build_pinned_ny_2024a_tzif_v2,
    eval_pure_time_semver_oracle,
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

_PINNED_ZI = ZoneInfo.from_file(io.BytesIO(build_pinned_ny_2024a_tzif_v2()))


def _eval_cpython_time_zoneinfo(payload: bytes, fault_mode: str) -> tuple[str | None, str | None]:
    if fault_mode != "none":
        obs = eval_pure_time_semver_oracle(payload, oracle_id="python-datetime-zoneinfo", fault_mode=fault_mode)
        if obs.outcome == "ok" and isinstance(obs.value, dict):
            return str(obs.value["result"]), None
        return None, obs.error_category or "reject"

    try:
        req = json.loads(payload.decode("utf-8"))
        op = str(req["op"])
        inp = str(req.get("input", ""))
        arg = str(req.get("arg", ""))
    except Exception:
        return None, "bad_request"

    if op == "rfc3339_add_ns":
        # Strict RFC 3339 syntax + §4.3 `-00:00` unknown-offset check, then cross-check via CPython datetime
        m = re.fullmatch(
            r"(\d{4}-\d{2}-\d{2})[Tt](\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?([Zz]|[+-]\d{2}:\d{2})",
            inp,
        )
        if m is None:
            return None, "invalid_syntax"
        if m.group(4) == "-00:00":
            return None, "unknown_offset"
        tz_norm = "+00:00" if m.group(4) in ("Z", "z") else m.group(4)
        try:
            dt = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}{tz_norm}")
        except ValueError:
            return None, "invalid_date"
        utc_dt = dt.astimezone(timezone.utc)
        epoch_s = int((utc_dt - datetime(1970, 1, 1, tzinfo=timezone.utc)).total_seconds())
        sub_ns = int((m.group(3) or "").ljust(9, "0"), 10)
        if epoch_s < RFC3339_MIN_EPOCH_S or epoch_s > RFC3339_MAX_EPOCH_S:
            return None, "utc_out_of_range"
        delta = int(arg, 10)
        total_ns = epoch_s * NANOS_PER_SEC + sub_ns + delta
        new_s = total_ns // NANOS_PER_SEC
        new_ns = total_ns % NANOS_PER_SEC
        if new_s < RFC3339_MIN_EPOCH_S or new_s > RFC3339_MAX_EPOCH_S:
            return None, "utc_out_of_range"
        return f"{new_s}:{new_ns}", None

    if op == "tzdb_resolve_local":
        if arg not in ("America/New_York", "US/Eastern"):
            return None, "unknown_zone"
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", inp):
            return None, "invalid_syntax"
        try:
            naive = datetime.fromisoformat(inp)
        except ValueError:
            return None, "invalid_civil_time"
        dt0 = naive.replace(tzinfo=_PINNED_ZI, fold=0)
        dt1 = naive.replace(tzinfo=_PINNED_ZI, fold=1)
        u0 = int(dt0.timestamp())
        u1 = int(dt1.timestamp())
        rt0 = datetime.fromtimestamp(u0, tz=_PINNED_ZI).replace(tzinfo=None)
        rt1 = datetime.fromtimestamp(u1, tz=_PINNED_ZI).replace(tzinfo=None)
        if rt0 != naive and rt1 != naive:
            return "gap", None
        if u0 != u1:
            return f"fold:{min(u0, u1)}:{max(u0, u1)}", None
        off = int(dt0.utcoffset().total_seconds())  # type: ignore[union-attr]
        return f"unique:{u0}:{off}", None

    obs = eval_pure_time_semver_oracle(payload, oracle_id="python-datetime-zoneinfo", fault_mode=fault_mode)
    if obs.outcome == "ok" and isinstance(obs.value, dict):
        return str(obs.value["result"]), None
    return None, obs.error_category or "reject"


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
            stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"python.datetime.zoneinfo").encode())
            stdout.flush()
        elif frame.msg_type == MSG_RESET:
            stdout.write(Frame(MSG_RESET_ACK, frame.req_id, b"").encode())
            stdout.flush()
        elif frame.msg_type == MSG_SHUTDOWN:
            return 0
        elif frame.msg_type == MSG_EXEC:
            res, err = _eval_cpython_time_zoneinfo(frame.payload, args.fault_mode)
            if err is not None or res is None:
                stdout.write(Frame(MSG_ERROR, frame.req_id, f"{err}:py_reject".encode("utf-8")).encode())
            else:
                env = {"status": "ok", "value": {"result": res}}
                stdout.write(Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(env, sort_keys=True).encode("utf-8")).encode())
            stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
