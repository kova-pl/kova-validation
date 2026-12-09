#!/usr/bin/env python3
"""Native Kova std.schema.json2020 isolated worker (VLD-S13 / KOV-1105)."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vld.kova_mod_builder import build_cached_kova_mod_harness  # noqa: E402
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
    parser.add_argument("--kova-bin", required=True)
    parser.add_argument("--fault-mode", default="none")
    args = parser.parse_args()

    harness_src = Path(__file__).resolve().parent / "kova_json_schema_harness.kova"
    try:
        bin_path = build_cached_kova_mod_harness(
            args.kova_bin, harness_src, mod_name="vld_kova_json_schema_harness"
        )
    except Exception as exc:
        sys.stderr.write(f"{exc}\n")
        return 2

    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer

    while True:
        frame = read_frame_blocking(stdin)
        if frame is None:
            return 0
        if frame.msg_type == MSG_HELLO:
            stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"kova.std.schema.json2020,offline_ref").encode())
            stdout.flush()
            continue
        if frame.msg_type == MSG_RESET:
            stdout.write(Frame(MSG_RESET_ACK, frame.req_id, b"").encode())
            stdout.flush()
            continue
        if frame.msg_type == MSG_SHUTDOWN:
            return 0
        if frame.msg_type == MSG_EXEC:
            try:
                req = json.loads(frame.payload.decode("utf-8"))
                schema_s = str(req["schema"])
                inst_s = str(req["instance"])
                remotes = req.get("remotes") or {}
                cmd = [str(bin_path), schema_s, inst_s]
                for r_uri, r_schema in sorted(remotes.items()):
                    cmd.extend([str(r_uri), str(r_schema)])
            except Exception:
                stdout.write(Frame(MSG_ERROR, frame.req_id, b"bad_request:malformed_json").encode())
                stdout.flush()
                continue

            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
            out_line = proc.stdout.strip()
            if proc.returncode != 0:
                tag = out_line[4:] if out_line.startswith("ERR:") else "schema_error"
                stdout.write(Frame(MSG_ERROR, frame.req_id, f"{tag}:kova_reject".encode("utf-8")).encode())
                stdout.flush()
                continue

            is_valid = out_line == "VALID"
            envelope = {"status": "ok", "value": {"valid": is_valid}}
            stdout.write(
                Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(envelope, sort_keys=True).encode("utf-8")).encode()
            )
            stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
