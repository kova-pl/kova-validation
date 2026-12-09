#!/usr/bin/env python3
"""External ecosystem public-SDK-only Kova pilot worker (VLD-S16 / KOV-1108)."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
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

    harness_src = Path(__file__).resolve().parent / "kova_eco_sql_pilot_harness.kova"
    try:
        bin_path = build_cached_kova_mod_harness(
            args.kova_bin, harness_src, mod_name="eco_kova_data_sql_pilot"
        )
    except Exception as exc:
        sys.stderr.write(f"{exc}\n")
        return 2

    work_dir = Path(tempfile.mkdtemp(prefix="vld-eco-sql-io-"))
    try:
        sql_f = work_dir / "sql.txt"
        params_f = work_dir / "params.txt"
        out_f = work_dir / "out.txt"
        err_f = work_dir / "err.txt"
        stdin = sys.stdin.buffer
        stdout = sys.stdout.buffer

        while True:
            frame = read_frame_blocking(stdin)
            if frame is None:
                return 0
            if frame.msg_type == MSG_HELLO:
                stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"eco.kova_data.sql_wire_pilot,public_sdk_only").encode())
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
                    op = str(req["op"])
                    sql_f.write_text(str(req.get("sql", "")), encoding="utf-8")
                    params_list = [str(x) for x in (req.get("params") or [])]
                    params_f.write_text(
                        "\n".join(params_list) + ("\n" if params_list else ""),
                        encoding="utf-8",
                    )
                except Exception:
                    stdout.write(Frame(MSG_ERROR, frame.req_id, b"bad_request:malformed_json").encode())
                    stdout.flush()
                    continue

                for p in (out_f, err_f):
                    if p.exists():
                        p.unlink()

                proc = subprocess.run(
                    [str(bin_path), str(work_dir), op, "sql.txt", "params.txt", "out.txt", "err.txt"],
                    capture_output=True,
                    timeout=2,
                )
                if proc.returncode != 0:
                    tag = err_f.read_text(encoding="utf-8", errors="replace").strip() if err_f.exists() else "kova_error"
                    stdout.write(Frame(MSG_ERROR, frame.req_id, f"{tag}:kova_reject".encode("utf-8")).encode())
                    stdout.flush()
                    continue

                res = out_f.read_text(encoding="utf-8", errors="replace")
                if args.fault_mode == "unescaped_single_quote" and op == "bind_positional" and "''" in res:
                    res = res.replace("''", "'")
                envelope = {"status": "ok", "value": {"result": res}}
                stdout.write(
                    Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(envelope, sort_keys=True).encode("utf-8")).encode()
                )
                stdout.flush()
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
