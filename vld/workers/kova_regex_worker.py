#!/usr/bin/env python3
"""Native Kova std.regex isolated worker (VLD-S09 / KOV-1101).

Wire request format (JSON UTF-8):
  `{"op": "...", "pattern": "...", "text": "...", "replacement": "...", "redos": false}`
"""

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

    harness_src = Path(__file__).resolve().parent / "kova_regex_harness.kova"
    try:
        bin_path = build_cached_kova_mod_harness(
            args.kova_bin, harness_src, mod_name="vld_kova_regex_harness"
        )
    except Exception as exc:
        sys.stderr.write(f"{exc}\n")
        return 2

    work_dir = Path(tempfile.mkdtemp(prefix="vld-kova-regex-io-"))
    try:
        pat_f = work_dir / "pat.txt"
        txt_f = work_dir / "txt.txt"
        rep_f = work_dir / "rep.txt"
        out_f = work_dir / "out.txt"
        err_f = work_dir / "err.txt"
        stdin = sys.stdin.buffer
        stdout = sys.stdout.buffer

        while True:
            frame = read_frame_blocking(stdin)
            if frame is None:
                return 0
            if frame.msg_type == MSG_HELLO:
                stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"kova.std.regex,thompson_nfa,linear_time").encode())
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
                    pat_f.write_text(str(req["pattern"]), encoding="utf-8")
                    txt_f.write_text(str(req.get("text", "")), encoding="utf-8")
                    rep_f.write_text(str(req.get("replacement", "")), encoding="utf-8")
                except Exception:
                    stdout.write(Frame(MSG_ERROR, frame.req_id, b"bad_request:malformed_json").encode())
                    stdout.flush()
                    continue

                for p in (out_f, err_f):
                    if p.exists():
                        p.unlink()

                proc = subprocess.run(
                    [str(bin_path), str(work_dir), op, "pat.txt", "txt.txt", "rep.txt", "out.txt", "err.txt"],
                    capture_output=True,
                    timeout=2,
                )
                if proc.returncode != 0:
                    tag = err_f.read_text(encoding="utf-8", errors="replace").strip() if err_f.exists() else "kova_error"
                    stdout.write(Frame(MSG_ERROR, frame.req_id, f"{tag}:kova_reject".encode("utf-8")).encode())
                    stdout.flush()
                    continue

                res = out_f.read_text(encoding="utf-8", errors="replace")
                envelope = {"status": "ok", "value": {"result": res}}
                stdout.write(
                    Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(envelope, sort_keys=True).encode("utf-8")).encode()
                )
                stdout.flush()
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
