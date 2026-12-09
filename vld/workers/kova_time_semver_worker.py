#!/usr/bin/env python3
"""Native Kova std.time.civil, std.semver.kernel & optional std.time.tzdb worker (VLD-S11 / KOV-1103)."""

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
from vld.suites.time_semver import build_pinned_ny_2024a_tzif_v2  # noqa: E402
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

    workers_dir = Path(__file__).resolve().parent
    try:
        civil_bin = build_cached_kova_mod_harness(
            args.kova_bin,
            workers_dir / "kova_time_semver_harness.kova",
            mod_name="vld_kova_time_civil_harness",
        )
        semver_bin = build_cached_kova_mod_harness(
            args.kova_bin,
            workers_dir / "kova_semver_harness.kova",
            mod_name="vld_kova_semver_harness",
        )
    except Exception as exc:
        sys.stderr.write(f"{exc}\n")
        return 2

    tzdb_bin: Path | None = None
    tzdb_probed = False

    work_dir = Path(tempfile.mkdtemp(prefix="vld-kova-timesemver-io-"))
    try:
        tzif_f = work_dir / "ny_2024a.tzif"
        tzif_f.write_bytes(build_pinned_ny_2024a_tzif_v2())
        in_f = work_dir / "in.txt"
        arg_f = work_dir / "arg.txt"
        out_f = work_dir / "out.txt"
        err_f = work_dir / "err.txt"
        stdin = sys.stdin.buffer
        stdout = sys.stdout.buffer

        caps = b"kova.std.time.civil,kova.std.semver.kernel" + (b",kova.std.time.tzdb" if tzdb_bin else b"")

        while True:
            frame = read_frame_blocking(stdin)
            if frame is None:
                return 0
            if frame.msg_type == MSG_HELLO:
                stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, caps).encode())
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
                    inp = str(req.get("input", ""))
                    arg = str(req.get("arg", ""))
                except Exception:
                    stdout.write(Frame(MSG_ERROR, frame.req_id, b"bad_request:malformed_json").encode())
                    stdout.flush()
                    continue

                if op in ("semver_compare", "semver_range"):
                    proc = subprocess.run(
                        [str(semver_bin), op, inp, arg],
                        capture_output=True,
                        text=True,
                        timeout=2,
                    )
                    line = proc.stdout.strip()
                    if proc.returncode != 0:
                        tag = line[4:] if line.startswith("ERR:") else "kova_semver_error"
                        stdout.write(Frame(MSG_ERROR, frame.req_id, f"{tag}:kova_reject".encode("utf-8")).encode())
                        stdout.flush()
                        continue
                    envelope = {"status": "ok", "value": {"result": line}}
                    stdout.write(
                        Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(envelope, sort_keys=True).encode("utf-8")).encode()
                    )
                    stdout.flush()
                    continue

                if op == "tzdb_resolve_local":
                    if not tzdb_probed:
                        tzdb_probed = True
                        try:
                            tzdb_bin = build_cached_kova_mod_harness(
                                args.kova_bin,
                                workers_dir / "kova_tzdb_harness.kova",
                                mod_name="vld_kova_tzdb_harness",
                            )
                        except Exception:
                            tzdb_bin = None
                    if tzdb_bin is None:
                        stdout.write(Frame(MSG_ERROR, frame.req_id, b"kov_1377_tzdb_e0920:kova_reject").encode())
                        stdout.flush()
                        continue
                    in_f.write_text(inp, encoding="utf-8")
                    arg_f.write_text(arg, encoding="utf-8")
                    for p in (out_f, err_f):
                        if p.exists():
                            p.unlink()
                    proc_b = subprocess.run(
                        [str(tzdb_bin), str(work_dir), "ny_2024a.tzif", "in.txt", "arg.txt", "out.txt", "err.txt"],
                        capture_output=True,
                        timeout=2,
                    )
                    if proc_b.returncode != 0:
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
                    continue

                in_f.write_text(inp, encoding="utf-8")
                arg_f.write_text(arg, encoding="utf-8")
                for p in (out_f, err_f):
                    if p.exists():
                        p.unlink()
                proc_c = subprocess.run(
                    [str(civil_bin), str(work_dir), op, "in.txt", "arg.txt", "out.txt", "err.txt"],
                    capture_output=True,
                    timeout=2,
                )
                if proc_c.returncode != 0:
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
