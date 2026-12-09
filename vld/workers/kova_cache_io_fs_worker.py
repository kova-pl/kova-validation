#!/usr/bin/env python3
"""Native Kova std.cache, std.io & std.fs isolated worker (VLD-S15 / KOV-1107)."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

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


def _encode_steps_tsv(domain: str, steps: list[dict[str, Any]]) -> str:
    rows: list[str] = []
    for st in steps:
        op = str(st.get("op", ""))
        if domain == "cache_lru_ttl":
            rows.append(f"{op}\t{st.get('k', '')}\t{st.get('v', '')}\t{int(st.get('now', 0))}\t{int(st.get('ttl', 0))}")
        elif domain in ("io_stream", "io_limited"):
            rows.append(f"{op}\t{int(st.get('n', 0))}\t{st.get('s', '')}")
        else:
            rows.append(f"{op}\t{st.get('p', '')}\t{st.get('c', '')}\t{int(st.get('max', 0))}")
    return "\n".join(rows) + ("\n" if rows else "")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--kova-bin", required=True)
    parser.add_argument("--fault-mode", default="none")
    args = parser.parse_args()

    harness_src = Path(__file__).resolve().parent / "kova_cache_io_fs_harness.kova"
    try:
        bin_path = build_cached_kova_mod_harness(
            args.kova_bin, harness_src, mod_name="vld_kova_cache_io_fs_harness"
        )
    except Exception as exc:
        sys.stderr.write(f"{exc}\n")
        return 2

    work_dir = Path(tempfile.mkdtemp(prefix="vld-kova-cacheiofs-io-"))
    try:
        init_f = work_dir / "init.txt"
        steps_f = work_dir / "steps.tsv"
        out_f = work_dir / "out.txt"
        stdin = sys.stdin.buffer
        stdout = sys.stdout.buffer

        while True:
            frame = read_frame_blocking(stdin)
            if frame is None:
                return 0
            if frame.msg_type == MSG_HELLO:
                stdout.write(Frame(MSG_HELLO_ACK, frame.req_id, b"kova.std.cache,kova.std.io,kova.std.fs").encode())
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
                    domain = str(req["domain"])
                    cap_or_lim = int(req["limit"]) if domain == "io_limited" else int(req.get("capacity", 0))
                    init_f.write_text(str(req.get("initial", "")), encoding="utf-8")
                    steps_f.write_text(_encode_steps_tsv(domain, list(req.get("steps") or [])), encoding="utf-8")
                except Exception:
                    stdout.write(Frame(MSG_ERROR, frame.req_id, b"bad_request:malformed_json").encode())
                    stdout.flush()
                    continue

                if out_f.exists():
                    out_f.unlink()
                sbox_dir = Path(tempfile.mkdtemp(prefix="sbox-", dir=str(work_dir)))
                try:
                    proc = subprocess.run(
                        [
                            str(bin_path),
                            str(work_dir),
                            str(sbox_dir),
                            domain,
                            str(cap_or_lim),
                            "init.txt",
                            "steps.tsv",
                            "out.txt",
                        ],
                        capture_output=True,
                        timeout=3,
                    )
                finally:
                    shutil.rmtree(sbox_dir, ignore_errors=True)

                if proc.returncode != 0:
                    stdout.write(Frame(MSG_ERROR, frame.req_id, b"kova_trace_err:kova_reject").encode())
                    stdout.flush()
                    continue

                trace_lines = out_f.read_text(encoding="utf-8", errors="replace").splitlines()
                envelope = {"status": "ok", "value": {"trace": trace_lines}}
                stdout.write(
                    Frame(MSG_EXEC_RESULT, frame.req_id, json.dumps(envelope, sort_keys=True).encode("utf-8")).encode()
                )
                stdout.flush()
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
