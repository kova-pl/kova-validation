"""Unit & integration tests for VLD-S15 (KOV-1107): Cache LRU-TTL, IO Stream & Sandboxed OsFs state-machine suite."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from vld.oracle import resolve_kova_binary
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.cache_io_fs import (
    generate_cache_io_fs_case,
    replay_cache_io_fs_failure_bundle,
    run_cache_io_fs_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _find_optional_kova_bin() -> Path | None:
    env_bin = os.environ.get("KOVA_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    resolved = resolve_kova_binary()
    if resolved is not None:
        return resolved
    nightly_glob = sorted(Path("/tmp/kova-nightly").glob("kova-*/bin/kova"))
    return nightly_glob[-1] if nightly_glob else None


class TestS15CacheIoFs(unittest.TestCase):
    def test_generator_determinism(self) -> None:
        c1 = generate_cache_io_fs_case(42, 8)
        c2 = generate_cache_io_fs_case(42, 8)
        self.assertEqual(c1.raw_bytes, c2.raw_bytes)
        self.assertEqual(c1.decision_log, c2.decision_log)

    def test_corpus_and_fuzz_pass_step_by_step_state_equivalence(self) -> None:
        kova_bin = _find_optional_kova_bin()
        has_node = bool(shutil.which("node"))
        corpus_rep = run_cache_io_fs_suite(
            REPO_ROOT, mode="corpus", kova_binary=kova_bin, use_node_oracle=has_node
        )
        self.assertEqual(corpus_rep.exit_code(), 0, f"non-match: {corpus_rep.case_verdicts}")
        self.assertEqual(corpus_rep.matched, corpus_rep.total_cases)

        fuzz_rep = run_cache_io_fs_suite(
            REPO_ROOT,
            mode="fuzz",
            seed=42,
            budget=35,
            kova_binary=kova_bin,
            use_node_oracle=has_node,
        )
        self.assertEqual(fuzz_rep.exit_code(), 0, f"fuzz non-match: {fuzz_rep.case_verdicts}")
        self.assertEqual(fuzz_rep.matched, 35)

    def test_lru_mru_promotion_fault_shrunk_to_minimal_trace_and_replayed(self) -> None:
        fault_rep = run_cache_io_fs_suite(
            REPO_ROOT,
            mode="corpus",
            target="python-osfs-io-worker",
            fault_mode="no_mru_promote_on_get",
        )
        self.assertGreater(fault_rep.mismatched, 0)
        fb = fault_rep.failure_bundles[0]
        minimized_req = json.loads(bytes.fromhex(fb.input_hex).decode("utf-8"))
        # Original trace has 7 steps; ddmin shrinks it while preserving exact failure signature
        self.assertLess(len(minimized_req["steps"]), 7)
        with tempfile.TemporaryDirectory() as td:
            p = write_failure_bundle(fb, Path(td) / "fb.json")
            loaded = load_failure_bundle(p)
            buggy = replay_cache_io_fs_failure_bundle(
                REPO_ROOT, loaded, fault_mode="no_mru_promote_on_get"
            )
            sig = compute_failure_signature(
                "cache_io_fs", buggy.verdict, buggy.outcome, buggy.reason or ""
            )
            self.assertEqual(sig, fb.signature)
            clean = replay_cache_io_fs_failure_bundle(REPO_ROOT, loaded, fault_mode="none")
            self.assertEqual(clean.verdict, "match")


if __name__ == "__main__":
    unittest.main()
