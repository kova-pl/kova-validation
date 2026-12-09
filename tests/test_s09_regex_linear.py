"""Unit & integration tests for VLD-S09 (KOV-1101): Regex Thompson NFA differential & complexity-bound suite."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from vld.oracle import resolve_kova_binary
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.regex_linear import (
    generate_regex_case,
    replay_regex_failure_bundle,
    run_regex_suite,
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


class TestS09RegexLinear(unittest.TestCase):
    def test_generator_determinism(self) -> None:
        c1 = generate_regex_case(42, 5)
        c2 = generate_regex_case(42, 5)
        self.assertEqual(c1.raw_bytes, c2.raw_bytes)
        self.assertEqual(c1.decision_log, c2.decision_log)

    def test_corpus_and_fuzz_pass_including_redos_linear_bound(self) -> None:
        kova_bin = _find_optional_kova_bin()
        has_node = bool(shutil.which("node"))
        corpus_rep = run_regex_suite(
            REPO_ROOT, mode="corpus", kova_binary=kova_bin, use_node_oracle=has_node
        )
        self.assertEqual(corpus_rep.exit_code(), 0, f"non-match: {corpus_rep.case_verdicts}")
        self.assertEqual(corpus_rep.matched, corpus_rep.total_cases)

        fuzz_rep = run_regex_suite(
            REPO_ROOT,
            mode="fuzz",
            seed=42,
            budget=35,
            kova_binary=kova_bin,
            use_node_oracle=has_node,
        )
        self.assertEqual(fuzz_rep.exit_code(), 0, f"fuzz non-match: {fuzz_rep.case_verdicts}")
        self.assertEqual(fuzz_rep.matched, 35)

    def test_empty_pattern_acceptance_fault_caught_and_replayed(self) -> None:
        fault_rep = run_regex_suite(
            REPO_ROOT,
            mode="corpus",
            target="python-re-ascii-worker",
            fault_mode="accept_empty_pattern",
        )
        self.assertGreater(fault_rep.mismatched, 0)
        fb = fault_rep.failure_bundles[0]
        with tempfile.TemporaryDirectory() as td:
            p = write_failure_bundle(fb, Path(td) / "fb.json")
            loaded = load_failure_bundle(p)
            buggy = replay_regex_failure_bundle(REPO_ROOT, loaded, fault_mode="accept_empty_pattern")
            sig = compute_failure_signature(
                "regex_linear", buggy.verdict, buggy.outcome, buggy.reason or ""
            )
            self.assertEqual(sig, fb.signature)
            clean = replay_regex_failure_bundle(REPO_ROOT, loaded, fault_mode="none")
            self.assertEqual(clean.verdict, "match")


if __name__ == "__main__":
    unittest.main()
