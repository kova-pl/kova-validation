"""Unit & real-compiler tests for VLD-C06 (KOV-1111): Ownership, Effect, `defer` LIFO & Resource Lifecycle."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vld.kovasmith.lifecycle import evaluate_lifecycle_constraint_matrix, generate_lifecycle_program
from vld.oracle import resolve_kova_binary
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.kovasmith_lifecycle import (
    replay_kovasmith_lifecycle_failure_bundle,
    run_kovasmith_lifecycle_suite,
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


class TestC06KovaSmithLifecycle(unittest.TestCase):
    def test_missing_compiler_leaves_diagnostics_and_defer_execution_inconclusive(self) -> None:
        prog, _ = generate_lifecycle_program(42, 0)
        matrix = evaluate_lifecycle_constraint_matrix(None, prog)
        self.assertEqual(len(matrix), 4)
        for obligation, check in matrix.items():
            with self.subTest(obligation=obligation):
                self.assertEqual(check.classification, "Inconclusive")
                self.assertFalse(check.matched_expected)
                self.assertEqual(check.observed_codes, ())

        with patch("vld.suites.kovasmith_lifecycle.resolve_kova_binary", return_value=None):
            report = run_kovasmith_lifecycle_suite(REPO_ROOT, mode="all", budget=2)
        self.assertEqual((report.matched, report.mismatched, report.inconclusive), (0, 0, 3))
        self.assertEqual(report.exit_code(), 2)
        self.assertEqual(report.oracles_used, ())
        self.assertEqual(report.failure_bundles, ())

    def test_lifo_defer_ownership_and_three_negative_obligations_against_kova(self) -> None:
        kova_bin = _find_optional_kova_bin()
        if kova_bin is None:
            self.skipTest("Kova compiler unavailable")
        corpus_rep = run_kovasmith_lifecycle_suite(REPO_ROOT, mode="corpus", kova_binary=kova_bin)
        self.assertEqual(corpus_rep.exit_code(), 0, f"corpus verdicts: {corpus_rep.case_verdicts}")
        self.assertEqual(corpus_rep.matched, 1)

        fuzz_rep = run_kovasmith_lifecycle_suite(
            REPO_ROOT, mode="fuzz", seed=42, budget=5, kova_binary=kova_bin
        )
        self.assertEqual(fuzz_rep.exit_code(), 0, f"fuzz verdicts: {fuzz_rep.case_verdicts}")
        self.assertEqual(fuzz_rep.matched, 5)

    def test_fifo_defer_bug_false_accept_and_false_reject_detected_and_replayed(self) -> None:
        kova_bin = _find_optional_kova_bin()
        if kova_bin is None:
            self.skipTest("Kova compiler unavailable")

        # 1. Wrong LIFO -> FIFO defer cleanup order caught immediately via resource event trace
        fifo_rep = run_kovasmith_lifecycle_suite(
            REPO_ROOT, mode="corpus", kova_binary=kova_bin, fault_mode="fifo_defer_order"
        )
        self.assertEqual(fifo_rep.mismatched, 1)
        fb = fifo_rep.failure_bundles[0]
        with tempfile.TemporaryDirectory() as td:
            p = write_failure_bundle(fb, Path(td) / "fb-life.json")
            loaded = load_failure_bundle(p)
            buggy = replay_kovasmith_lifecycle_failure_bundle(
                REPO_ROOT, loaded, fault_mode="fifo_defer_order", kova_binary=kova_bin
            )
            sig = compute_failure_signature(
                "kovasmith_lifecycle", buggy.verdict, buggy.outcome, buggy.reason or ""
            )
            self.assertEqual(sig, fb.signature)
            clean = replay_kovasmith_lifecycle_failure_bundle(
                REPO_ROOT, loaded, fault_mode="none", kova_binary=kova_bin
            )
            self.assertEqual(clean.verdict, "match")

        # 2. False-accept on any of the 3 negative safety constraints (ownership / no_suspend / cleanup)
        fa_rep = run_kovasmith_lifecycle_suite(
            REPO_ROOT, mode="corpus", kova_binary=kova_bin, fault_mode="false_accept"
        )
        self.assertEqual(fa_rep.mismatched, 1)

        # 3. False-reject on legal ownership/defer program
        fr_rep = run_kovasmith_lifecycle_suite(
            REPO_ROOT, mode="corpus", kova_binary=kova_bin, fault_mode="false_reject_valid"
        )
        self.assertEqual(fr_rep.mismatched, 1)


if __name__ == "__main__":
    unittest.main()
