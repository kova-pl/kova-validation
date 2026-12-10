"""Unit & real-compiler diagnostic tests for VLD-C04 (KOV-1096): Single-Rule Negative Mutator & Diagnostic Classifier."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vld.kovasmith.generator import generate_kovasmith_program
from vld.kovasmith.negative import (
    ALL_NEGATIVE_CATEGORIES,
    NegativeCase,
    evaluate_negative_case_with_kova,
    minimize_negative_case,
    mutate_single_rule_negative,
)
from vld.oracle import resolve_kova_binary
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.kovasmith_negative import (
    replay_kovasmith_negative_failure_bundle,
    run_kovasmith_negative_suite,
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


class TestC04KovaSmithNegativeDiagnostics(unittest.TestCase):
    def test_missing_compiler_marks_negative_suite_inconclusive(self) -> None:
        with patch("vld.suites.kovasmith_negative.resolve_kova_binary", return_value=None):
            report = run_kovasmith_negative_suite(REPO_ROOT)
        self.assertEqual(report.inconclusive, report.total_cases)
        self.assertEqual((report.matched, report.mismatched, report.exit_code()), (0, 0, 2))
        self.assertEqual(report.oracles_used, ())
        self.assertEqual(report.failure_bundles, ())

    def test_all_nine_single_rule_negative_categories_and_fuzz_against_kova(self) -> None:
        kova_bin = _find_optional_kova_bin()
        if kova_bin is None:
            self.skipTest("Kova compiler unavailable")
        corpus_rep = run_kovasmith_negative_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=kova_bin,
        )
        self.assertEqual(corpus_rep.exit_code(), 0, f"corpus verdicts: {corpus_rep.case_verdicts}")
        # 1 positive control + 9 single-rule negative mutation categories = 10
        self.assertEqual(corpus_rep.matched, 10)
        self.assertEqual(len(ALL_NEGATIVE_CATEGORIES), 9)

        fuzz_rep = run_kovasmith_negative_suite(
            REPO_ROOT,
            mode="fuzz",
            seed=42,
            budget=12,
            kova_binary=kova_bin,
        )
        self.assertEqual(fuzz_rep.exit_code(), 0, f"fuzz verdicts: {fuzz_rep.case_verdicts}")
        self.assertEqual(fuzz_rep.matched, 12)

    def test_false_accept_false_reject_and_ice_detection_plus_negative_minimization(self) -> None:
        kova_bin = _find_optional_kova_bin()
        if kova_bin is None:
            self.skipTest("Kova compiler unavailable")
        seed_prog, _, _ = generate_kovasmith_program(42, 0)
        neg_case = mutate_single_rule_negative(seed_prog, "type_mismatch")
        orig_lines = len(neg_case.source_text.splitlines())

        # Clean compiler rejects with ExpectedReject at the exact expected code & span
        clean_v = evaluate_negative_case_with_kova(kova_bin, neg_case)
        self.assertEqual(clean_v.classification, "ExpectedReject", f"detail: {clean_v.detail}")
        self.assertTrue(clean_v.matched_expected)

        # Minimizer shrinks surrounding non-essential statements while preserving ExpectedReject at updated span
        shrunk_neg = minimize_negative_case(
            neg_case,
            lambda cand: evaluate_negative_case_with_kova(kova_bin, cand).classification == "ExpectedReject",
        )
        self.assertLess(len(shrunk_neg.source_text.splitlines()), orig_lines)
        self.assertEqual(evaluate_negative_case_with_kova(kova_bin, shrunk_neg).classification, "ExpectedReject")

        # Fault 1: FalseAccept on illegal negative program is detected, shrunk, and replayed
        fault_rep = run_kovasmith_negative_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=kova_bin,
            fault_mode="false_accept",
        )
        self.assertEqual(fault_rep.mismatched, 9)
        fb = fault_rep.failure_bundles[0]
        min_loaded_case = NegativeCase.from_dict(json.loads(bytes.fromhex(fb.input_hex).decode("utf-8")))
        self.assertLess(len(min_loaded_case.source_text.splitlines()), orig_lines)

        with tempfile.TemporaryDirectory() as td:
            p = write_failure_bundle(fb, Path(td) / "fb-neg.json")
            loaded = load_failure_bundle(p)
            buggy = replay_kovasmith_negative_failure_bundle(
                REPO_ROOT, loaded, fault_mode="false_accept", kova_binary=kova_bin
            )
            sig = compute_failure_signature(
                "kovasmith_negative", buggy.verdict, buggy.outcome, buggy.reason or ""
            )
            self.assertEqual(sig, fb.signature)
            fixed = replay_kovasmith_negative_failure_bundle(
                REPO_ROOT, loaded, fault_mode="none", kova_binary=kova_bin
            )
            self.assertEqual(fixed.verdict, "match")

        # Fault 2: FalseRejectOnValid & CompilerICE classifications are strictly distinguished
        false_rej_rep = run_kovasmith_negative_suite(
            REPO_ROOT, mode="corpus", kova_binary=kova_bin, fault_mode="false_reject_valid"
        )
        self.assertEqual(false_rej_rep.mismatched, 1)
        ice_v = evaluate_negative_case_with_kova(kova_bin, neg_case, fault_mode="compiler_ice")
        self.assertEqual(ice_v.classification, "CompilerICE")


if __name__ == "__main__":
    unittest.main()
