"""Tests for VLD-C16 (KOV-1400): KovaSmith 0.4.6 File-Scoped Qualified Imports & Source-Free .bmeta Differential."""

from __future__ import annotations

from pathlib import Path
import unittest

from vld.kovasmith.v046_common import detect_kova_semver, is_kova_046_or_newer, resolve_real_kova
from vld.kovasmith.v046_qualified_bmeta import (
    evaluate_qualified_bmeta_case_kova,
    golden_qualified_bmeta_cases,
)
from vld.suites.kovasmith_v046_bmeta import (
    replay_kovasmith_v046_bmeta_failure_bundle,
    run_kovasmith_v046_bmeta_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestC16KovaSmithV046Bmeta(unittest.TestCase):
    def test_missing_compiler_returns_inconclusive(self) -> None:
        rep = run_kovasmith_v046_bmeta_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=Path("__missing_kova__"),
        )
        self.assertEqual(rep.matched, 0)
        self.assertEqual(rep.inconclusive, 2)
        self.assertEqual(rep.exit_code(), 2)

    def test_live_source_vs_source_free_bmeta_and_fault_replay(self) -> None:
        kova_bin = resolve_real_kova(None)
        if kova_bin is None:
            self.skipTest("kova binary unavailable")
        semver = detect_kova_semver(kova_bin)
        rep = run_kovasmith_v046_bmeta_suite(
            REPO_ROOT,
            mode="all",
            kova_binary=kova_bin,
            seed=42,
            budget=1,
        )
        self.assertEqual(rep.mismatched, 0, f"unexpected C16 mismatch: {rep.case_verdicts}")
        self.assertEqual(rep.matched, 3)

        if not is_kova_046_or_newer(semver):
            isolated_ids = {item["target_id"] for item in rep.platform_isolated_targets}
            self.assertIn("kova-046-qualified-imports-and-tidy-fix", isolated_ids)

        case = golden_qualified_bmeta_cases()[0]
        self.assertEqual(
            evaluate_qualified_bmeta_case_kova(
                kova_bin, case, fault_mode="bmeta_const_deserialization_corrupt"
            ).outcome,
            "Fail",
        )
        fault_rep = run_kovasmith_v046_bmeta_suite(
            REPO_ROOT,
            mode="fuzz",
            budget=1,
            kova_binary=kova_bin,
            fault_mode="bmeta_source_free_output_drift",
        )
        self.assertEqual(fault_rep.mismatched, 1)
        verdict = replay_kovasmith_v046_bmeta_failure_bundle(
            REPO_ROOT,
            fault_rep.failure_bundles[0],
            fault_mode="bmeta_source_free_output_drift",
            kova_binary=kova_bin,
        )
        self.assertEqual(verdict.verdict, "mismatch")


if __name__ == "__main__":
    unittest.main()
