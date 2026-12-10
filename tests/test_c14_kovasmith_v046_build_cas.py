"""Tests for VLD-C14 (KOV-1398): KovaSmith 0.4.6 Check No-KIR Snapshot, Configurable CGU Early Cutoff & Atomic CAS/GC."""

from __future__ import annotations

from pathlib import Path
import unittest

from vld.kovasmith.v046_check_cgu_cas import evaluate_check_cgu_cas_case_kova, golden_check_cgu_cas_cases
from vld.kovasmith.v046_common import detect_kova_semver, is_kova_046_or_newer, resolve_real_kova
from vld.suites.kovasmith_v046_build_cas import (
    replay_kovasmith_v046_build_cas_failure_bundle,
    run_kovasmith_v046_build_cas_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestC14KovaSmithV046BuildCas(unittest.TestCase):
    def test_missing_compiler_returns_inconclusive(self) -> None:
        rep = run_kovasmith_v046_build_cas_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=Path("__missing_kova__"),
        )
        self.assertEqual(rep.matched, 0)
        self.assertEqual(rep.inconclusive, 1)
        self.assertEqual(rep.exit_code(), 2)

    def test_live_check_nokir_bmeta_three_layer_symlink_cgu_and_gc(self) -> None:
        kova_bin = resolve_real_kova(None)
        if kova_bin is None:
            self.skipTest("kova binary unavailable")
        semver = detect_kova_semver(kova_bin)
        rep = run_kovasmith_v046_build_cas_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=kova_bin,
        )
        self.assertEqual(rep.mismatched, 0, f"unexpected C14 mismatch: {rep.case_verdicts}")
        self.assertEqual(rep.matched, 1)
        if not is_kova_046_or_newer(semver):
            isolated_ids = {item["target_id"] for item in rep.platform_isolated_targets}
            self.assertIn("kova-046-cgu-cache-trace-gate", isolated_ids)
            strict_rep = run_kovasmith_v046_build_cas_suite(
                REPO_ROOT,
                mode="corpus",
                kova_binary=kova_bin,
                require_v046=True,
            )
            self.assertEqual(strict_rep.inconclusive, 1)
            self.assertEqual(strict_rep.exit_code(), 2)

    def test_fault_injections_and_replay(self) -> None:
        kova_bin = resolve_real_kova(None)
        if kova_bin is None:
            self.skipTest("kova binary unavailable")
        case = golden_check_cgu_cas_cases()[0]
        # Fast direct fault check on early stages
        ev_nokir = evaluate_check_cgu_cas_case_kova(kova_bin, case, fault_mode="nokir_diagnostic_drift")
        self.assertEqual(ev_nokir.outcome, "Fail")
        ev_bmeta = evaluate_check_cgu_cas_case_kova(kova_bin, case, fault_mode="stale_cgu_early_cutoff")
        self.assertEqual(ev_bmeta.outcome, "Fail")

        # Full FailureBundle record & replay on symlink_stale_cas_hit
        rep = run_kovasmith_v046_build_cas_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=kova_bin,
            fault_mode="symlink_stale_cas_hit",
        )
        self.assertEqual(rep.mismatched, 1)
        verdict = replay_kovasmith_v046_build_cas_failure_bundle(
            REPO_ROOT, rep.failure_bundles[0], fault_mode="symlink_stale_cas_hit", kova_binary=kova_bin
        )
        self.assertEqual(verdict.verdict, "mismatch")


if __name__ == "__main__":
    unittest.main()
