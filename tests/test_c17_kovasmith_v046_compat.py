"""Tests for VLD-C17 (KOV-1402): KovaSmith 0.4.6 Breaking Migrations, SIV Ownership, Wasm Layered & Formal Verify."""

from __future__ import annotations

from pathlib import Path
import unittest

from vld.kovasmith.v046_common import detect_kova_semver, is_kova_046_or_newer, resolve_real_kova
from vld.kovasmith.v046_compat import (
    evaluate_v046_compat_case_kova,
    golden_v046_compat_cases,
    load_v046_compat_matrix,
)
from vld.suites.kovasmith_v046_compat import (
    replay_kovasmith_v046_compat_failure_bundle,
    run_kovasmith_v046_compat_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestC17KovaSmithV046Compat(unittest.TestCase):
    def test_matrix_preserves_c10_backcompat_and_adds_v046_entries(self) -> None:
        matrix = load_v046_compat_matrix(REPO_ROOT)
        self.assertEqual(len(matrix["backward_compatible_contracts"]), 10)
        self.assertEqual(len(matrix["intentional_migrations"]), 2)
        self.assertEqual(len(matrix["v046_intentional_migrations"]), 4)
        self.assertEqual(len(matrix["v046_toolchain_contracts"]), 4)

    def test_missing_compiler_returns_inconclusive(self) -> None:
        rep = run_kovasmith_v046_compat_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=Path("__missing_kova__"),
        )
        self.assertEqual(rep.matched, 0)
        self.assertEqual(rep.inconclusive, 1)
        self.assertEqual(rep.exit_code(), 2)

    def test_live_migrations_native_collision_and_fault_replay(self) -> None:
        kova_bin = resolve_real_kova(None)
        if kova_bin is None:
            self.skipTest("kova binary unavailable")
        semver = detect_kova_semver(kova_bin)
        rep = run_kovasmith_v046_compat_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=kova_bin,
        )
        self.assertEqual(rep.mismatched, 0, f"unexpected C17 mismatch: {rep.case_verdicts}")
        self.assertEqual(rep.matched, 1)

        if not is_kova_046_or_newer(semver):
            isolated_ids = {item["target_id"] for item in rep.platform_isolated_targets}
            self.assertIn("kova-046-e0733-siv-verify-gate", isolated_ids)
            strict_rep = run_kovasmith_v046_compat_suite(
                REPO_ROOT,
                mode="corpus",
                kova_binary=kova_bin,
                require_v046=True,
            )
            self.assertEqual(strict_rep.inconclusive, 1)
            self.assertEqual(strict_rep.exit_code(), 2)

        case = golden_v046_compat_cases()[0]
        ev_mig = evaluate_v046_compat_case_kova(
            REPO_ROOT, kova_bin, case, fault_mode="migration_code_misclassified"
        )
        self.assertEqual(ev_mig.classification, "MigrationDrift")
        ev_dup = evaluate_v046_compat_case_kova(
            REPO_ROOT, kova_bin, case, fault_mode="duplicate_native_symbol_accepted"
        )
        self.assertEqual(ev_dup.classification, "SemanticRegression")

        fault_rep = run_kovasmith_v046_compat_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=kova_bin,
            fault_mode="wasm_layered_surface_regression",
        )
        self.assertEqual(fault_rep.mismatched, 1)
        verdict = replay_kovasmith_v046_compat_failure_bundle(
            REPO_ROOT,
            fault_rep.failure_bundles[0],
            fault_mode="wasm_layered_surface_regression",
            kova_binary=kova_bin,
        )
        self.assertEqual(verdict.verdict, "mismatch")


if __name__ == "__main__":
    unittest.main()
