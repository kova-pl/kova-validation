"""Tests for VLD-C10 (KOV-1115): Historical Version & Toolchain Public Interface Semantic Regression."""

from __future__ import annotations

from pathlib import Path
import shutil
import unittest

from vld.kovasmith.toolchain_compat import (
    evaluate_toolchain_compat_case,
    golden_toolchain_compat_cases,
    load_toolchain_compat_matrix,
    probe_optional_historical_binary,
)
from vld.oracle import resolve_kova_binary
from vld.suites.kovasmith_toolchain_compat import (
    replay_kovasmith_toolchain_compat_failure_bundle,
    run_kovasmith_toolchain_compat_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _discover_kova() -> Path | None:
    found = resolve_kova_binary(None)
    if found is not None:
        return found
    for candidate in sorted(Path("/tmp/kova-nightly").glob("*/bin/kova")):
        if candidate.is_file():
            return candidate
    which = shutil.which("kova")
    return Path(which) if which else None


class TestC10KovaSmithToolchainCompat(unittest.TestCase):
    def test_compat_matrix_and_missing_compiler_inconclusive(self) -> None:
        matrix = load_toolchain_compat_matrix(REPO_ROOT)
        self.assertEqual(matrix["historical_baseline_tag"], "v0.4.3")
        self.assertEqual(len(matrix["backward_compatible_contracts"]), 10)
        self.assertEqual(len(matrix["intentional_migrations"]), 2)
        probe = probe_optional_historical_binary(Path("/nonexistent/kova-v0.4.3"))
        self.assertEqual(probe["status"], "not_configured")

        no_kova_rep = run_kovasmith_toolchain_compat_suite(
            REPO_ROOT,
            mode="fuzz",
            budget=1,
            kova_binary=Path("__missing_kova__"),
        )
        self.assertEqual(no_kova_rep.matched, 0)
        self.assertEqual(no_kova_rep.inconclusive, 1)
        self.assertNotEqual(no_kova_rep.exit_code(), 0)
        self.assertEqual(len(no_kova_rep.platform_isolated_targets), 1)

    def test_real_kova_8_public_cli_contracts_keel_compat_and_intentional_migrations(self) -> None:
        kova_bin = _discover_kova()
        if kova_bin is None:
            self.skipTest("kova binary not installed")
        report = run_kovasmith_toolchain_compat_suite(
            REPO_ROOT,
            mode="all",
            kova_binary=kova_bin,
            seed=42,
            budget=2,
        )
        self.assertEqual(report.mismatched, 0, f"unexpected C10 regression: {report.to_dict()}")
        self.assertEqual(report.matched, 4)

    def test_fault_injection_distinguishes_semantic_cli_and_migration_regressions(self) -> None:
        kova_bin = _discover_kova()
        if kova_bin is None:
            self.skipTest("kova binary not installed")
        bundle_case = golden_toolchain_compat_cases()[0]
        expected_classes = {
            "fmt_semantic_drift": "SemanticRegression",
            "legacy_keel_ext_broken": "SemanticRegression",
            "json_schema_regression": "PublicInterfaceRegression",
            "c_header_signature_mismatch": "PublicInterfaceRegression",
            "lsp_capability_regression": "PublicInterfaceRegression",
            "intentional_migration_misclassified": "MigrationDrift",
        }
        for fault, expected_cls in expected_classes.items():
            ev = evaluate_toolchain_compat_case(
                REPO_ROOT, kova_bin, bundle_case, fault_mode=fault
            )
            self.assertFalse(ev.passed, f"fault {fault} was not caught")
            self.assertEqual(ev.classification, expected_cls)

        fault_report = run_kovasmith_toolchain_compat_suite(
            REPO_ROOT,
            mode="fuzz",
            budget=1,
            kova_binary=kova_bin,
            fault_mode="fmt_semantic_drift",
        )
        self.assertEqual(fault_report.mismatched, 1)
        verdict = replay_kovasmith_toolchain_compat_failure_bundle(
            REPO_ROOT,
            fault_report.failure_bundles[0],
            fault_mode="fmt_semantic_drift",
            kova_binary=kova_bin,
        )
        self.assertEqual(verdict.verdict, "mismatch")


if __name__ == "__main__":
    unittest.main()
