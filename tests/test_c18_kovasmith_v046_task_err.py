"""Tests for VLD-C18 (KOV-1401): KovaSmith 0.4.6 Inheritable Task Locals & Implicit Err Propagation Breadcrumbs."""

from __future__ import annotations

from pathlib import Path
import unittest

from vld.kovasmith.v046_common import detect_kova_semver, is_kova_046_or_newer, resolve_real_kova
from vld.kovasmith.v046_task_err import (
    evaluate_task_local_err_case_kova,
    golden_task_local_err_cases,
)
from vld.suites.kovasmith_v046_task_err import (
    replay_kovasmith_v046_task_err_failure_bundle,
    run_kovasmith_v046_task_err_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestC18KovaSmithV046TaskErr(unittest.TestCase):
    def test_missing_compiler_returns_inconclusive(self) -> None:
        rep = run_kovasmith_v046_task_err_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=Path("__missing_kova__"),
        )
        self.assertEqual(rep.matched, 0)
        self.assertEqual(rep.inconclusive, 2)
        self.assertEqual(rep.exit_code(), 2)

    def test_live_4pipeline_implicit_err_unwind_and_fault_replay(self) -> None:
        kova_bin = resolve_real_kova(None)
        if kova_bin is None:
            self.skipTest("kova binary unavailable")
        semver = detect_kova_semver(kova_bin)
        rep = run_kovasmith_v046_task_err_suite(
            REPO_ROOT,
            mode="all",
            kova_binary=kova_bin,
            seed=42,
            budget=1,
        )
        self.assertEqual(rep.mismatched, 0, f"unexpected C18 mismatch: {rep.case_verdicts}")
        self.assertEqual(rep.matched, 3)

        if not is_kova_046_or_newer(semver):
            isolated_ids = {item["target_id"] for item in rep.platform_isolated_targets}
            self.assertIn("kova-046-task-local-and-err-breadcrumbs", isolated_ids)
            strict_rep = run_kovasmith_v046_task_err_suite(
                REPO_ROOT,
                mode="corpus",
                kova_binary=kova_bin,
                require_v046=True,
            )
            self.assertEqual(strict_rep.inconclusive, 2)
            self.assertEqual(strict_rep.exit_code(), 2)

        case = golden_task_local_err_cases()[0]
        self.assertEqual(
            evaluate_task_local_err_case_kova(
                kova_bin, case, fault_mode="unwind_defer_skipped_on_qmark"
            ).outcome,
            "Fail",
        )
        fault_rep = run_kovasmith_v046_task_err_suite(
            REPO_ROOT,
            mode="fuzz",
            budget=1,
            kova_binary=kova_bin,
            fault_mode="release_inline_drops_tail_err",
        )
        self.assertEqual(fault_rep.mismatched, 1)
        verdict = replay_kovasmith_v046_task_err_failure_bundle(
            REPO_ROOT,
            fault_rep.failure_bundles[0],
            fault_mode="release_inline_drops_tail_err",
            kova_binary=kova_bin,
        )
        self.assertEqual(verdict.verdict, "mismatch")


if __name__ == "__main__":
    unittest.main()
