"""Tests for VLD-C13 (KOV-1397): KovaSmith 0.4.6 Coroutine Borrow, Frame Init & Branch Cleanup Verifier Differential."""

from __future__ import annotations

from pathlib import Path
import unittest

from vld.kovasmith.v046_common import detect_kova_semver, is_kova_046_or_newer, resolve_real_kova
from vld.suites.kovasmith_v046_coro import (
    replay_kovasmith_v046_coro_failure_bundle,
    run_kovasmith_v046_coro_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestC13KovaSmithV046Coro(unittest.TestCase):
    def test_missing_compiler_returns_inconclusive(self) -> None:
        rep = run_kovasmith_v046_coro_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=Path("__missing_kova__"),
        )
        self.assertEqual(rep.matched, 0)
        self.assertEqual(rep.inconclusive, 2)
        self.assertEqual(rep.exit_code(), 2)

    def test_live_dual_coro_o0_o2_parity_and_046_gate(self) -> None:
        kova_bin = resolve_real_kova(None)
        if kova_bin is None:
            self.skipTest("kova binary unavailable")
        semver = detect_kova_semver(kova_bin)
        rep = run_kovasmith_v046_coro_suite(
            REPO_ROOT,
            mode="all",
            kova_binary=kova_bin,
            seed=42,
            budget=1,
        )
        self.assertEqual(rep.mismatched, 0, f"unexpected coro mismatch: {rep.case_verdicts}")
        self.assertEqual(rep.matched, 3)
        if not is_kova_046_or_newer(semver):
            isolated_ids = {item["target_id"] for item in rep.platform_isolated_targets}
            self.assertIn("kova-046-coro-borrow-frame-verifier", isolated_ids)
            strict_rep = run_kovasmith_v046_coro_suite(
                REPO_ROOT,
                mode="corpus",
                kova_binary=kova_bin,
                require_v046=True,
            )
            self.assertEqual(strict_rep.matched, 0)
            self.assertEqual(strict_rep.inconclusive, 2)
            self.assertEqual(strict_rep.exit_code(), 2)

    def test_fault_injections_and_replay(self) -> None:
        kova_bin = resolve_real_kova(None)
        if kova_bin is None:
            self.skipTest("kova binary unavailable")
        for fault in (
            "coro_stackless_o2_frame_clobber",
            "branch_cleanup_leak_across_arms",
            "accept_live_borrow_across_yield",
        ):
            rep = run_kovasmith_v046_coro_suite(
                REPO_ROOT,
                mode="fuzz",
                budget=1,
                kova_binary=kova_bin,
                fault_mode=fault,
            )
            self.assertEqual(rep.mismatched, 1, f"fault {fault} not caught")
            verdict = replay_kovasmith_v046_coro_failure_bundle(
                REPO_ROOT, rep.failure_bundles[0], fault_mode=fault, kova_binary=kova_bin
            )
            self.assertEqual(verdict.verdict, "mismatch")
            clean = replay_kovasmith_v046_coro_failure_bundle(
                REPO_ROOT, rep.failure_bundles[0], fault_mode="none", kova_binary=kova_bin
            )
            self.assertEqual(clean.verdict, "match")


if __name__ == "__main__":
    unittest.main()
