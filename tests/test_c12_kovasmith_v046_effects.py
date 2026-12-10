"""Tests for VLD-C12 (KOV-1396): KovaSmith 0.4.6 BC-03 Effect Polarity, Uninstantiated Generic @io & Trap Preservation."""

from __future__ import annotations

from pathlib import Path
import unittest

from vld.kovasmith.v046_common import detect_kova_semver, is_kova_046_or_newer, resolve_real_kova
from vld.suites.kovasmith_v046_effects import (
    replay_kovasmith_v046_effects_failure_bundle,
    run_kovasmith_v046_effects_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestC12KovaSmithV046Effects(unittest.TestCase):
    def test_missing_compiler_returns_inconclusive(self) -> None:
        rep = run_kovasmith_v046_effects_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=Path("__missing_kova__"),
        )
        self.assertEqual(rep.matched, 0)
        self.assertEqual(rep.inconclusive, 2)
        self.assertEqual(rep.exit_code(), 2)
        self.assertEqual(rep.platform_isolated_targets[0]["status"], "toolchain_unavailable")

    def test_live_compiler_effects_noop_sink_trap_and_honest_046_gate(self) -> None:
        kova_bin = resolve_real_kova(None)
        if kova_bin is None:
            self.skipTest("kova binary unavailable")
        semver = detect_kova_semver(kova_bin)
        rep = run_kovasmith_v046_effects_suite(
            REPO_ROOT,
            mode="all",
            kova_binary=kova_bin,
            seed=42,
            budget=1,
        )
        self.assertEqual(rep.mismatched, 0, f"unexpected mismatch: {rep.case_verdicts}")
        self.assertEqual(rep.matched, 3)
        if not is_kova_046_or_newer(semver):
            isolated_ids = {item["target_id"] for item in rep.platform_isolated_targets}
            self.assertIn("kova-046-bc03-io-gate", isolated_ids)
            strict_rep = run_kovasmith_v046_effects_suite(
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
            "elide_noop_sink_trap_in_release",
            "wrong_code_release_effect_chain",
            "suppress_effect_diagnostic",
        ):
            rep = run_kovasmith_v046_effects_suite(
                REPO_ROOT,
                mode="fuzz",
                budget=1,
                kova_binary=kova_bin,
                fault_mode=fault,
            )
            self.assertEqual(rep.mismatched, 1, f"fault {fault} not caught")
            verdict = replay_kovasmith_v046_effects_failure_bundle(
                REPO_ROOT, rep.failure_bundles[0], fault_mode=fault, kova_binary=kova_bin
            )
            self.assertEqual(verdict.verdict, "mismatch")
            clean = replay_kovasmith_v046_effects_failure_bundle(
                REPO_ROOT, rep.failure_bundles[0], fault_mode="none", kova_binary=kova_bin
            )
            self.assertEqual(clean.verdict, "match")


if __name__ == "__main__":
    unittest.main()
