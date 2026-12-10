"""Tests for VLD-C15 (KOV-1399): KovaSmith 0.4.6 Scalar Math Intrinsics, Float Bitcasts & Overflow-Safe Bitops."""

from __future__ import annotations

from pathlib import Path
import unittest

from vld.kovasmith.v046_common import detect_kova_semver, is_kova_046_or_newer, resolve_real_kova
from vld.kovasmith.v046_math_float import (
    I64_MAX,
    I64_MIN,
    U64_MAX,
    evaluate_math_float_bit_case_kova,
    f64_to_u64_bits,
    golden_math_float_bit_cases,
    ieee754_total_cmp_f64,
    ref_checked_abs_i64,
    ref_div_euclid_i64,
    ref_isqrt_u64,
    ref_lcm_i64,
    ref_midpoint_i64,
    ref_rem_euclid_i64,
    ref_reverse_bits_u64,
    ref_saturating_abs_i64,
)
from vld.suites.kovasmith_v046_math import (
    replay_kovasmith_v046_math_failure_bundle,
    run_kovasmith_v046_math_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestC15KovaSmithV046Math(unittest.TestCase):
    def test_cleanroom_ieee754_and_overflow_safe_reference_invariants(self) -> None:
        self.assertEqual(f64_to_u64_bits(-0.0), 0x8000000000000000)
        self.assertEqual(ieee754_total_cmp_f64(f64_to_u64_bits(-0.0), f64_to_u64_bits(0.0)), -1)
        self.assertEqual(ref_saturating_abs_i64(I64_MIN), I64_MAX)
        self.assertIsNone(ref_checked_abs_i64(I64_MIN))
        self.assertEqual(ref_midpoint_i64(I64_MIN, I64_MAX), 0)
        self.assertEqual(ref_div_euclid_i64(-7, 3), -3)
        self.assertEqual(ref_rem_euclid_i64(-7, 3), 2)
        self.assertEqual(ref_isqrt_u64(U64_MAX), 0xFFFFFFFF)
        self.assertIsNone(ref_lcm_i64(I64_MAX, I64_MAX - 1))
        self.assertEqual(ref_reverse_bits_u64(1), 0x8000000000000000)

    def test_missing_compiler_returns_inconclusive(self) -> None:
        rep = run_kovasmith_v046_math_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=Path("__missing_kova__"),
        )
        self.assertEqual(rep.matched, 0)
        self.assertEqual(rep.inconclusive, 2)
        self.assertEqual(rep.exit_code(), 2)

    def test_live_4backend_ieee754_and_bitops_parity_plus_fault_replay(self) -> None:
        kova_bin = resolve_real_kova(None)
        if kova_bin is None:
            self.skipTest("kova binary unavailable")
        semver = detect_kova_semver(kova_bin)
        rep = run_kovasmith_v046_math_suite(
            REPO_ROOT,
            mode="all",
            kova_binary=kova_bin,
            seed=42,
            budget=1,
        )
        self.assertEqual(rep.mismatched, 0, f"unexpected C15 mismatch: {rep.case_verdicts}")
        self.assertEqual(rep.matched, 3)

        if not is_kova_046_or_newer(semver):
            isolated_ids = {item["target_id"] for item in rep.platform_isolated_targets}
            self.assertIn("kova-046-float-bitcast-intrinsics", isolated_ids)

        case = golden_math_float_bit_cases()[0]
        self.assertEqual(
            evaluate_math_float_bit_case_kova(kova_bin, case, fault_mode="i64_min_abs_wraparound").outcome,
            "Fail",
        )
        fault_rep = run_kovasmith_v046_math_suite(
            REPO_ROOT,
            mode="fuzz",
            budget=1,
            kova_binary=kova_bin,
            fault_mode="lose_negative_zero_sign_bit",
        )
        self.assertEqual(fault_rep.mismatched, 1)
        verdict = replay_kovasmith_v046_math_failure_bundle(
            REPO_ROOT,
            fault_rep.failure_bundles[0],
            fault_mode="lose_negative_zero_sign_bit",
            kova_binary=kova_bin,
        )
        self.assertEqual(verdict.verdict, "mismatch")


if __name__ == "__main__":
    unittest.main()
