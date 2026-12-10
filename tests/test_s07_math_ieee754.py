"""Unit & integration tests for VLD-S07 (KOV-1093): IEEE 754-2019, Decimal & Checked Integer differential suite."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vld.comparator import Observation
from vld.oracle import resolve_kova_binary
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.math_ieee754 import (
    evaluate_single_math_case,
    generate_math_case,
    replay_math_failure_bundle,
    run_math_suite,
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


class TestS07MathIeee754(unittest.TestCase):
    def test_generator_determinism(self) -> None:
        c1 = generate_math_case(42, 9)
        c2 = generate_math_case(42, 9)
        self.assertEqual(c1.raw_bytes, c2.raw_bytes)
        self.assertEqual(c1.decision_log, c2.decision_log)

    def test_decimal_overflow_rejects_invalid_syntax_category(self) -> None:
        request = b"decimal\tadd\t79228162514264337593543950335\t1"
        for category, expected in (("invalid_decimal", "mismatch"), ("integer_overflow", "match")):
            with self.subTest(category=category), patch(
                "vld.suites.math_ieee754.execute_json_worker",
                return_value=Observation("kova-std-math", "reject", error_category=category),
            ) as worker:
                result = evaluate_single_math_case(
                    request, target_client=worker, target_oracle_id="kova-std-math",
                )
            self.assertEqual(result.comparator_mode, "typed_structural")
            self.assertEqual(result.verdict, expected)
            if expected == "mismatch":
                self.assertEqual(result.reason, "error_category_mismatch:invalid_decimal vs integer_overflow")

    def test_corpus_and_fuzz_pass_across_4_oracles(self) -> None:
        kova_bin = _find_optional_kova_bin()
        has_node = bool(shutil.which("node"))
        corpus_rep = run_math_suite(
            REPO_ROOT, mode="corpus", kova_binary=kova_bin, use_node_oracle=has_node
        )
        self.assertEqual(corpus_rep.exit_code(), 0, f"non-match: {corpus_rep.case_verdicts}")
        self.assertEqual(corpus_rep.matched, corpus_rep.total_cases)

        fuzz_rep = run_math_suite(
            REPO_ROOT,
            mode="fuzz",
            seed=42,
            budget=45,
            kova_binary=kova_bin,
            use_node_oracle=has_node,
        )
        self.assertEqual(fuzz_rep.exit_code(), 0, f"fuzz non-match: {fuzz_rep.case_verdicts}")
        self.assertEqual(fuzz_rep.matched, 45)

    def test_signed_zero_loss_fault_caught_and_replayed(self) -> None:
        fault_rep = run_math_suite(
            REPO_ROOT,
            mode="corpus",
            target="python-decimal-exact-rational",
            fault_mode="drop_negative_zero",
        )
        self.assertGreater(fault_rep.mismatched, 0)
        fb = fault_rep.failure_bundles[0]
        with tempfile.TemporaryDirectory() as td:
            p = write_failure_bundle(fb, Path(td) / "fb.json")
            loaded = load_failure_bundle(p)
            buggy = replay_math_failure_bundle(REPO_ROOT, loaded, fault_mode="drop_negative_zero")
            sig = compute_failure_signature(
                "math_ieee754", buggy.verdict, buggy.outcome, buggy.reason or ""
            )
            self.assertEqual(sig, fb.signature)
            clean = replay_math_failure_bundle(REPO_ROOT, loaded, fault_mode="none")
            self.assertEqual(clean.verdict, "match")


if __name__ == "__main__":
    unittest.main()
