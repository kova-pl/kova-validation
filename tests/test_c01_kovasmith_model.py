"""Unit tests for VLD-C01 (KOV-1071): KovaSmith Program Model, Support Matrix & Independent Legality Auditor."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from vld.kovasmith.model import (
    KSProgram,
    audit_kovasmith_model_and_matrix,
    audit_program_legality,
    audit_reference_evaluator_defects,
    int_bounds,
    is_lossless_cast,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestC01KovaSmithModel(unittest.TestCase):
    def test_matrix_samples_and_reference_defect_self_test(self) -> None:
        summary = audit_kovasmith_model_and_matrix(REPO_ROOT)
        self.assertEqual(summary["status"], "ok")
        self.assertEqual(summary["legal_samples_verified"], 1)
        self.assertEqual(summary["illegal_samples_rejected"], 3)
        self.assertEqual(summary["unsupported_samples_isolated"], 1)
        self.assertTrue(summary["reference_defect_self_test"]["all_defects_caught"])

    def test_lossless_cast_lattice_and_integer_bounds(self) -> None:
        self.assertEqual(int_bounds("i8"), (-128, 127))
        self.assertEqual(int_bounds("u8"), (0, 255))
        self.assertTrue(is_lossless_cast("u8", "i16"))
        self.assertTrue(is_lossless_cast("i16", "i64"))
        self.assertTrue(is_lossless_cast("i32", "f64"))
        self.assertFalse(is_lossless_cast("u8", "i8"))
        self.assertFalse(is_lossless_cast("i64", "u64"))
        self.assertFalse(is_lossless_cast("i64", "f64"))

    def test_leaked_unique_immutability_and_no_suspend_caught_independently(self) -> None:
        samples = json.loads(
            (REPO_ROOT / "suites" / "kovasmith" / "program_model_samples.v1.json").read_text(encoding="utf-8")
        )
        legal_dict = copy.deepcopy(samples["programs"][0]["program"])

        # 1. Leak `@unique` resource `t` by returning `acc` directly without consuming `t`
        leaked = copy.deepcopy(legal_dict)
        leaked["functions"][1]["body"][-1] = {
            "stmt": "return",
            "value": {"kind": "var", "name": "acc", "type": "i64"},
        }
        rep_leak = audit_program_legality(KSProgram.from_dict(leaked), repo_root=REPO_ROOT)
        self.assertEqual(rep_leak.status, "illegal")
        self.assertIn("leaked_unique_resource", {v.rule_id for v in rep_leak.violations})

        # 2. Mutate immutable variable
        immut = copy.deepcopy(legal_dict)
        immut["functions"][1]["body"][0]["mutable"] = False
        rep_immut = audit_program_legality(KSProgram.from_dict(immut), repo_root=REPO_ROOT)
        self.assertEqual(rep_immut.status, "illegal")
        self.assertIn("immutability_violation", {v.rule_id for v in rep_immut.violations})

        # 3. `@no_suspend` violation across call graph
        ns_bad = copy.deepcopy(legal_dict)
        ns_bad["functions"][0]["effects"]["no_suspend"] = False
        rep_ns = audit_program_legality(KSProgram.from_dict(ns_bad), repo_root=REPO_ROOT)
        self.assertEqual(rep_ns.status, "illegal")
        self.assertIn("no_suspend_violation", {v.rule_id for v in rep_ns.violations})

    def test_unsupported_feature_never_counted_as_legal(self) -> None:
        samples = json.loads(
            (REPO_ROOT / "suites" / "kovasmith" / "program_model_samples.v1.json").read_text(encoding="utf-8")
        )
        unsup_prog = KSProgram.from_dict(samples["programs"][4]["program"])
        rep = audit_program_legality(unsup_prog, repo_root=REPO_ROOT)
        self.assertEqual(rep.status, "unsupported")
        self.assertFalse(rep.is_legal)
        self.assertTrue(audit_reference_evaluator_defects()["all_defects_caught"])


if __name__ == "__main__":
    unittest.main()
