"""Unit & cross-reference tests for VLD-C02 (KOV-1082): Independent Deterministic Scalar Reference Evaluator."""

from __future__ import annotations

import json
import shutil
import unittest
from pathlib import Path

from vld.kovasmith.evaluator import (
    evaluate_program,
    evaluate_program_with_node_ref,
)
from vld.kovasmith.model import KSProgram

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestC02KovaSmithEvaluator(unittest.TestCase):
    def _load_golden(self) -> list[dict]:
        data = json.loads(
            (REPO_ROOT / "suites" / "kovasmith" / "scalar_golden_cases.v1.json").read_text(encoding="utf-8")
        )
        return list(data["cases"])

    def test_all_twelve_golden_cases_and_external_node_cross_check(self) -> None:
        cases = self._load_golden()
        self.assertEqual(len(cases), 12)
        has_node = bool(shutil.which("node"))

        for item in cases:
            cid = item["case_id"]
            prog = KSProgram.from_dict(item["program"])
            res = evaluate_program(prog, repo_root=REPO_ROOT)
            self.assertEqual(res.outcome, item["expected_outcome"], f"{cid}: {res}")
            if item["expected_outcome"] == "Pass":
                self.assertEqual(res.value_str, item["expected_value_str"], f"{cid}: {res}")
            elif item["expected_outcome"] == "RuntimeTrap":
                self.assertEqual(res.trap, item["expected_trap"], f"{cid}: {res}")

            if has_node:
                node_res = evaluate_program_with_node_ref(REPO_ROOT, prog)
                self.assertEqual(node_res.outcome, res.outcome, f"Node mismatch on {cid}: {node_res} vs {res}")
                self.assertEqual(node_res.value_str, res.value_str, f"Node value mismatch on {cid}")
                self.assertEqual(node_res.trap, res.trap, f"Node trap mismatch on {cid}")

    def test_injected_evaluator_faults_are_detected_against_golden_and_node_ref(self) -> None:
        cases = {c["case_id"]: KSProgram.from_dict(c["program"]) for c in self._load_golden()}

        # 1. Host Python floor-division fault (-17 // 5 == -4, -17 % 5 == 3 -> -397 != -302)
        p_div = cases["golden-01-trunc-toward-zero-div-rem"]
        clean_div = evaluate_program(p_div, repo_root=REPO_ROOT)
        fault_div = evaluate_program(p_div, repo_root=REPO_ROOT, fault_mode="python_floor_div")
        self.assertEqual(clean_div.value_str, "-302")
        self.assertNotEqual(fault_div.value_str, clean_div.value_str)

        # 2. Silent overflow wrap fault (u8 255 + 1 silently wraps to 0 instead of RuntimeTrap)
        p_ovf = cases["golden-03-u8-checked-overflow-trap"]
        clean_ovf = evaluate_program(p_ovf, repo_root=REPO_ROOT)
        fault_ovf = evaluate_program(p_ovf, repo_root=REPO_ROOT, fault_mode="silent_wrap_overflow")
        self.assertEqual(clean_ovf.outcome, "RuntimeTrap")
        self.assertEqual(fault_ovf.outcome, "Pass")
        self.assertEqual(fault_ovf.value_str, "0")

        # 3. Eager non-short-circuit boolean evaluation fault (triggers RHS division_by_zero!)
        p_sc = cases["golden-10-short-circuit-avoids-rhs-div-zero-trap"]
        clean_sc = evaluate_program(p_sc, repo_root=REPO_ROOT)
        fault_sc = evaluate_program(p_sc, repo_root=REPO_ROOT, fault_mode="eager_short_circuit")
        self.assertEqual(clean_sc.outcome, "Pass")
        self.assertEqual(fault_sc.outcome, "RuntimeTrap")
        self.assertEqual(fault_sc.trap, "division_by_zero")

        # 4. Unchecked shift count fault (u8 1 << 8 masks to 1 << 0 == 1 instead of shift_out_of_bounds)
        p_sh = cases["golden-08-shift-out-of-bounds-trap"]
        clean_sh = evaluate_program(p_sh, repo_root=REPO_ROOT)
        fault_sh = evaluate_program(p_sh, repo_root=REPO_ROOT, fault_mode="unchecked_shift")
        self.assertEqual(clean_sh.outcome, "RuntimeTrap")
        self.assertEqual(fault_sh.outcome, "Pass")

    def test_fuel_exhaustion_terminates_deterministically(self) -> None:
        cases = {c["case_id"]: c["program"] for c in self._load_golden()}
        tight = json.loads(json.dumps(cases["golden-11-bounded-loop-call-and-unique-handoff"]))
        tight["fuel_budget"]["max_loop_steps"] = 3
        tight["functions"][1]["body"][2]["max_iters"] = 3
        res = evaluate_program(KSProgram.from_dict(tight), repo_root=REPO_ROOT)
        self.assertEqual(res.outcome, "RuntimeTrap")
        self.assertEqual(res.trap, "fuel_exhausted")


if __name__ == "__main__":
    unittest.main()
