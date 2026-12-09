"""End-to-end tests for KOV-1067 (VLD-F01), KOV-1068 (VLD-F02), KOV-1069 (VLD-F03), and KOV-1260 (PSC-04)."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from vld.case_model import DiagnosticPayload, ValidationCase, evaluate_outcome_contract
from vld.psc04_scheduler import run_psc04_four_stage_gate
from vld.toolchain_probe import build_isolated_execution_env, load_toolchain_lock, probe_toolchain_environment

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestKovaValidationFoundation(unittest.TestCase):
    def test_psc04_four_stage_gate_passes_on_c0_c9_union(self) -> None:
        res = run_psc04_four_stage_gate(REPO_ROOT, target_branch="exp/all-c0-c12-union")
        self.assertTrue(res["gate_passed"], res)
        self.assertEqual(res["total_cases"], 14)
        self.assertEqual(res["matched_cases"], 14)
        self.assertTrue(res["isolation"]["isolated"])

    def test_vld_f02_never_coerces_unsupported_to_pass(self) -> None:
        case = ValidationCase(
            case_id="VLD-C1-UNSUP-CHECK",
            contract_id="C1",
            topic_id="T4",
            visibility="public",
            paired_public_case_id=None,
            required_capabilities=("cap.vom_readonly_bind",),
            expected_phase="sema",
            expected_outcome="Pass",
            expected_diag_code=None,
            required_diag_tier="NONE",
            source_kova="fn ok() -> i64 { return 1 }",
        )
        rec = evaluate_outcome_contract(
            case,
            available_capabilities=set(),
            observed_outcome="Pass",
            diagnostic=None,
            toolchain_lock_sha256="a" * 64,
            cache_namespace=".keel-cache/exp-test",
        )
        self.assertEqual(rec["observed_outcome"], "Unsupported")
        self.assertFalse(rec["verdict_matched"])
        self.assertIn("missing_capabilities:cap.vom_readonly_bind", rec["rejection_reason"])

    def test_vld_f02_rejects_terse_d1_diagnostic_when_d3_required(self) -> None:
        case = ValidationCase(
            case_id="VLD-C7-D1-REJECT",
            contract_id="C7",
            topic_id="T1",
            visibility="public",
            paired_public_case_id=None,
            required_capabilities=("cap.t1_syntax_s01_s08",),
            expected_phase="hir_facts",
            expected_outcome="CompileReject",
            expected_diag_code="E0975",
            required_diag_tier="D3_VERIFIED_MINIMAL_REPAIR_HINT",
            source_kova="fn bad() { lock_guard_held_across_may_suspend() }",
        )
        terse_d1 = DiagnosticPayload(
            code="E0975",
            violated_hir_fact="",
            counterexample="",
            verified_minimal_repair_hint="",
        )
        rec = evaluate_outcome_contract(
            case,
            available_capabilities={"cap.t1_syntax_s01_s08"},
            observed_outcome="CompileReject",
            diagnostic=terse_d1,
            toolchain_lock_sha256="b" * 64,
            cache_namespace=".keel-cache/exp-r7",
        )
        self.assertFalse(rec["verdict_matched"])
        self.assertIn("diag_tier_insufficient", rec["rejection_reason"])

    def test_vld_f03_toolchain_lock_and_cache_isolation(self) -> None:
        lock_path = REPO_ROOT / "locks" / "toolchain-baseline.v1.json"
        lock_data, digest = load_toolchain_lock(lock_path)
        self.assertEqual(len(digest), 64)
        self.assertEqual(
            lock_data["stage0_artifacts"]["linux-x86_64"]["sha256"],
            "53b689d98754268c69eba448460cc6a12c3ee6a4642cd171f75154e83bf3564c",
        )
        with self.assertRaises(ValueError):
            build_isolated_execution_env(lock_data, "main")
        probe = probe_toolchain_environment(lock_path, target_branch="exp/r1-vom-readonly-bind")
        self.assertEqual(probe["cache_namespace"], ".keel-cache/exp-r1-vom-readonly-bind")
        self.assertEqual(probe["available_capabilities"], ["cap.vom_readonly_bind"])

    def test_vld_f01_detects_held_out_leak_and_corpus_tampering(self) -> None:
        leak_res = run_psc04_four_stage_gate(
            REPO_ROOT,
            target_branch="exp/all-c0-c12-union",
            worker_visible_text="worker cached prompt leaked Account_HO_991 token",
        )
        self.assertFalse(leak_res["gate_passed"])
        self.assertEqual(leak_res["failure_stage"], "Stage2_HeldOutLeakage")

        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp) / "vld"
            shutil.copytree(REPO_ROOT, clone_dir, ignore=shutil.ignore_patterns(".git", "__pycache__"))

            def tamper() -> None:
                p = clone_dir / "suites" / "public" / "c0_c9_public_cases.json"
                p.write_text(p.read_text(encoding="utf-8") + "\n", encoding="utf-8")

            tamper_res = run_psc04_four_stage_gate(
                clone_dir,
                target_branch="exp/all-c0-c12-union",
                post_worker_tamper_hook=tamper,
            )
            self.assertFalse(tamper_res["gate_passed"])
            self.assertEqual(tamper_res["failure_stage"], "Stage2_CorpusTamperDetected")


if __name__ == "__main__":
    unittest.main()
