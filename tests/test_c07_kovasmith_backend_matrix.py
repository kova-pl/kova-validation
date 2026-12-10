"""Unit & 5-backend differential tests for VLD-C07 (KOV-1112): Multi-Backend, Opt-Level & Architecture Matrix."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from vld.cli import main
from vld.kovasmith.backend_matrix import evaluate_program_across_backend_matrix
from vld.kovasmith.evaluator import EvalResult, evaluate_program
from vld.kovasmith.model import KSProgram
from vld.oracle import resolve_kova_binary
from vld.receipt import verify_execution_receipt_dict
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.kovasmith_backends import (
    replay_kovasmith_backends_failure_bundle,
    run_kovasmith_backends_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
_MATRIX = "vld.kovasmith.backend_matrix"


def _find_optional_kova_bin() -> Path | None:
    env_bin = os.environ.get("KOVA_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    resolved = resolve_kova_binary()
    if resolved is not None:
        return resolved
    nightly_glob = sorted(Path("/tmp/kova-nightly").glob("kova-*/bin/kova"))
    return nightly_glob[-1] if nightly_glob else None


class TestC07KovaSmithBackendMatrix(unittest.TestCase):
    def setUp(self) -> None:
        golden = json.loads(
            (REPO_ROOT / "suites" / "kovasmith" / "scalar_golden_cases.v1.json").read_text(encoding="utf-8")
        )
        self.prog = KSProgram.from_dict(golden["cases"][0]["program"])

    def test_missing_compiler_leaves_backend_cells_empty(self) -> None:
        cell = evaluate_program_across_backend_matrix(REPO_ROOT, self.prog, kova_binary=None)
        self.assertEqual(cell.verdict, "inconclusive")
        self.assertEqual(cell.backend_observations, {})
        self.assertEqual(cell.reference_observation["outcome"], "Pass")

        with patch("vld.suites.kovasmith_backends.resolve_kova_binary", return_value=None):
            report = run_kovasmith_backends_suite(REPO_ROOT)
        self.assertEqual((report.matched, report.mismatched, report.inconclusive), (0, 0, 5))
        self.assertEqual(report.exit_code(), 2)
        self.assertEqual(report.oracles_used, ("kovasmith-python-scalar-ref",))

    def test_reference_dispute_does_not_count_as_target_execution(self) -> None:
        with (
            patch(f"{_MATRIX}.shutil.which", return_value="/mock/node"),
            patch(f"{_MATRIX}.evaluate_program_with_node_ref") as node,
            patch(f"{_MATRIX}.compile_and_run_kova_program") as native,
            patch(f"{_MATRIX}.compile_and_run_wasm_program") as wasm,
        ):
            node.return_value = EvalResult(outcome="Pass", return_type="i32", value_str="wrong")
            report = run_kovasmith_backends_suite(
                REPO_ROOT, kova_binary=Path(sys.executable), use_node_oracle=True
            )
        self.assertEqual(report.disputed, 5)
        self.assertEqual(report.executed_cases, 0)
        self.assertTrue(all(not case["executed_on_target"] for case in report.to_dict()["case_verdicts"]))
        native.assert_not_called()
        wasm.assert_not_called()

    def test_node_unavailability_is_reported_in_cli_and_receipt(self) -> None:
        with (
            tempfile.TemporaryDirectory() as td,
            patch("shutil.which", return_value=None),
            patch(f"{_MATRIX}.detect_host_architecture", return_value="x86_64"),
            patch("vld.suites.kovasmith_backends.resolve_kova_binary", return_value=Path(sys.executable)),
            patch(f"{_MATRIX}.compile_and_run_kova_program", side_effect=lambda _, prog, **kw: evaluate_program(prog)),
            patch(f"{_MATRIX}.compile_and_run_wasm_program") as wasm,
        ):
            for node_args, expected_code in ((["--use-node"], 2), ([], 0)):
                with self.subTest(node_args=node_args), redirect_stdout(io.StringIO()) as stdout:
                    receipt_path = Path(td) / "receipt.json"
                    self.assertEqual(
                        main(["run", "--suite", "kovasmith_backends", "--receipt-out", str(receipt_path), *node_args]),
                        expected_code,
                    )
                    report = json.loads(stdout.getvalue())
                    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
                    self.assertEqual(report["matched"], 0 if node_args else 5)
                    self.assertEqual(report["inconclusive"], 5 if node_args else 0)
                    for data in (report, receipt):
                        isolated = {entry["target_id"] for entry in data["platform_isolated_targets"]}
                        self.assertIn("wasm32_v8", isolated)
                        self.assertEqual("kovasmith-node-bigint-ref" in isolated, bool(node_args))
                        self.assertNotIn("kova-wasm32-v8", data["oracles_used"])
                        self.assertNotIn("kovasmith-node-bigint-ref", data["oracles_used"])
                        self.assertIn("kova-llvm-o3", data["oracles_used"])
                    self.assertEqual(verify_execution_receipt_dict(receipt), (True, "ok"))
            wasm.assert_not_called()

    def test_native_and_wasm_timeouts_preserve_remaining_cells_and_cases(self) -> None:
        def run_native(_, prog, *, backend_flags, fault_mode):
            if backend_flags == ("--backend=llvm", "-O0"):
                raise subprocess.TimeoutExpired(["kova", "build"], 30)
            return evaluate_program(prog)

        kova = Path(sys.executable)
        with (
            patch(f"{_MATRIX}.shutil.which", side_effect=lambda name: "/mock/node" if name == "node" else None),
            patch(f"{_MATRIX}.detect_host_architecture", return_value="x86_64"),
            patch(f"{_MATRIX}.compile_and_run_kova_program", side_effect=run_native) as native,
            patch(f"{_MATRIX}.compile_and_run_wasm_program", side_effect=subprocess.TimeoutExpired(["node"], 5)),
        ):
            cell = evaluate_program_across_backend_matrix(REPO_ROOT, self.prog, kova_binary=kova, use_node_oracle=False)
            self.assertEqual(cell.verdict, "inconclusive")
            self.assertEqual(cell.backend_observations["llvm_o0"]["outcome"], "Timeout")
            self.assertEqual(cell.backend_observations["wasm32_v8"]["outcome"], "Timeout")
            self.assertEqual(cell.backend_observations["llvm_o3"], cell.reference_observation)
            self.assertEqual(cell.diverging_backends, ())

            report = run_kovasmith_backends_suite(REPO_ROOT, mode="fuzz", budget=2, kova_binary=kova)
            self.assertEqual((report.inconclusive, report.mismatched), (2, 0))
            self.assertEqual(report.executed_cases, 2)
            self.assertEqual(native.call_count, 12)
            self.assertEqual(report.exit_code(), 2)
            self.assertIn("kova-wasm32-v8", report.oracles_used)
            self.assertNotIn("kovasmith-node-bigint-ref", report.oracles_used)
            for verdict in report.to_dict()["case_verdicts"]:
                self.assertIn("backend timeout: llvm_o0, wasm32_v8", verdict["reason"])

    def test_five_real_backends_direct_llvm_o0_o2_o3_and_wasm32_v8_agree_with_independent_oracles(self) -> None:
        kova_bin = _find_optional_kova_bin()
        if kova_bin is None:
            self.skipTest("Kova compiler unavailable")
        has_node = bool(shutil.which("node"))

        corpus_rep = run_kovasmith_backends_suite(
            REPO_ROOT, mode="corpus", kova_binary=kova_bin, use_node_oracle=has_node
        )
        self.assertEqual(corpus_rep.exit_code(), 0, f"backend corpus verdicts: {corpus_rep.case_verdicts}")
        self.assertEqual(corpus_rep.matched, 5)

        fuzz_rep = run_kovasmith_backends_suite(
            REPO_ROOT, mode="fuzz", seed=42, budget=2, kova_binary=kova_bin, use_node_oracle=has_node
        )
        self.assertEqual(fuzz_rep.exit_code(), 0, f"backend fuzz verdicts: {fuzz_rep.case_verdicts}")
        self.assertEqual(fuzz_rep.matched, 2)

    def test_single_backend_wrong_code_and_shared_all_backend_bug_not_masked_by_consensus(self) -> None:
        kova_bin = _find_optional_kova_bin()
        if kova_bin is None:
            self.skipTest("Kova compiler unavailable")
        prog = self.prog

        # 1. Single-backend wrong-code (`llvm_o3` diverges while `direct_o0`, `llvm_o0`, `llvm_o2`, `wasm32_v8` match)
        cell_o3 = evaluate_program_across_backend_matrix(
            REPO_ROOT, prog, kova_binary=kova_bin, fault_mode="llvm_o3_wrong_code"
        )
        self.assertEqual(cell_o3.verdict, "mismatch")
        self.assertEqual(cell_o3.diverging_backends, ("llvm_o3",))

        # 2. Shared wrong-code across ALL 5 Kova backends (`direct_o0 == llvm_o0 == llvm_o2 == llvm_o3 == wasm32_v8`)
        # MUST still be caught fail-closed by the independent reference evaluators!
        cell_shared = evaluate_program_across_backend_matrix(
            REPO_ROOT, prog, kova_binary=kova_bin, fault_mode="all_kova_backends_shared_bug"
        )
        self.assertEqual(cell_shared.verdict, "mismatch")
        self.assertIn("shared_compiler_wrong_code_across_all_backends", cell_shared.reason or "")
        self.assertGreaterEqual(len(cell_shared.diverging_backends), 4)

        # 3. Reference-oracle internal dispute (`python_ref != node_ref`) isolated as `disputed`, not `mismatch`
        if shutil.which("node"):
            cell_disp = evaluate_program_across_backend_matrix(
                REPO_ROOT, prog, kova_binary=kova_bin, use_node_oracle=True, fault_mode="reference_oracle_dispute"
            )
            self.assertEqual(cell_disp.verdict, "disputed")

        # 4. Unsupported feature & cross-arch isolation: never counted as `match`
        samples = json.loads(
            (REPO_ROOT / "suites" / "kovasmith" / "program_model_samples.v1.json").read_text(encoding="utf-8")
        )
        unsup_prog = KSProgram.from_dict(samples["programs"][4]["program"])
        cell_unsup = evaluate_program_across_backend_matrix(REPO_ROOT, unsup_prog, kova_binary=kova_bin)
        self.assertEqual(cell_unsup.verdict, "unsupported")
        self.assertTrue(len(cell_unsup.platform_isolated_targets) >= 1)

        # 5. FailureBundle replay on `llvm_o3_wrong_code`
        fault_rep = run_kovasmith_backends_suite(
            REPO_ROOT, mode="corpus", kova_binary=kova_bin, fault_mode="llvm_o3_wrong_code"
        )
        self.assertGreater(fault_rep.mismatched, 0)
        fb = fault_rep.failure_bundles[0]
        with tempfile.TemporaryDirectory() as td:
            p = write_failure_bundle(fb, Path(td) / "fb-bk.json")
            loaded = load_failure_bundle(p)
            buggy = replay_kovasmith_backends_failure_bundle(
                REPO_ROOT, loaded, fault_mode="llvm_o3_wrong_code", kova_binary=kova_bin
            )
            sig = compute_failure_signature(
                "kovasmith_backends", buggy.verdict, buggy.outcome, buggy.reason or ""
            )
            self.assertEqual(sig, fb.signature)
            clean = replay_kovasmith_backends_failure_bundle(
                REPO_ROOT, loaded, fault_mode="none", kova_binary=kova_bin
            )
            self.assertEqual(clean.verdict, "match")


if __name__ == "__main__":
    unittest.main()
