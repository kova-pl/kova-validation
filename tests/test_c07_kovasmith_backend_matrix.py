"""Unit & 5-backend differential tests for VLD-C07 (KOV-1112): Multi-Backend, Opt-Level & Architecture Matrix."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from vld.kovasmith.backend_matrix import evaluate_program_across_backend_matrix
from vld.kovasmith.model import KSProgram
from vld.oracle import resolve_kova_binary
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.kovasmith_backends import (
    replay_kovasmith_backends_failure_bundle,
    run_kovasmith_backends_suite,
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


class TestC07KovaSmithBackendMatrix(unittest.TestCase):
    def test_five_real_backends_direct_llvm_o0_o2_o3_and_wasm32_v8_agree_with_independent_oracles(self) -> None:
        kova_bin = _find_optional_kova_bin()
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
        golden = json.loads(
            (REPO_ROOT / "suites" / "kovasmith" / "scalar_golden_cases.v1.json").read_text(encoding="utf-8")
        )
        prog = KSProgram.from_dict(golden["cases"][0]["program"])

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
