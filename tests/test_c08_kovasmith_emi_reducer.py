"""Unit & real-compiler tests for VLD-C08 (KOV-1113): Metamorphic / EMI Transformations & KovaSmithReducer."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from vld.kovasmith.emi_reducer import (
    KovaSmithReducer,
    PreconditionError,
    check_transform_preconditions,
)
from vld.kovasmith.generator import _program_stmt_count, generate_kovasmith_program
from vld.kovasmith.model import KSProgram, audit_program_legality
from vld.oracle import resolve_kova_binary
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.kovasmith_emi import (
    replay_kovasmith_emi_failure_bundle,
    run_kovasmith_emi_suite,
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


class TestC08KovaSmithEmiReducer(unittest.TestCase):
    def test_precondition_checker_rejects_float_overflow_unique_dup_and_live_emi_mutations(self) -> None:
        prog, _, _ = generate_kovasmith_program(42, 0)

        with self.assertRaises(PreconditionError):
            check_transform_preconditions(prog, "overflow_unsafe_add_sub")

        with self.assertRaises(PreconditionError):
            check_transform_preconditions(
                prog,
                "overflow_safe_identity",
                target_expr={"kind": "const", "type": "f64", "value": -0.0},
            )

        with self.assertRaises(PreconditionError):
            check_transform_preconditions(
                prog,
                "overflow_safe_identity",
                target_expr={"kind": "move_var", "type": "KsToken", "name": "tok"},
            )

        with self.assertRaises(PreconditionError):
            check_transform_preconditions(prog, "emi_dead_branch_inject", branch_was_executed=True)

    def test_five_metamorphic_and_emi_variants_including_multi_file_split_match_kova_o2(self) -> None:
        kova_bin = _find_optional_kova_bin()
        corpus_rep = run_kovasmith_emi_suite(REPO_ROOT, mode="corpus", kova_binary=kova_bin)
        self.assertEqual(corpus_rep.exit_code(), 0, f"EMI corpus verdicts: {corpus_rep.case_verdicts}")
        self.assertEqual(corpus_rep.matched, 2)

        fuzz_rep = run_kovasmith_emi_suite(
            REPO_ROOT, mode="fuzz", seed=42, budget=2, kova_binary=kova_bin
        )
        self.assertEqual(fuzz_rep.exit_code(), 0, f"EMI fuzz verdicts: {fuzz_rep.case_verdicts}")
        self.assertEqual(fuzz_rep.matched, 2)

    def test_emi_miscompile_and_split_package_fault_reduced_preserving_legality_and_signature(self) -> None:
        kova_bin = _find_optional_kova_bin()
        golden = json.loads(
            (REPO_ROOT / "suites" / "kovasmith" / "scalar_golden_cases.v1.json").read_text(encoding="utf-8")
        )
        orig_loop_prog = KSProgram.from_dict(golden["cases"][10]["program"])
        orig_stmts = _program_stmt_count(orig_loop_prog)

        fault_rep = run_kovasmith_emi_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=kova_bin,
            fault_mode="emi_variant_miscompile",
        )
        self.assertEqual(fault_rep.mismatched, 2)
        fb = fault_rep.failure_bundles[1]
        reduced_prog = KSProgram.from_dict(json.loads(bytes.fromhex(fb.input_hex).decode("utf-8")))
        self.assertTrue(audit_program_legality(reduced_prog, repo_root=REPO_ROOT).is_legal)
        self.assertLess(_program_stmt_count(reduced_prog), orig_stmts)

        reducer = KovaSmithReducer(repo_root=REPO_ROOT)
        red_res = reducer.reduce(
            orig_loop_prog,
            lambda cand: "sig_any_legal" if audit_program_legality(cand, repo_root=REPO_ROOT).is_legal else None,
            target_signature="sig_any_legal",
        )
        self.assertEqual(red_res.reduced_stmt_count, 1)
        self.assertIn("package main", red_res.minimized_kova_source)

        with tempfile.TemporaryDirectory() as td:
            p = write_failure_bundle(fb, Path(td) / "fb-emi.json")
            loaded = load_failure_bundle(p)
            buggy = replay_kovasmith_emi_failure_bundle(
                REPO_ROOT, loaded, fault_mode="emi_variant_miscompile", kova_binary=kova_bin
            )
            sig = compute_failure_signature(
                "kovasmith_emi", buggy.verdict, buggy.outcome, buggy.reason or ""
            )
            self.assertEqual(sig, fb.signature)
            clean = replay_kovasmith_emi_failure_bundle(
                REPO_ROOT, loaded, fault_mode="none", kova_binary=kova_bin
            )
            self.assertEqual(clean.verdict, "match")


if __name__ == "__main__":
    unittest.main()
