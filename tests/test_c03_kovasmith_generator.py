"""Unit & real-compiler differential tests for VLD-C03 (KOV-1095): Type-Directed KovaSmith Generator, Kova Emitter & Shrinker."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from vld.kovasmith.emitter import compile_and_run_kova_program, emit_kova_source
from vld.kovasmith.evaluator import evaluate_program
from vld.kovasmith.generator import (
    _program_stmt_count,
    generate_kovasmith_program,
    measure_generation_campaign,
    shrink_kovasmith_program,
)
from vld.kovasmith.model import KSProgram, audit_program_legality
from vld.oracle import resolve_kova_binary
from vld.replay import compute_failure_signature, load_failure_bundle, write_failure_bundle
from vld.suites.kovasmith_scalar import (
    replay_kovasmith_scalar_failure_bundle,
    run_kovasmith_scalar_suite,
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


class TestC03KovaSmithGeneratorEmitter(unittest.TestCase):
    def test_fixed_seed_decision_log_determinism(self) -> None:
        p1, d1, f1 = generate_kovasmith_program(42, 3)
        p2, d2, f2 = generate_kovasmith_program(42, 3)
        self.assertEqual(p1.to_dict(), p2.to_dict())
        self.assertEqual(d1, d2)
        self.assertEqual(f1, f2)
        p_replay, _, _ = generate_kovasmith_program(999, 999, replay_decisions=list(d1))
        self.assertEqual(p1.functions, p_replay.functions)

    def test_golden_corpus_matches_real_kova_compiler_and_node_ref(self) -> None:
        kova_bin = _find_optional_kova_bin()
        has_node = bool(shutil.which("node"))
        rep = run_kovasmith_scalar_suite(
            REPO_ROOT,
            mode="corpus",
            kova_binary=kova_bin,
            use_node_oracle=has_node,
        )
        self.assertEqual(rep.exit_code(), 0, f"golden verdicts: {rep.case_verdicts}")
        self.assertEqual(rep.matched, 12)

        # Cross-verify O2 optimizer agreement on a multi-construct golden case when Kova is present
        if kova_bin is not None:
            golden = json.loads(
                (REPO_ROOT / "suites" / "kovasmith" / "scalar_golden_cases.v1.json").read_text(encoding="utf-8")
            )
            for idx in (0, 1, 10, 11):
                prog = KSProgram.from_dict(golden["cases"][idx]["program"])
                ref = evaluate_program(prog, repo_root=REPO_ROOT)
                o2_res = compile_and_run_kova_program(kova_bin, prog, backend_flags=("-O2",))
                self.assertEqual((o2_res.outcome, o2_res.value_str), (ref.outcome, ref.value_str))

    def test_generation_campaign_100_percent_legality_and_feature_distribution(self) -> None:
        kova_bin = _find_optional_kova_bin()
        campaign = measure_generation_campaign(
            REPO_ROOT,
            seed=42,
            count=10,
            kova_binary=kova_bin,
            use_node_ref=bool(shutil.which("node")),
        )
        self.assertEqual(campaign["static_legality_rate"], 1.0)
        if kova_bin is not None:
            self.assertEqual(campaign["compiler_legality_rate"], 1.0, f"mismatches: {campaign['mismatches']}")
        self.assertEqual(campaign["differential_matched_count"], 10, f"mismatches: {campaign['mismatches']}")
        dist = campaign["feature_distribution"]
        for expected_key in ("bounded_loops", "if_branches", "unique_handoffs"):
            self.assertGreater(dist.get(expected_key, 0), 0, f"missing feature {expected_key} in {dist}")

    def test_wrong_code_fault_shrunk_to_minimal_legal_program_and_replayed(self) -> None:
        kova_bin = _find_optional_kova_bin()
        golden = json.loads(
            (REPO_ROOT / "suites" / "kovasmith" / "scalar_golden_cases.v1.json").read_text(encoding="utf-8")
        )
        loop_prog = KSProgram.from_dict(golden["cases"][10]["program"])
        orig_stmts = _program_stmt_count(loop_prog)

        if kova_bin is not None:
            fault_rep = run_kovasmith_scalar_suite(
                REPO_ROOT,
                mode="corpus",
                kova_binary=kova_bin,
                fault_mode="wrong_code_skip_loop",
            )
            self.assertGreater(fault_rep.mismatched, 0)
            fb = fault_rep.failure_bundles[0]
            shrunk_prog = KSProgram.from_dict(json.loads(bytes.fromhex(fb.input_hex).decode("utf-8")))
            self.assertTrue(audit_program_legality(shrunk_prog, repo_root=REPO_ROOT).is_legal)
            self.assertLess(_program_stmt_count(shrunk_prog), orig_stmts)
            self.assertIn("package main", emit_kova_source(shrunk_prog))

            with tempfile.TemporaryDirectory() as td:
                p = write_failure_bundle(fb, Path(td) / "fb-ks.json")
                loaded = load_failure_bundle(p)
                buggy = replay_kovasmith_scalar_failure_bundle(
                    REPO_ROOT, loaded, fault_mode="wrong_code_skip_loop", kova_binary=kova_bin
                )
                sig = compute_failure_signature(
                    "kovasmith_scalar", buggy.verdict, buggy.outcome, buggy.reason or ""
                )
                self.assertEqual(sig, fb.signature)
                clean = replay_kovasmith_scalar_failure_bundle(
                    REPO_ROOT, loaded, fault_mode="none", kova_binary=kova_bin
                )
                self.assertEqual(clean.verdict, "match")
        else:
            # Pure AST shrinker fallback test if Kova binary absent
            shrunk = shrink_kovasmith_program(
                loop_prog,
                lambda cand: any(s["stmt"] == "bounded_while" for f in cand.functions for s in f.body),
                repo_root=REPO_ROOT,
            )
            self.assertTrue(audit_program_legality(shrunk, repo_root=REPO_ROOT).is_legal)
            self.assertLess(_program_stmt_count(shrunk), orig_stmts)


if __name__ == "__main__":
    unittest.main()
