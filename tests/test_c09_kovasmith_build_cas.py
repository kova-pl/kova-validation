"""Tests for VLD-C09 (KOV-1114): Build Graph, Incremental Compilation, CAS & Bootstrap Differential."""

from __future__ import annotations

from pathlib import Path
import shutil
import unittest

from vld.kovasmith.build_cas import (
    eval_build_graph_reference,
    evaluate_build_graph_cas_case,
    golden_build_graph_specs,
    normalize_build_metadata,
    parse_make_depfile,
    probe_stage0_bootstrap_status,
)
from vld.oracle import resolve_kova_binary
from vld.suites.kovasmith_build_cas import (
    replay_kovasmith_build_cas_failure_bundle,
    run_kovasmith_build_cas_suite,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _discover_kova() -> Path | None:
    found = resolve_kova_binary(None)
    if found is not None:
        return found
    for candidate in sorted(Path("/tmp/kova-nightly").glob("*/bin/kova")):
        if candidate.is_file():
            return candidate
    which = shutil.which("kova")
    return Path(which) if which else None


class TestC09KovaSmithBuildCas(unittest.TestCase):
    def test_depfile_parser_worktree_normalizer_and_missing_compiler_inconclusive(self) -> None:
        target, deps = parse_make_depfile(
            "/tmp/wt_a/app: /tmp/wt_a/src/leaf_a.kova \\\n  /tmp/wt_a/src/mid_left.kova /tmp/wt_a/src/main.kova\n"
        )
        self.assertEqual(target, "/tmp/wt_a/app")
        self.assertEqual(len(deps), 3)

        norm_a = normalize_build_metadata(
            depfile_text="/tmp/wt_a/app: /tmp/wt_a/src/leaf_a.kova /tmp/wt_a/src/main.kova\n",
            worktree_root=Path("/tmp/wt_a"),
            test_json={"schema_version": 1, "status": "ok", "coverage": {"window": {"start_mono_ns": 100}}, "data": {"exit_code": 0, "output": "[PASS]\n"}},
        )
        norm_b = normalize_build_metadata(
            depfile_text="/tmp/wt_b/app: /tmp/wt_b/src/main.kova /tmp/wt_b/src/leaf_a.kova\n",
            worktree_root=Path("/tmp/wt_b"),
            test_json={"schema_version": 1, "status": "ok", "coverage": {"window": {"start_mono_ns": 999999}}, "data": {"exit_code": 0, "output": "[PASS]\n"}},
        )
        self.assertEqual(norm_a, norm_b)

        lock_status = probe_stage0_bootstrap_status(REPO_ROOT)
        self.assertEqual(lock_status["stage0_release_tag"], "v0.4.3")
        self.assertIn("linux-x86_64", lock_status["platforms_locked"])

        spec = golden_build_graph_specs()[0]
        self.assertNotEqual(
            eval_build_graph_reference(spec, use_mutated_leaf_a=False),
            eval_build_graph_reference(spec, use_mutated_leaf_a=True),
        )

        no_kova_rep = run_kovasmith_build_cas_suite(
            REPO_ROOT,
            mode="fuzz",
            budget=1,
            kova_binary=Path("__missing_kova__"),
        )
        self.assertEqual(no_kova_rep.matched, 0)
        self.assertEqual(no_kova_rep.inconclusive, 1)
        self.assertNotEqual(no_kova_rep.exit_code(), 0)
        self.assertEqual(len(no_kova_rep.platform_isolated_targets), 1)

    def test_real_kova_incremental_cas_add_rename_delete_worktree_and_stage1_pipeline(self) -> None:
        kova_bin = _discover_kova()
        if kova_bin is None:
            self.skipTest("kova binary not installed")
        report = run_kovasmith_build_cas_suite(
            REPO_ROOT,
            mode="all",
            kova_binary=kova_bin,
            seed=42,
            budget=1,
        )
        self.assertEqual(report.mismatched, 0, f"unexpected C09 failure: {report.to_dict()}")
        self.assertEqual(report.matched, 3)

    def test_fault_injection_detects_stale_cas_depfile_and_corrupted_blob(self) -> None:
        kova_bin = _discover_kova()
        if kova_bin is None:
            self.skipTest("kova binary not installed")
        spec = golden_build_graph_specs()[0]
        for fault in (
            "stale_cas_false_hit",
            "depfile_missing_edge",
            "cas_corruption_undetected",
            "stale_cache_masked_diagnostic",
        ):
            ev = evaluate_build_graph_cas_case(
                kova_bin,
                spec,
                repo_root=REPO_ROOT,
                fault_mode=fault,
                verify_module_add_rename_delete=False,
                verify_cas_corruption=(fault == "cas_corruption_undetected"),
                verify_bootstrap_matrix=False,
            )
            self.assertFalse(ev.passed, f"fault {fault} was not detected")

        fault_report = run_kovasmith_build_cas_suite(
            REPO_ROOT,
            mode="fuzz",
            budget=1,
            kova_binary=kova_bin,
            fault_mode="stale_cas_false_hit",
        )
        self.assertEqual(fault_report.mismatched, 1)
        bundle = fault_report.failure_bundles[0]
        verdict = replay_kovasmith_build_cas_failure_bundle(
            REPO_ROOT,
            bundle,
            fault_mode="stale_cas_false_hit",
            kova_binary=kova_bin,
        )
        self.assertEqual(verdict.verdict, "mismatch")


if __name__ == "__main__":
    unittest.main()
