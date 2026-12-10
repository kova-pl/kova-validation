"""Tests for VLD-C11 (KOV-1120): KovaSmith Distribution, EMI, Oracle Independence & Mutation Study."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import shutil
import unittest

from vld.cli import main as vld_main
from vld.kovasmith.evaluation import (
    audit_kovasmith_import_independence,
    evaluate_kovasmith_v1,
)
from vld.oracle import resolve_kova_binary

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


class TestC11KovaSmithEvaluation(unittest.TestCase):
    def test_adr_0003_raw_data_zero_coupling_and_missing_compiler_inconclusive(self) -> None:
        adr_path = REPO_ROOT / "adr" / "ADR-0003-kovasmith-distribution-emi-oracle-mutation-study.md"
        self.assertTrue(adr_path.is_file())
        content = adr_path.read_text(encoding="utf-8")
        for required_heading in (
            "## 1. 背景与动机",
            "## 2. 核心设计方案与四范式受控实验对比",
            "## 3. 实测数据、已确认上游真实缺陷与 8 类全栈变异评估结果",
            "## 4. 备选方案与否决理由",
            "## 5. 验收门禁与后续演进方向",
        ):
            self.assertIn(required_heading, content)

        raw_data_path = REPO_ROOT / "suites" / "kovasmith" / "c11_evaluation_raw_data.v1.json"
        self.assertTrue(raw_data_path.is_file())
        raw_data = json.loads(raw_data_path.read_text(encoding="utf-8"))
        self.assertEqual(raw_data["status"], "ok")
        self.assertEqual(
            set(raw_data["strategy_comparison"]["regimes"].keys()),
            {"grammar_only", "type_directed", "coverage_guided", "metamorphic_emi"},
        )
        self.assertEqual(raw_data["confirmed_upstream_findings"]["unique_confirmed_count"], 3)

        indep = audit_kovasmith_import_independence(REPO_ROOT)
        self.assertTrue(indep["zero_compiler_code_coupling"])
        self.assertGreaterEqual(indep["module_count"], 10)

        inconc = evaluate_kovasmith_v1(
            REPO_ROOT,
            seed=42,
            sample_size=12,
            kova_binary=Path("__missing_kova__"),
        )
        self.assertEqual(inconc["status"], "inconclusive")

    def test_cli_and_full_kovasmith_v1_4regime_emi_independence_and_8_mutant_kill_score(self) -> None:
        kova_bin = _discover_kova()
        if kova_bin is None:
            self.skipTest("kova binary not installed")
        argv = ["evaluate-kovasmith", "--seed", "42", "--sample-size", "36", "--toolchain", str(kova_bin)]
        if shutil.which("node"):
            argv.append("--use-node")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = vld_main(argv)
        report = json.loads(buf.getvalue())
        self.assertEqual(rc, 0, f"CLI evaluate-kovasmith failed: {report}")
        self.assertEqual(report["status"], "ok", f"C11 evaluation failed: {report}")

        regimes = report["strategy_comparison"]["regimes"]
        self.assertEqual(regimes["type_directed"]["legality_rate"], 1.0)
        self.assertGreater(
            regimes["type_directed"]["legality_rate"],
            regimes["grammar_only"]["legality_rate"],
        )
        self.assertGreater(regimes["type_directed"]["effective_valid_tests_per_cpu_hour"], 0)
        self.assertGreater(regimes["metamorphic_emi"]["valid_variants_evaluated"], 0)
        self.assertGreater(regimes["metamorphic_emi"]["effective_valid_tests_per_cpu_hour"], 0)
        self.assertFalse(regimes["coverage_guided"]["can_claim_on_uninstrumented_nightly"])

        dist = report["distribution_metrics"]
        self.assertEqual(dist["static_legality_rate"], 1.0)
        self.assertEqual(dist["scalar_types_covered_count"], 10)
        self.assertGreaterEqual(dist["construct_entropy_bits"], 2.0)
        self.assertEqual(dist["total_negative_diagnostic_families"], 12)

        emi = report["emi_metrics"]
        self.assertTrue(emi["equivalence_family_all_matched"])
        self.assertEqual(emi["valid_variants_count"], 5)
        self.assertEqual(emi["illegal_preconditions_rejected_rate"], 1.0)
        self.assertTrue(emi["kov26_reducer_contract"]["reduced_is_legal"])

        indep = report["oracle_independence_metrics"]
        self.assertTrue(indep["zero_compiler_code_coupling"])
        self.assertEqual(indep["python_vs_node_agreement_rate"], 1.0)
        self.assertTrue(indep["shared_frontend_bug_caught_against_5_backends"])

        mut = report["mutation_metrics"]
        self.assertEqual(mut["false_positives"], 0)
        self.assertEqual(mut["mutants_total"], 8)
        self.assertEqual(mut["mutants_killed"], 8)
        self.assertEqual(mut["mutation_score"], 1.0)
        self.assertEqual(mut["minimized_reproduction_rate"], 1.0)
        self.assertEqual(mut["unique_failure_signatures"], 8)


if __name__ == "__main__":
    unittest.main()
