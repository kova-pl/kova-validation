"""Unit tests for VLD-F10 (KOV-1081): Coverage-Guided Fuzz Engine Evaluation & Fail-Closed Signal Honesty."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from vld.coverage_eval import (
    DEFAULT_ADAPTER_SPECS,
    FuzzEngineAdapterSpec,
    probe_binary_edge_instrumentation,
    run_coverage_engine_evaluation,
)
from vld.oracle import resolve_kova_binary


class TestF10CoverageEval(unittest.TestCase):
    def test_fail_closed_forbids_coverage_guided_claim_without_edge_feedback(self) -> None:
        for spec in DEFAULT_ADAPTER_SPECS.values():
            spec.validate()

        # Source coverage (InstrProf) MUST NOT claim coverage-guided fuzzing
        dishonest_instrprof = FuzzEngineAdapterSpec(
            adapter_id="bad-instrprof",
            c_abi_entrypoint="kvld",
            signal_kind="source_coverage",
            production_build_overhead_pct=0.0,
            external_dependencies=(),
            supports_coverage_guided_claim=True,
        )
        with self.assertRaises(ValueError):
           dishonest_instrprof.validate()

        # Non-zero production build overhead MUST fail closed
        overhead_spec = FuzzEngineAdapterSpec(
            adapter_id="bad-overhead",
            c_abi_entrypoint="LLVMFuzzerTestOneInput",
            signal_kind="edge_feedback",
            production_build_overhead_pct=3.5,
            external_dependencies=(),
            supports_coverage_guided_claim=True,
        )
        with self.assertRaises(ValueError):
            overhead_spec.validate()

    def test_binary_probe_distinguishes_uninstrumented_instrprof_and_sancov(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_plain = Path(tmp) / "plain.bin"
            p_plain.write_bytes(b"\x7fELFplain-production-binary")
            res_plain = probe_binary_edge_instrumentation(p_plain)
            self.assertEqual(res_plain["signal_kind"], "none")
            self.assertFalse(res_plain["can_claim_coverage_guided"])

            p_prof = Path(tmp) / "instrprof.bin"
            p_prof.write_bytes(b"\x7fELF__llvm_prf_cnts")
            res_prof = probe_binary_edge_instrumentation(p_prof)
            self.assertEqual(res_prof["signal_kind"], "source_coverage")
            self.assertFalse(res_prof["can_claim_coverage_guided"])

            p_sancov = Path(tmp) / "sancov.bin"
            p_sancov.write_bytes(b"\x7fELF__sanitizer_cov_trace_pc_guard")
            res_sancov = probe_binary_edge_instrumentation(p_sancov)
            self.assertEqual(res_sancov["signal_kind"], "edge_feedback")
            self.assertTrue(res_sancov["can_claim_coverage_guided"])

        # Also probe real kova nightly binary when installed
        nightly_glob = sorted(Path("/tmp/kova-nightly").glob("kova-*/bin/kova"))
        kova_bin = Path(os.environ["KOVA_BIN"]) if os.environ.get("KOVA_BIN") else (resolve_kova_binary() or (nightly_glob[-1] if nightly_glob else None))
        if kova_bin and kova_bin.is_file():
            live_probe = probe_binary_edge_instrumentation(kova_bin)
            self.assertEqual(live_probe["signal_kind"], "none")
            self.assertFalse(live_probe["can_claim_coverage_guided"])

    def test_fixed_budget_benchmark_shows_edge_feedback_and_grammar_advantage(self) -> None:
        report = run_coverage_engine_evaluation(seed=42, budget=120)
        by_name = {b["strategy"]: b for b in report["benchmarks"]}
        self.assertGreater(
            by_name["grammar_decision_log"]["unique_edges"],
            by_name["unstructured_random"]["unique_edges"],
        )
        self.assertGreater(
            by_name["edge_feedback_mutational"]["unique_edges"],
            by_name["unstructured_random"]["unique_edges"],
        )
        self.assertGreater(by_name["edge_feedback_mutational"]["faults_found"], 0)
        self.assertFalse(by_name["grammar_decision_log"]["coverage_guided_claimed"])
        self.assertTrue(by_name["edge_feedback_mutational"]["coverage_guided_claimed"])


if __name__ == "__main__":
    unittest.main()
