"""Unit tests for VLD-F10 (KOV-1081): Coverage-Guided Fuzz Engine Evaluation & Fail-Closed Signal Honesty."""

from __future__ import annotations

import os
import struct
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


def _make_minimal_elf64(section_names: list[str], rodata_payload: bytes = b"") -> bytes:
    """Construct a valid minimal ELF64 little-endian image with given section names and .rodata bytes."""
    all_names = ["", ".shstrtab", *section_names]
    offsets: dict[str, int] = {}
    strtab = bytearray()
    for name in all_names:
        offsets[name] = len(strtab)
        strtab.extend(name.encode("utf-8") + b"\x00")

    rodata_off = 64
    shstr_off = rodata_off + len(rodata_payload)
    shdr_off = shstr_off + len(strtab)

    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into("<Q", ehdr, 40, shdr_off)  # e_shoff
    struct.pack_into("<HHH", ehdr, 58, 64, len(all_names), 1)  # e_shentsize, e_shnum, e_shstrndx

    shdrs = bytearray()
    for idx, name in enumerate(all_names):
        sh = bytearray(64)
        struct.pack_into("<I", sh, 0, offsets[name])
        if idx == 1:
            struct.pack_into("<QQ", sh, 24, shstr_off, len(strtab))
        elif name == ".rodata":
            struct.pack_into("<QQ", sh, 24, rodata_off, len(rodata_payload))
        shdrs.extend(sh)

    return bytes(ehdr) + rodata_payload + bytes(strtab) + bytes(shdrs)


class TestF10CoverageEval(unittest.TestCase):
    def test_fail_closed_forbids_coverage_guided_claim_without_edge_feedback(self) -> None:
        for spec in DEFAULT_ADAPTER_SPECS.values():
            spec.validate()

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

    def test_binary_probe_distinguishes_rodata_literals_from_real_elf_sections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Uninstrumented compiler ELF containing '__sanitizer_cov_trace_pc_guard' in .rodata MUST be 'none'
            p_plain = Path(tmp) / "plain_compiler.elf"
            p_plain.write_bytes(
                _make_minimal_elf64([".text", ".rodata"], rodata_payload=b"__sanitizer_cov_trace_pc_guard\x00")
            )
            res_plain = probe_binary_edge_instrumentation(p_plain)
            self.assertEqual(res_plain["signal_kind"], "none")
            self.assertFalse(res_plain["can_claim_coverage_guided"])

            # 2. LLVM InstrProf ELF (__llvm_prf_cnts section) -> 'source_coverage', NOT coverage-guided
            p_prof = Path(tmp) / "instrprof.elf"
            p_prof.write_bytes(_make_minimal_elf64([".text", "__llvm_prf_cnts"]))
            res_prof = probe_binary_edge_instrumentation(p_prof)
            self.assertEqual(res_prof["signal_kind"], "source_coverage")
            self.assertFalse(res_prof["can_claim_coverage_guided"])

            # 3. Real SanitizerCoverage ELF (__sancov_cntrs section) -> 'edge_feedback', CAN claim coverage-guided
            p_sancov = Path(tmp) / "sancov.elf"
            p_sancov.write_bytes(_make_minimal_elf64([".text", "__sancov_cntrs"]))
            res_sancov = probe_binary_edge_instrumentation(p_sancov)
            self.assertEqual(res_sancov["signal_kind"], "edge_feedback")
            self.assertTrue(res_sancov["can_claim_coverage_guided"])

        nightly_glob = sorted(Path("/tmp/kova-nightly").glob("kova-*/bin/kova"))
        kova_bin = (
            Path(os.environ["KOVA_BIN"])
            if os.environ.get("KOVA_BIN")
            else (resolve_kova_binary() or (nightly_glob[-1] if nightly_glob else None))
        )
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
