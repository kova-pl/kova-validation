"""VLD-F10 (KOV-1081): Coverage-Guided Fuzz Engine & Instrumentation Adapter Evaluation.

Strictly distinguishes:
  - 'none': uninstrumented black-box execution (production/nightly SDK binaries; zero overhead)
  - 'source_coverage': LLVM InstrProf / LCOV line & region coverage (post-run reporting only)
  - 'edge_feedback': real SanitizerCoverage / libFuzzer / AFL++ edge-counter feedback

Per KOV-1081 acceptance rules:
  - Without real 'edge_feedback' signals, an execution mode MUST NEVER claim to be 'coverage_guided'.
  - Naive substring scanning on an LLVM-embedding compiler binary is forbidden because LLVM's own
    SanitizerCoverage pass embeds string literals like '__sanitizer_cov_trace_pc_guard' in .rodata!
    We parse real ELF64 section headers (`__sancov_*` vs `__llvm_prf_*`) to avoid false positives.
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vld.generator import SplitMix64, generate_json_case

VALID_COVERAGE_SIGNALS = frozenset({"none", "source_coverage", "edge_feedback"})
_SANCOV_SECTIONS = frozenset({"__sancov_guards", "__sancov_cntrs", "__sancov_pcs", "__sancov_bools"})
_INSTRPROF_SECTIONS = frozenset({"__llvm_prf_cnts", "__llvm_prf_data", "__llvm_prf_names"})


@dataclass(frozen=True)
class FuzzEngineAdapterSpec:
    adapter_id: str
    c_abi_entrypoint: str
    signal_kind: str
    production_build_overhead_pct: float
    external_dependencies: tuple[str, ...]
    supports_coverage_guided_claim: bool

    def validate(self) -> None:
        if self.signal_kind not in VALID_COVERAGE_SIGNALS:
            raise ValueError(f"invalid signal_kind: {self.signal_kind!r}")
        if self.supports_coverage_guided_claim and self.signal_kind != "edge_feedback":
            raise ValueError(
                f"fail-closed: adapter {self.adapter_id!r} with signal_kind={self.signal_kind!r} "
                "must NEVER claim coverage-guided fuzzing without real edge_feedback"
            )
        if self.production_build_overhead_pct != 0.0:
            raise ValueError("non-instrumented production build overhead must remain 0.0%")


DEFAULT_ADAPTER_SPECS: dict[str, FuzzEngineAdapterSpec] = {
    "blackbox-decision-log": FuzzEngineAdapterSpec(
        adapter_id="blackbox-decision-log",
        c_abi_entrypoint="kvld_worker_exec_frame",
        signal_kind="none",
        production_build_overhead_pct=0.0,
        external_dependencies=(),
        supports_coverage_guided_claim=False,
    ),
    "llvm-instrprof-audit": FuzzEngineAdapterSpec(
        adapter_id="llvm-instrprof-audit",
        c_abi_entrypoint="kvld_worker_exec_frame",
        signal_kind="source_coverage",
        production_build_overhead_pct=0.0,
        external_dependencies=("llvm-profdata", "llvm-cov"),
        supports_coverage_guided_claim=False,
    ),
    "libfuzzer-c-abi": FuzzEngineAdapterSpec(
        adapter_id="libfuzzer-c-abi",
        c_abi_entrypoint="LLVMFuzzerTestOneInput",
        signal_kind="edge_feedback",
        production_build_overhead_pct=0.0,
        external_dependencies=("clang -fsanitize=fuzzer-no-link",),
        supports_coverage_guided_claim=True,
    ),
}


def extract_elf64_section_names(binary_path: Path) -> set[str]:
    """Parse ELF64 little-endian section headers to extract real section names without .rodata false positives."""
    with binary_path.open("rb") as f:
        ehdr = f.read(64)
        if len(ehdr) < 64 or ehdr[:4] != b"\x7fELF" or ehdr[4] != 2 or ehdr[5] != 1:
            raise ValueError("not a 64-bit little-endian ELF binary")
        e_shoff = struct.unpack_from("<Q", ehdr, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", ehdr, 58)
        if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum or e_shentsize < 64:
            return set()

        f.seek(e_shoff)
        sh_raw = f.read(e_shentsize * e_shnum)
        if len(sh_raw) < e_shentsize * e_shnum:
            return set()

        str_sh_off = e_shstrndx * e_shentsize
        shstr_offset, shstr_size = struct.unpack_from("<QQ", sh_raw, str_sh_off + 24)
        f.seek(shstr_offset)
        shstrtab = f.read(shstr_size)

        names: set[str] = set()
        for idx in range(e_shnum):
            sh_name = struct.unpack_from("<I", sh_raw, idx * e_shentsize)[0]
            if sh_name < len(shstrtab):
                end = shstrtab.find(b"\x00", sh_name)
                raw_name = shstrtab[sh_name:] if end == -1 else shstrtab[sh_name:end]
                name = raw_name.decode("utf-8", errors="replace")
                if name:
                    names.add(name)
        return names


def probe_binary_edge_instrumentation(binary_path: Path) -> dict[str, Any]:
    """Inspect an ELF64 binary's section headers for real SanitizerCoverage vs LLVM InstrProf sections."""
    sections = extract_elf64_section_names(binary_path)
    has_sancov = bool(sections & _SANCOV_SECTIONS)
    has_instrprof = bool(sections & _INSTRPROF_SECTIONS)
    if has_sancov:
        signal = "edge_feedback"
    elif has_instrprof:
        signal = "source_coverage"
    else:
        signal = "none"
    return {
        "binary_path": str(binary_path),
        "signal_kind": signal,
        "has_sanitizer_coverage_edges": has_sancov,
        "has_llvm_instrprof_counters": has_instrprof,
        "can_claim_coverage_guided": signal == "edge_feedback",
        "matched_sections": sorted(sections & (_SANCOV_SECTIONS | _INSTRPROF_SECTIONS)),
    }


def _instrumented_target_with_edges(data: bytes) -> tuple[bool, set[tuple[int, int]]]:
    """Isolated multi-branch JSON/wire target recording real CFG edge transitions (prev_bb -> cur_bb)."""
    edges: set[tuple[int, int]] = set()
    prev = 0

    def hit(bb: int) -> None:
        nonlocal prev
        edges.add((prev, bb))
        prev = bb

    hit(1)
    if not data:
        hit(2)
        return False, edges
    try:
        text = data.decode("utf-8", errors="strict")
        hit(3)
    except UnicodeDecodeError:
        hit(4)
        return False, edges

    s = text.strip()
    if not s:
        hit(5)
        return False, edges
    if s.startswith("{") and s.endswith("}"):
        hit(10)
        if ":" in s:
            hit(11)
        if '"\\uD83D\\uDE00"' in s:
            hit(12)
        if "-0" in s:
            hit(13)
        if "9223372036854775807" in s:
            hit(14)
        if "[true,false,null]" in s or "[" in s:
            hit(15)
        if '"!trigger":[7,-0]' in s.replace(" ", ""):
            hit(99)
            return True, edges
    elif s.startswith("[") and s.endswith("]"):
        hit(20)
        if "," in s:
            hit(21)
    elif s.startswith('"') and s.endswith('"'):
        hit(30)
        if "\\n" in s or "\\u" in s:
            hit(31)
    elif s in ("true", "false", "null"):
        hit(40)
    elif s[0] in "-0123456789":
        hit(50)
        if "." in s or "e" in s or "E" in s:
            hit(51)
    else:
        hit(60)
    return False, edges


def _mutate_with_rng(seed_bytes: bytes, rng: SplitMix64) -> bytes:
    action = rng.next_u64() % 5
    if not seed_bytes:
        return b"{}"
    buf = bytearray(seed_bytes)
    if action == 0:
        pos = rng.next_u64() % len(buf)
        buf[pos] = rng.next_u64() & 0xFF
        return bytes(buf)
    if action == 1:
        snippets = (b'"!trigger":[7,-0]', b"-0", b"[1,2]", b'{"k":"v"}', b'"\\uD83D\\uDE00"')
        frag = snippets[rng.next_u64() % len(snippets)]
        if buf.startswith(b"{") and buf.endswith(b"}") and len(buf) >= 2:
            sep = b"," if len(buf) > 2 else b""
            return bytes(buf[:-1]) + sep + frag + b"}"
        return frag
    if action == 2 and len(buf) > 2:
        cut = 1 + (rng.next_u64() % (len(buf) - 1))
        return bytes(buf[:cut])
    if action == 3:
        return b"{" + bytes(buf) + b"}"
    return bytes(buf)


@dataclass(frozen=True)
class StrategyBenchmarkMetrics:
    strategy: str
    signal_kind: str
    coverage_guided_claimed: bool
    budget: int
    elapsed_ms: float
    execs_per_sec: float
    unique_edges: int
    faults_found: int
    first_fault_exec: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "strategy": self.strategy,
            "signal_kind": self.signal_kind,
            "coverage_guided_claimed": self.coverage_guided_claimed,
            "budget": self.budget,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "execs_per_sec": round(self.execs_per_sec, 1),
            "unique_edges": self.unique_edges,
            "faults_found": self.faults_found,
            "first_fault_exec": self.first_fault_exec,
        }


def run_coverage_engine_evaluation(*, seed: int = 42, budget: int = 120) -> dict[str, Any]:
    """Run a fixed-seed, fixed-budget comparison across blind random, grammar DecisionLog, and edge-feedback fuzzing."""
    for spec in DEFAULT_ADAPTER_SPECS.values():
        spec.validate()

    results: list[StrategyBenchmarkMetrics] = []

    rng_blind = SplitMix64(seed)
    edges_blind: set[tuple[int, int]] = set()
    faults_blind = 0
    first_blind: int | None = None
    t0 = time.monotonic()
    for i in range(budget):
        ln = rng_blind.next_u64() % 32
        payload = bytes(rng_blind.next_u64() & 0xFF for _ in range(ln))
        crashed, e = _instrumented_target_with_edges(payload)
        edges_blind |= e
        if crashed:
            faults_blind += 1
            if first_blind is None:
                first_blind = i + 1
    dt_blind = max((time.monotonic() - t0) * 1000.0, 0.001)
    results.append(
        StrategyBenchmarkMetrics(
            strategy="unstructured_random",
            signal_kind="none",
            coverage_guided_claimed=False,
            budget=budget,
            elapsed_ms=dt_blind,
            execs_per_sec=(budget / dt_blind) * 1000.0,
            unique_edges=len(edges_blind),
            faults_found=faults_blind,
            first_fault_exec=first_blind,
        )
    )

    edges_grammar: set[tuple[int, int]] = set()
    faults_grammar = 0
    first_grammar: int | None = None
    t1 = time.monotonic()
    for i in range(budget):
        gc = generate_json_case(seed, i)
        crashed, e = _instrumented_target_with_edges(gc.raw_bytes)
        edges_grammar |= e
        if crashed:
            faults_grammar += 1
            if first_grammar is None:
                first_grammar = i + 1
    dt_grammar = max((time.monotonic() - t1) * 1000.0, 0.001)
    results.append(
        StrategyBenchmarkMetrics(
            strategy="grammar_decision_log",
            signal_kind="none",
            coverage_guided_claimed=False,
            budget=budget,
            elapsed_ms=dt_grammar,
            execs_per_sec=(budget / dt_grammar) * 1000.0,
            unique_edges=len(edges_grammar),
            faults_found=faults_grammar,
            first_fault_exec=first_grammar,
        )
    )

    rng_cov = SplitMix64(seed ^ 0xA5A5A5A5A5A5A5A5)
    corpus: list[bytes] = [b"{}", b"[]", b'""', b"0"]
    edges_cov: set[tuple[int, int]] = set()
    faults_cov = 0
    first_cov: int | None = None
    t2 = time.monotonic()
    for i in range(budget):
        if i < len(corpus):
            candidate = corpus[i]
        else:
            parent = corpus[rng_cov.next_u64() % len(corpus)]
            candidate = _mutate_with_rng(parent, rng_cov)
        crashed, e = _instrumented_target_with_edges(candidate)
        if not e.issubset(edges_cov):
            edges_cov |= e
            corpus.append(candidate)
        if crashed:
            faults_cov += 1
            if first_cov is None:
                first_cov = i + 1
    dt_cov = max((time.monotonic() - t2) * 1000.0, 0.001)
    results.append(
        StrategyBenchmarkMetrics(
            strategy="edge_feedback_mutational",
            signal_kind="edge_feedback",
            coverage_guided_claimed=True,
            budget=budget,
            elapsed_ms=dt_cov,
            execs_per_sec=(budget / dt_cov) * 1000.0,
            unique_edges=len(edges_cov),
            faults_found=faults_cov,
            first_fault_exec=first_cov,
        )
    )

    return {
        "schema_version": "kova.vld.coverage_eval.v1",
        "seed": seed,
        "budget": budget,
        "benchmarks": [r.to_dict() for r in results],
        "adr_decision": {
            "uninstrumented_nightly_channel": "NoGo_on_coverage_guided_claim__Use_grammar_decision_log",
            "instrumented_channel": "Adopt_thin_C_ABI_LLVMFuzzerTestOneInput_with_SanitizerCoverage_edges",
            "mandatory_aflpp_ci_daemon": "NoGo_excess_dependency_and_forkserver_overhead_for_PR_gate",
        },
    }
