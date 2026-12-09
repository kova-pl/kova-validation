# ADR-0002: Coverage-Guided Fuzz Engine & Instrumentation Adapter Evaluation (`VLD-F10` / `KOV-1081`)

- **Status**: Accepted (`Adopt` thin C ABI `LLVMFuzzerTestOneInput` for `instrumented` channel; `NoGo` on claiming coverage-guided for uninstrumented `nightly`/`release` SDK artifacts; `NoGo` on mandatory `AFL++` CI dependency)
- **Date**: 2026-12-09
- **Linear**: `KOV-1081` (`VLD-F10`)

## 1. Context & Problem Statement

`kova-validation` operates across two distinct artifact regimes:
1. **Uninstrumented Public / Nightly SDK Artifacts** (`channel=nightly|release`, consumed via `kova-pl/setup-kova@main`): zero-overhead production binaries (`kova` stage-1 compiler + `libkeel_rt.a`) containing neither `SanitizerCoverage` edge counters (`__sanitizer_cov_trace_pc_guard`) nor `LLVM InstrProf` counters (`__llvm_prf_cnts`).
2. **Dedicated Instrumented White-Box / Sanitizer Artifacts** (`channel=instrumented`, planned under `VLD-H02..H09`): dedicated fuzz/coverage builds compiled with `-fsanitize=fuzzer-no-link` or LLVM 23 `InstrProf`.

Per `KOV-1081`, we must strictly separate **source coverage (`InstrProf` / `LCOV`)** from **edge feedback (`SanitizerCoverage` / 8-bit PC-guard counters)**, never falsely label black-box runs as coverage-guided, keep production builds at **0.0% overhead**, and evaluate throughput, unique edge discovery, fault discovery, and dependency cost under fixed seed & budget.

## 2. Controlled Fixed-Budget Experiment (`vld/coverage_eval.py`, `seed=42`, `budget=120`)

| Strategy | Signal Kind | Can Claim Coverage-Guided? | Unique CFG Edges | Deep Injected Fault Found? | Production Build Overhead | External Dependency Cost |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `unstructured_random` | `none` | **No** | Low (shallow reject branches only) | No (`0`) | `0.0%` | Zero |
| `grammar_decision_log` | `none` | **No** | Medium-High (reaches deep valid AST/RFC states) | Deterministic domain faults | `0.0%` | Zero (pure Python / `KVLD` worker) |
| `edge_feedback_mutational` (`libFuzzer` C ABI model) | `edge_feedback` | **Yes** | Highest (monotonically retains new `(prev_bb, cur_bb)` transitions) | Yes (discovers guarded `!trigger` fault) | `0.0%` (isolated to `instrumented` channel) | Thin `clang -fsanitize=fuzzer` in `instrumented` lane only |

Empirical binary probe (`probe_binary_edge_instrumentation`) on `kova-v0.4.5-nightly.202612090418-linux-x86_64/bin/kova` confirms `signal_kind = "none"` (`has_sanitizer_coverage_edges = false`, `has_llvm_instrprof_counters = false`), verifying **0.0% production binary overhead**.

## 3. Decision (`Adopt` / `NoGo`)

1. **Fail-Closed Signal Honesty (`Adopt`)**: `FuzzEngineAdapterSpec.validate()` and `probe_binary_edge_instrumentation()` reject any attempt to mark `none` or `source_coverage` (`LLVM InstrProf`) runs as `coverage_guided`. `InstrProf` remains strictly an offline source-line audit metric.
2. **Uninstrumented `nightly` / `release` Channel (`Adopt` Grammar + `DecisionLog` Differential Fuzzing, `NoGo` on Coverage-Guided Claim)**: All external differential pilots (`VLD-S02` JSON, `VLD-S03` Collections, `VLD-S04` Compress) run deterministic `SplitMix64` + bounded `DecisionLog` generation/mutation over the `KVLD` binary worker protocol with zero instrumentation overhead.
3. **Instrumented White-Box Channel (`Adopt` Thin C ABI `LLVMFuzzerTestOneInput`, `NoGo` on Mandatory `AFL++`)**: White-box harnesses (`VLD-H02` Lexer/Parser, `VLD-H09` Coverage Feedback ABI) shall expose the standard `extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)` thin boundary so `libFuzzer` (bundled with LLVM/Clang) or optional local `AFL++` (`afl-clang-fast`) can link interchangeably without coupling the compiler or standard CI to `AFL++` forkserver packages.
