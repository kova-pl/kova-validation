# kova-validation

Independent black-box semantic conformance, differential fuzzing, held-out anti-leakage oracle, and toolchain capability probe repository for [Kova](https://github.com/kova-pl/kova).

## Architecture & Milestones

- **Dual-Repository Black-Box Boundary (`ADR-0001`, `VLD-F01`..`VLD-F03`, `PSC-04`)**:
  - Physical repository isolation consuming published `kova-pl/setup-kova@main` binary releases without modifying core compiler/runtime internals.
  - Frozen Case Model v1, 5-state Outcome Contract (`Pass | CompileReject | RuntimeTrap | Unsupported | Inconclusive`), `D3` diagnostic completeness checks, toolchain SHA-256 verification, and isolated `KOVA_CACHE_NAMESPACE` execution locks (`schemas/`, `locks/`).
- **V1 Execution Core & Tamper-Evident Receipts (`VLD-F04`..`VLD-F11`, `ADR-0002`)**:
  - Length-prefixed isolated worker protocol (`vld/worker.py`) with separated cold-start handshake and per-case request timeouts.
  - Multi-oracle registry & version locks (`vld/oracle.py`), structural/trace/roundtrip comparators with fail-closed `disputed` arbitration (`vld/comparator.py`), `SplitMix64` + `DecisionLog` generators (`vld/generator.py`), SHA-256 CAS corpus store (`vld/corpus.py`), `ddmin` failure minimizer & `FailureBundle` replay (`vld/replay.py`).
  - Coverage-guided fuzz engine & ELF64 section-header instrumentation probe (`vld/coverage_eval.py`, `adr/ADR-0002-coverage-guided-fuzz-engine-evaluation.md`) and SHA-256 hash-chained `ExecutionReceipt` (`vld/receipt.py`).
- **Stdlib Target Matrix & V1 Differential Pilots (`VLD-S01`..`VLD-S04`, `VLD-S17`)**:
  - `manifests/stdlib_target_matrix.v1.json`: Machine-readable specification & independent-oracle audit covering 100% of installed Kova `std/*` and `x/*` packages plus external ecosystem TCK boundaries (`driver-tck`, `ui`, `benchmarks`).
  - `json_pilot` (`VLD-S02`): 4-oracle RFC 8259 + RFC 7493 I-JSON duplicate-key differential suite (`kova-std-json`, pure-Python strict parser, CPython `json`, Node.js V8 `JSON`).
  - `collections_pilot` (`VLD-S03`): 4-oracle `HashMap` / `BTreeMap` / `RingBuf` state-machine operation-sequence differential suite with trace `ddmin`.
  - `compress_pilot` (`VLD-S04`): 4-oracle `deflate` / `zlib` / `gzip` bidirectional bitstream interoperability, decompression bomb quota, and archive path-traversal confinement suite.

## CLI Quick Reference

```bash
# Run full unit & integration test suite
python3 -m unittest discover -s tests -v

# Probe installed Kova toolchain & validate typed case schema fixtures
python3 -m vld probe --channel nightly --require-kova
python3 -m vld validate-fixtures

# Execute corpus & deterministic fuzzing with tamper-evident execution receipts
python3 -m vld run --suite json_pilot --use-node --receipt-out /tmp/json-receipt.json
python3 -m vld verify-receipt --receipt /tmp/json-receipt.json
python3 -m vld fuzz --suite collections_pilot --seed 42 --budget 50 --use-node
python3 -m vld run --suite compress_pilot --use-node

# Single-input multi-oracle comparison, FailureBundle replay, SDK matrix audit & 3-pilot mutation evaluation
python3 -m vld compare --suite json_pilot --input '{"a": 1}'
python3 -m vld audit-targets
python3 -m vld evaluate-pilots --seed 42 --budget 20 --use-node
```

## Governance & Licensing

Original Kova code and documentation are available under [Apache 2.0](./LICENSE-APACHE) or [MIT](./LICENSE-MIT) at your option (`Apache-2.0 OR MIT`). See [LICENSE](./LICENSE).
See the [governance](https://github.com/kova-pl/.github/blob/main/GOVERNANCE.md), [contribution guide](https://github.com/kova-pl/.github/blob/main/CONTRIBUTING.md), [AI policy](https://github.com/kova-pl/.github/blob/main/AI_POLICY.md), and [trademark and brand artwork policy](https://github.com/kova-pl/.github/blob/main/TRADEMARK.md).
