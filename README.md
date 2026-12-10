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
- **Stdlib Target Matrix, Pilots, P0 & P1 Differential Suites (`VLD-S01`..`VLD-S17`)**:
  - `manifests/stdlib_target_matrix.v1.json`: Machine-readable specification & independent-oracle audit covering 100% of installed Kova `std/*` and `x/*` packages plus external ecosystem TCK boundaries (`driver-tck`, `ui`, `benchmarks`).
  - `json_pilot` (`VLD-S02`): 4-oracle RFC 8259 + RFC 7493 I-JSON duplicate-key differential suite (`kova-std-json`, pure-Python strict parser, CPython `json`, Node.js V8 `JSON`).
  - `collections_pilot` (`VLD-S03`): 4-oracle `HashMap` / `BTreeMap` / `RingBuf` state-machine operation-sequence differential suite with trace `ddmin`.
  - `compress_pilot` (`VLD-S04`): 4-oracle `deflate` / `zlib` / `gzip` bidirectional bitstream interoperability, decompression bomb quota, and archive path-traversal confinement suite.
  - `bytes_encoding_hash` (`VLD-S05`): 4-oracle RFC 4648 (all 10 variants), canonical LEB128/endian, and streaming vs. one-shot CRC-32/CRC-32C/XXH3-64/128 differential suite.
  - `unicode_text` (`VLD-S06`): 4-oracle UCD 16.0.0 UAX #15 canonical & stream-safe NFC, UAX #29 extended grapheme cluster (including GB9c Indic Conjuncts), and RFC 3629 UTF-8 suite.
  - `math_ieee754` (`VLD-S07`): 4-oracle IEEE 754-2019 raw `u64` bit-pattern, `totalOrder`, exact fixed-scale `Decimal`, and checked `i64` saturation/GCD suite.
  - `crypto_wycheproof` (`VLD-S08`): OpenSSL-independent clean-room + OpenSSL cross-checked FIPS 180-4 SHA-256, BLAKE3, RFC 4231 HMAC, RFC 5869 HKDF, RFC 8439 ChaCha20-Poly1305, RFC 8032 Ed25519, JWS HS256, and Project Wycheproof negative-vector suite.
  - `regex_linear` (`VLD-S09`): 4-oracle linear-time Thompson NFA regex matching, UTF-8 byte-span capture, and catastrophic-backtracking (ReDoS) immunity suite.
  - `url_path` (`VLD-S10`): 4-oracle pure RFC 3986 URL profile (anti-over-normalization) and OS-isolated POSIX / Windows lexical path suite.
  - `time_semver` (`VLD-S11`): 4-oracle RFC 3339 civil time, pinned RFC 8536 TZif v2 DST gap/fold, and SemVer 2.0.0 precedence & interval range suite.
  - `csv_toml_yaml` (`VLD-S12`): 4-oracle RFC 4180 CSV (with spreadsheet formula-injection sanitization), TOML v1.0.0, and safe non-executing YAML 1.2 Core Schema (tag-forbidden, alias-bounded) suite.
  - `json_schema` (`VLD-S13`): 4-oracle offline JSON Schema Draft 2020-12 validator, keyword support matrix (`suites/json_schema/keyword_support_matrix.v1.json`), local `SchemaRegistry` `$ref` resolution, and fail-closed unknown dialect/vocabulary rejection suite.
  - `http_wire` (`VLD-S14`): 4-oracle RFC 9112 HTTP/1.1 wire framing, request-smuggling rejection (`CL.TE`, duplicate `Content-Length`/`Host`, bare LF), arbitrary chunk-partition equivalence, and WHATWG SSE event-stream suite (including Node C `llhttp` loopback).
  - `cache_io_fs` (`VLD-S15`): 4-oracle virtual-clock LRU-TTL `std.cache.Cache`, `std.io` (`MemoryReader`, `LimitedReader`, `MemoryWriter`), and sandboxed `std.fs.OsFs` (`LimitExceeded` & path-traversal confinement) state-machine suite with step-level trace `ddmin`.
  - `ecosystem_tck` (`VLD-S16`): Ecosystem repository registration manifest (`manifests/ecosystem_suite_registry.v1.json`), public-SDK-only boundary audit, register/revoke lifecycle & SemVer SDK locks, non-duplicative `kova-pl/driver-tck` v1.0 report ingestion & regression owner attribution, and 4-oracle SQL lexical quoting & positional binding pilot (`eco.kova_data.sql_wire_pilot`).
- **KovaSmith Type-Directed Program Generation & Compiler Differential Testing (`[P-KOV-121]` `VLD-C01`..`VLD-C04`)**:
  - `vld/kovasmith/model.py` (`VLD-C01`): Frontend-independent algebraic Program Model (`schemas/kovasmith_program_model.v1.schema.json`), Kova 0.4.5 capability & trap support matrix (`manifests/kovasmith_support_matrix.v1.json`), static legality/ownership/effect auditor (`vld audit-kovasmith`), and reference-evaluator defect self-tests.
  - `vld/kovasmith/evaluator.py` (`VLD-C02`): Clean-room fixed-width scalar reference interpreter (`i8..i64`, `u8..u64`, `bool`, IEEE-754 `f64`, truncation-toward-zero `/` & `%`, checked overflow/div-zero/shift/narrow traps, short-circuit logic, `@unique` linear tokens, and loop/call fuel) cross-checked against Node.js `BigInt` (`vld/workers/node_kovasmith_scalar_ref.mjs`).
  - `kovasmith_scalar` (`VLD-C03`): Type-directed `SplitMix64` + `DecisionLog` legal program generator (100% static & compiler legality rate), readable Kova source emitter, and linear-type-aware AST counterexample shrinker.
  - `kovasmith_negative` (`VLD-C04`): Single-rule negative contract mutator across 9 diagnostic categories (`type_mismatch`, `immutability_violation`, `move_ownership_violation`, `effect_purity_violation`, `effect_no_alloc_violation`, `no_suspend_violation`, `generic_arity_violation`, `visibility_violation`, `syntax_violation`) classifying `ExpectedReject`, `FalseAccept`, `FalseRejectOnValid`, `WrongCategoryOrSpan`, `CompilerICE`, and `Timeout` via structured JSON codes & line spans, with span-updating negative minimization.
  - `kovasmith_poly_agg` (`VLD-C05`): Independent SysV/C ABI `@repr(.c)` nested struct `sizeof`/`alignof` layout calculator, multi-width generic `PairBox[A, B]` monomorphization, payload `enum`/`match`, and bounded generic `trait` dispatch suite.
  - `kovasmith_lifecycle` (`VLD-C06`): Independent `@unique` linear resource, borrow/move, `@pure @no_alloc @no_suspend` region quota, `Result` `catch` unwind, and strict LIFO `defer` event-trace model paired with 3 I-3/I-4 negative obligation detectors.
  - `kovasmith_backends` (`VLD-C07`): 5-backend differential execution matrix (`--backend=direct -O0`, `--backend=llvm -O0/-O2/-O3`, and `--target=wasm32-unknown-unknown` in Node V8 `WebAssembly`) arbitrated against dual independent evaluators so shared front-end wrong-code bugs are never masked by inter-backend consensus.
  - `kovasmith_emi` (`VLD-C08`): Precondition-checked metamorphic & Equivalence-Modulo-Inputs (EMI) transformations (`alpha_rename`, `overflow_safe_identity`, `function_extract_ret`, `emi_dead_branch_inject`, and `Mod {}` `multi_file_package_split`) plus RFC-0017-aligned `KovaSmithReducer`.
  - `kovasmith_build_cas` (`VLD-C09`): Multi-module diamond `Mod {}` build graph, `--emit-depfile` transitive dependency verification, cold vs warm incremental CAS invalidation, CAS blob corruption detection (`kova cache verify|clean`), and self-hosted Stage-1 pipeline differential (`-O0` vs `--release` vs `--backend=direct -O0` + `kova test --json`).
  - `kovasmith_toolchain_compat` (`VLD-C10`): Historical `v0.4.3` -> `0.4.5` migration classifier (`E0920` retired `test` block, `E0921` line-oriented annotations vs unintended regressions), legacy `.keel` source compatibility, and 8-command public CLI/JSON contract regression (`kova fmt`, `check --format=json`, `lint --format=json`, `doc --json`, `inspect ai-context --format=json`, `emit-header`, `tidy --check --format=json`, `test --json`).
  - `evaluate-kovasmith` & `adr/ADR-0003-kovasmith-distribution-emi-oracle-mutation-study.md` (`VLD-C11`): End-to-end generation distribution & AST entropy study, EMI precondition soundness audit, static & empirical dual-oracle independence proof, and 8-suite compiler/backend/lifecycle/CAS/CLI mutation score & replay evaluation (`100%` kill & reproduction rate).
- **[V1.5] KovaSmith v0.4.6 Incremental Language & Build Semantics (`VLD-C12`–`VLD-C18`)**:
  - `kovasmith_v046_effects` (`VLD-C12`): BC-03 `@io` polarity reversal, uninstantiated generic callable effect checking (`E0238` / `E0219`), and no-op sink argument trap preservation across `-O0`, `--release`, and `--backend=direct -O0`.
  - `kovasmith_v046_coro` (`VLD-C13`): Dual-mode (`stackless` vs `stackful`) `-O0`/`-O2` coroutine frame materialization, expression-branch cleanup isolation, and `kir_verify_borrow` live borrow across suspension gate.
  - `kovasmith_v046_build_cas` (`VLD-C14`): `kova check` no-KIR snapshot vs `--emit-kir` diagnostic parity, three-layer `.bmeta` (`fingerprint` / `semantic_fingerprint` / `layout_fingerprint`) early-cutoff invariance, configurable CGU & unmapped source symlink CAS bypass, and `kova cache verify|gc` recompile equivalence.
  - `kovasmith_v046_math` (`VLD-C15`): Clean-room IEEE-754 `-0.0` / `total_cmp_f64` / float `builtin.bitcast` and overflow-safe `i64.MIN` / `u64.MAX` integer & bit operations across 4 backends (`-O0`, `-O2`, `--release`, `--backend=direct -O0`).
  - `kovasmith_v046_bmeta` (`VLD-C16`): Multi-package direct source build vs source-free `.bmeta` + `.o` linking differential, file-scoped `@qualified_imports`, and `kova tidy` contract verification.
  - `kovasmith_v046_compat` (`VLD-C17`): 0.4.6 breaking migrations (`E0700`, `E0725`, `E0733` retired `Key[T]`/`.bmeta` `keys[]`, `BC-03` `E0238`), duplicate native `@export` / SIV ownership collision rejection, Wasm layered CLI contract, and non-vacuous `kova verify` contract.
  - `kovasmith_v046_task_err` (`VLD-C18`): Deep `?` & implicit tail `Err` propagation with LIFO `defer` unwind verification across 4 optimization/backend pipelines, plus `std.task.Local` inheritance (`E0209` pure gate) & `keel_obs_err_breadcrumb_at` distinct site tracking.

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
python3 -m vld run --suite ecosystem_tck --use-node

# Single-input comparison, FailureBundle replay, SDK/ecosystem audits & 3-pilot mutation evaluation
python3 -m vld compare --suite json_pilot --input '{"a": 1}'
python3 -m vld audit-targets
python3 -m vld audit-ecosystem
python3 -m vld evaluate-pilots --seed 42 --budget 20 --use-node
python3 -m vld evaluate-kovasmith --seed 42 --sample-size 36 --use-node
```

## Governance & Licensing

Original Kova code and documentation are available under [Apache 2.0](./LICENSE-APACHE) or [MIT](./LICENSE-MIT) at your option (`Apache-2.0 OR MIT`). See [LICENSE](./LICENSE).
See the [governance](https://github.com/kova-pl/.github/blob/main/GOVERNANCE.md), [contribution guide](https://github.com/kova-pl/.github/blob/main/CONTRIBUTING.md), [AI policy](https://github.com/kova-pl/.github/blob/main/AI_POLICY.md), and [trademark and brand artwork policy](https://github.com/kova-pl/.github/blob/main/TRADEMARK.md).
