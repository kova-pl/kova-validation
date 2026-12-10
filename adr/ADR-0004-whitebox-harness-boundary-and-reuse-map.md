# ADR-0004：核心白盒 Harness 与外部黑盒设施复用边界、薄 C ABI 与排他写集设计（KOV-1072 / VLD-H01）

- **关联工单**：`KOV-1072`（`[VLD-H01] 审计并划定核心白盒 harness 与现有设施复用边界`）
- **关联里程碑**：`[P-KOV-122] V1 — 内部 fuzz / 并发 / runtime 负例`
- **机读清单**：`manifests/whitebox_harness_boundary.v1.json`（由 `python3 -m vld audit-whitebox` 强校验）
- **状态**：`Adopt`（外部验证仓先行落地边界清单、ABI 契约与畸形输入夹具；主仓 `kova-pl/kova` 零外部参考依赖、现有测试零删除、按最小排他窗口接入插桩）
- **日期**：2026-12-10

## 1. 背景与动机

在前序 `[P-KOV-120]` 与 `[P-KOV-121]` 全面建立外部黑盒标准库差分与 KovaSmith 编译语义差分闭环后，`[P-KOV-122]`（`VLD-H01` 至 `VLD-H10`）聚焦于黑盒标准输出无法直接观测的**内部崩溃、内存安全、并发线性一致性与取消清理不变量**。

为防止将大规模 Fuzz 语料、Python/Node 参考模型或厚重的第三方 Fuzz 框架引入主仓 `kova-pl/kova`、避免污染默认编译器构建与嵌入式链接器，并杜绝与主仓并行任务（当前如 `KOV-1381` `compiler/` 消融实验、`KOV-72` `std/decimal` 与 `std/math/bigint` 迁移）发生文件写集撞车，本 ADR 对主仓真实代码结构进行只读盘点，冻结白盒/黑盒边界、薄 C ABI / Harness Descriptor v1 协议及 `H02`–`H10` 最小排他写集。

## 2. 主仓真实目录迁移映射与既有设施复用清单（零删除原则）

经对 `kova-pl/kova@main` 只读实测盘点，主仓已完成 `Post-release Repository Architecture & Source Layout`（项目 118）目录重组，所有外部 Harness Descriptor 通过 `resolve_canonical_kova_source_path()` 兼容新旧路径：

1. **目录迁移映射**：
   - 历史 `stage1/` → 现网 **`compiler/`**（共 **323** 个 `.kova` 源码文件，含 `compiler/lexer.kova`、`compiler/parser*.kova`、`compiler/hir*.kova`、`compiler/kir_verify.kova`、`compiler/kova_s1_codegen.kova`、`compiler/coverage/llvm23_instrprof_covmap.kova`）；
   - 历史 `rt/` → 现网 **`runtime/`**（含 `runtime/abi/include/keel/runtime/rt_*.h` C ABI 头文件、`runtime/native/rt_*.c` 原生对象，以及纯 Kova `runtime/mem/`、`runtime/sync/`、`runtime/coro/`、`runtime/io/`、`runtime/sched/`、`runtime/obs/`）；
   - 历史 `keel.mod` → 现网 **`mod.kova`**（保留旧扩展名与清单向后兼容）。
2. **既有测试、覆盖率、模拟与形式化设施复用边界（`preserve_existing = true`）**：
   - **`std/testing/sim.kova` & `rt_sim.h`**：已具备 `DecisionLog`（`keel_std_decision_log_*`）、虚拟节点时钟、网络分区/丢包/抖动注入与 `keel_std_sim_shrink`；`VLD-H07` / `VLD-H08` 直接复用该确定性调度底座，不在主仓另起一套虚拟时钟。
   - **`std/testing/snapshot/prop/prop.kova`**：已具备 `PropCtx` 与 `"keel-prop-v1 "` 确定性重放头，但硬编码了 **`const CHOICE_LIMIT: i64 = 256`**（当 `index == 256` 时置 `state.overflow = true` 并静默返回 `0`）；`VLD-H05` 保持 `"keel-prop-v1 "` 兼容，同时显式暴露 `PropError.ChoiceLimit` 并为超长用例提供外部完整输入文件直通重放入口。
   - **中端 KIR Verifier（`VLD-H03` / `KOV-1084`，已 `Done`）**：`compiler/kir_verify.kova` 与 `compiler/kova_s1_codegen.kova` 已在闭包转换、cleanup 插入、无栈协程合法化三阶段启用 IR Verifier；后续 `H09`/`H10` 直接消费该门禁。
   - **原生源码覆盖率（`compiler/coverage/llvm23_instrprof_covmap.kova`）**：实现 LLVM 23 `CovMapVersion::Version7` 与 LCOV/LSP 报告。遵循 `ADR-0002`，严格定位于**离线源码区域覆盖审计（`llvm23_instrprof_source_cov`）**，绝不混充 `SanitizerCoverage` 8-bit 边反馈信号。
   - **Runtime Sanitizers（`cmake/sanitizers/runtime.cmake`）**：已实现 `keel_rt_sanitizer` 静态库并将 `address,undefined` 与 `thread` 强制分编，但**目前仅链接进 `kova_runtime_sanitizer_smoke`（`tests/dwu/027/runtime_smoke.c`）**，编译器内置链接器与常规构建仍保持未插桩运行时；`VLD-H04` 将在不触碰默认发行版链接路径的前提下，为专用白盒 Fuzz/FFI 目标接通 `keel_rt_sanitizer`。
   - **主仓安全回归与形式化证明（`tests/std_compress/compress_security_fuzz_test.kova`、`tools/fv_verify/*.py`、`KOV-26`）**：主仓保留快速确定性回归与 I-3/I-4/TV 静态证明；动态白盒重点覆盖 FFI/原生 C 运行时与并发交错边界，不重复建设 Lean4/SMT 证明引擎。

## 3. 核心设计方案：双仓职责切分与薄 C ABI / Harness Descriptor v1

### 3.1 核心白盒与外部黑盒职责边界

| 维度 | 主仓 `kova-pl/kova`（核心白盒最小钩子） | 独立验证仓 `kova-pl/kova-validation`（外部引擎与参考真相） |
| :--- | :--- | :--- |
| **外部依赖红线** | **0 外部参考依赖**（不引入 Python/Node 对拍库或重型第三方 Fuzz 框架） | 承载多语言独立参考 Oracle、线性一致性判定器、资源计数状态机与大体积语料库 |
| **构建与插桩隔离** | 默认 `Release`/`Nightly` **0.0% 插桩开销**；`ASan+UBSan` 与 `TSan` 独立 CMake Preset 分编 | 解析 `HarnessDescriptor` v1，强校验 Sanitizer 互斥与覆盖信号诚实性 |
| **语料与回归回流** | 仅接收经缩减后的**单文件最小确定性回归测试**（置于 `tests/stage1_conformance/` 或 `tests/conformance/`） | 持有演化语料、长 `DecisionLog` 轨迹与 `FailureBundle` 去重库 |

### 3.2 薄 Harness C ABI 与退出码契约

所有字节驱动白盒入口统一暴露标准薄 C ABI 及独立文件回放开关（无需强绑 `AFL++`）：

```c
// Thin C ABI entrypoint for libFuzzer / SanitizerCoverage builds (channel=instrumented)
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
```

- **资源护栏默认值**：`max_input_bytes = 65536`（64 KiB）、`max_ast_or_ir_recursion_depth = 256`、`max_arena_alloc_bytes = 64 MiB`、`per_input_timeout_ms = 2000`。
- **退出码契约**：`0` 表示输入已被安全处理（含合法通过或前端结构化诊断拒绝）；`101` 表示符合语言契约的确定性运行时陷阱；`77` 表示 Sanitizer / Verifier / 断言捕获的真实白盒缺陷；`124` 表示单输入超时挂起。

## 4. `H02`–`H10` 最小主仓写集与排他集成窗口（防撞车矩阵）

`vld.whitebox_boundary.check_core_write_scope_disjointness()` 强制校验各子单在主仓的最小写集**两两互不重叠**：

| 工单 | 主仓受测源码（只读受测） | 主仓最小新增/修改写集（排他窗口） | 与在途任务冲突协调规则 |
| :--- | :--- | :--- | :--- |
| `KOV-1083`（`H02` Lexer/Parser） | `compiler/lexer.kova`、`compiler/parser*.kova` | `tests/fuzz/lexer_parser_fuzz_entry.kova`、`cmake/fuzz/frontend_fuzz.cmake` | 避开在途 `KOV-1381`（`compiler/**` 消融期不改 `compiler/` 现有文件；外部畸形字节探针已在 `kova-validation` 先行运行） |
| `KOV-1084`（`H03` HIR/KIR Verifier） | `compiler/kir_verify.kova`、`compiler/kova_s1_codegen.kova` | 已完成（**0 新增写集**） | 已归档 `Done` |
| `KOV-1085`（`H04` Runtime Sanitizer/FFI） | `runtime/native/keel_rt.c`、`rt_mem_arena.c`、`rt_keel_abi.c` | `cmake/sanitizers/runtime.cmake`、`tests/fuzz/rt_ffi_sanitizer_harness.c` | 与 `KOV-1381`、`KOV-72`（`std/decimal`、`std/math/bigint`）完全正交 |
| `KOV-1097`（`H05` Prop/DecisionLog） | `std/testing/snapshot/prop/prop.kova`、`std/testing/sim.kova` | `std/testing/snapshot/prop/prop.kova`、`tests/issues/087_snapshot/prop_shrink_test.kova` | 独立 `std/testing/` 窗口，不触碰 `std/decimal` 或 `compiler/` |
| `KOV-1098`（`H06` Allocator 生命周期） | `runtime/mem/arena.kova`、`frozen_slot.kova`、`rt_mem_arena.c` | `tests/fuzz/rt_allocator_lifecycle_harness.kova` | 依赖 `H04` Sanitizer 链接能力，独立新增测试入口 |
| `KOV-1116`（`H07` 并发 Channel/Lock） | `runtime/sync/{channel,mpmc,mutex_sem,shared_lock}.kova` | `tests/conformance/rt_sync_sim_trace_harness.kova` | 复用 `std.testing.sim`，独立新增 conformance 轨迹入口 |
| `KOV-1117`（`H08` 协程取消与 I/O） | `runtime/coro*.kova`、`runtime/io/reactor.kova`、`rt_stackless.c` | `tests/conformance/rt_coro_cancel_projection_harness.kova` | 独立新增三载体事件投影入口 |
| `KOV-1118`（`H09` 覆盖 ABI 与 Manifest） | `compiler/coverage/llvm23_instrprof_covmap.kova` | `cmake/fuzz/export_harness_manifest.cmake` | 仅在 `instrumented` 构建导出 JSON 清单 |
| `KOV-1119`（`H10` 白盒错误注入终验） | 前端 + KIR + Runtime 三层联测 | **0 常驻主仓改动**（故障注入在临时验证工作树执行并还原） | 终验门禁，零主仓污染 |

## 5. 备选方案与否决理由

1. **否决「在主仓同一构建中同时开启 ASan 与 TSan」**：Clang/LLVM 运行时中 ASan 与 TSan 影子内存布局互斥，同一二进制混编不可行；已由 `WhiteboxHarnessDescriptor.validate()` 强制拦截。
2. **否决「修改主仓默认嵌入式链接器使其默认链接 `keel_rt_sanitizer`」**：会污染普通用户构建与 SDK 发布体积；插桩运行时严格限制在显式 CMake Sanitizer/Fuzz Preset 目标内。
3. **否决「直接调大 `prop.kova` 栈内固定数组上限替代外部轨迹入口」**：无界扩大内存固定槽位会拖慢所有常规属性测试；保留轻量 256 步快路径并为大输入提供外部文件重放接口更稳健。

## 6. 验收门禁

- `python3 -m vld audit-whitebox` 在 `Validation CI` 常驻运行，自动校验：
  1. 核心仓外部参考依赖数为 `0`、既有设施保留标志 `100%` 为 `true`；
  2. `stage1/` → `compiler/`、`rt/` → `runtime/`、`keel.mod` → `mod.kova` 路径映射解析准确；
  3. 全部 `H02`–`H10` 主仓最小写集两两无交集（`pairwise_disjoint == true`），且 ASan/TSan 混编或 `InstrProf` 伪造边覆盖均被 fail-closed 拦截；
  4. 外部 6 类前端畸形字节与深层嵌套种子（非法 UTF-8、内嵌 NUL、未闭合截断字符串、96 层嵌套括号、32 层嵌套泛型、畸形注解风暴）对当前 Kova Nightly `kova check --syntax-only` 与 `kova fmt --stdin` 实测**零崩溃、零挂起**。
