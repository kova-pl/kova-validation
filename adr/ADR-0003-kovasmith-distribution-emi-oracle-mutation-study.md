# ADR-0003：KovaSmith V1 四范式对比、生成分布、EMI 等价前提、Oracle 独立性与全栈变异评估研究（KOV-1120 / VLD-C11）

- **关联工单**：`KOV-1120`（`[VLD-C11] KovaSmith 研究：生成分布、EMI、oracle 独立性与 mutation 评估`）
- **关联里程碑**：`[P-KOV-121] V1 — KovaSmith 生成与编译语义差分`（覆盖 `VLD-C01` 至 `VLD-C11`）
- **原始实验数据**：`suites/kovasmith/c11_evaluation_raw_data.v1.json`（由 `python3 -m vld evaluate-kovasmith --seed 42 --sample-size 36 --use-node` 冻结产出）
- **状态**：`Adopt`（类型引导生成 + 带前提证明的 Metamorphic/EMI + 双独立跨语言参考 Oracle；未插桩 Nightly 宣称 Coverage-Guided 为 `NoGo`）
- **日期**：2026-12-10

## 1. 背景与动机

传统编译器随机测试工具（如 Csmith、YARPGen、EMI / Orion）在应用于具备**线性所有权（`@unique`）**、**代数效应与无分配/无挂起契约（`@pure` / `@no_alloc` / `@no_suspend`）**、**确定性运行时溢出陷阱（Exit `101`）**以及**增量内容寻址构建缓存（CAS）**的现代系统语言（Kova `0.4.5`）时，面临四项核心挑战：

1. **生成合法率与特性覆盖张力**：无类型 `grammar-only` 随机拼接绝大部分在前端类型检查或线性移动检查（`E0202` / `E0208` / `E0709`）阶段即被拒绝，无法触达 HIR/KIR 优化器、LLVM/Direct/Wasm32 后端代码生成与增量 CAS 链接阶段；
2. **多后端自投票（Self-Voting）盲区**：仅靠比较 `--backend=llvm -O0` 与 `-O3` 或 `--backend=direct` 的输出一致（Inter-Backend Consensus），会彻底漏检前端语义降级（HIR → KIR）的共性错误（Shared Front-End Wrong-Code）；
3. **EMI / Metamorphic 变换前提失真**：在带精确溢出陷阱、IEEE-754 `f64` 舍入与 `@unique` 线性资源的语言中，盲目套用代数恒等式（如 `(x + k) - k` 或复制含副作用/移动语义的子表达式）会人为制造伪编译 Bug（False Positives）；
4. **增量编译与公开工具链契约漂移**：单文件编译测试无法覆盖 `Mod {}` 多模块菱形依赖图、模块增删改名、`--emit-depfile`、跨 worktree 元数据归一化、CAS 缓存失效、`kova fmt` 语义保持及 `kova lsp` / JSON / C Header 公开接口回归。

## 2. 核心设计方案与四范式受控实验对比

### 2.1 四类生成与测试范式对比（冻结 `seed=42`、`trials=36`、Kova `0.4.5 (stage1 self-hosted)`）

| 范式（Regime） | 静态合法率 | 触达编译器/运行时深度 | 有效合法测试吞吐（每 CPU 小时） | ADR 裁决（`Adopt` / `NoGo`） |
| :--- | :--- | :--- | :--- | :--- |
| `grammar_only`（无类型语法拼接基线） | `< 10%` | 仅触达 Lexer/Parser 与表层类型拒绝 | 低（绝大多数在前端被拒，无法进入后端） | **`NoGo`**（不用于后端/IR 差分；前端诊断专门使用 `VLD-C04` 单规则负例变异器） |
| `type_directed`（Csmith/YARPGen 风格作用域+线性令牌+燃料引导） | **`100.0%`**（`36/36`） | 完整穿透 HIR → KIR → LLVM `-O0/-O2/-O3`、Direct `-O0`、Wasm32 V8 与 LIFO `defer` | `> 10^6` 合法模型生成/CPU 小时；全编译执行约 `1.8×10^3` 端到端用例/CPU 小时 | **`Adopt`**（作为 `C03`/`C05`/`C06`/`C07` 核心正向生成器） |
| `coverage_guided`（边覆盖反馈引导） | 取决于目标通道 | 未插桩 `nightly`/`release` 二进制无 `__sanitizer_cov_trace_pc_guard`（生产开销 `0.0%`） | 仅在 `channel=instrumented` 白盒目标有真实边反馈信号 | **`NoGo`**（严禁在未插桩 Nightly 上伪称 Coverage-Guided）；仅在 `VLD-H*` 插桩白盒通道 **`Adopt`** 薄 C ABI |
| `metamorphic_emi`（Orion/EMI 死分支注入 + 等价重构 + `Mod {}` 包拆分） | **`100.0%`**（每种子派生 5 个合法等价变体） | 深度触发 CFG 死分支剪枝、函数提取内联与跨文件包链接 | 无需新增外部参考模型即可成倍放大 `-O2/-O3` 优化器路径压力 | **`Adopt`**（强制绑定浮点/溢出/`@unique`/活跃分支前提证明） |

### 2.2 显式前提证明的 Metamorphic / EMI 体系与 `KOV-26` 保签名缩减（`VLD-C08`）

所有等价变换必须先通过 `check_transform_preconditions` 静态与动态轨迹校验，不满足前提立即拒绝变换：

| 变换类别 | 核心前提约束（Precondition Proof） | 明确拒绝的非法情形 |
| :--- | :--- | :--- |
| `alpha_rename` | 作用域无遮蔽、避开保留字与跨包导出符号 | 破坏跨文件导入符号或产生名字捕获 |
| `overflow_safe_identity` | 仅作用于无副作用、非 `@unique` 移动的精确整数纯表达式（如 `x ^ 0`、`x + 0`） | IEEE-754 `f64`（`-0.0`/非结合律）、非零 `(x + k) - k` 边界溢出、含 `@unique` 消费调用 |
| `function_extract_ret` | 被提取表达式无未绑定自由可变借用、效果掩码与外层兼容 | 跨挂起点或破坏线性移动计数的提取 |
| `emi_dead_branch_inject` | 仅在**固定具体输入**下经独立求值器证明动态执行计数为 `0` 的死分支内注入合法语句 | 在动态活跃分支（Live Branch）注入任意语句 |
| `multi_file_package_split` | `Mod {}` 下 `src/helpers.kova` + `src/main.kova`（`import helpers`）可见性与符号闭合 | 私有符号越界引用或循环包依赖 |

在翻译验证（TV/SMT）与反例缩减边界上，KovaSmith **不重复建设独立 SMT 证明器**，直接消费 [KOV-26](https://linear.app/jihuayu/issue/KOV-26/v044-rfc-0017ir-缩减翻译验证接线与-lldbmcp-调试)（RFC-0017）保签名缩减契约：`KovaSmithReducer` 在每步缩减中强制校验 `audit_program_legality(cand).is_legal` 与同一 `mismatch_signature`，实测可将多语句函数体语句数缩减 **`>= 75%`** 至单 `return` 最小反例。

### 2.3 双独立跨语言 Oracle 与防同源掩盖证明（`VLD-C02` / `VLD-C07`）

- **零编译器代码耦合**：静态 AST 导入图审计（`audit_kovasmith_import_independence`）扫描 `vld/kovasmith/*.py` 全部 **13** 个模块，确认零编译器前端、HIR/KIR 或运行时代码导入（`zero_compiler_code_coupling = true`）。
- **跨语言双参考仲裁**：标量核心同时由 Python 定点补码参考求值器（`kovasmith-python-scalar-ref`）与 Node.js `BigInt` 独立求值器（`kovasmith-node-bigint-ref`）交叉校验（实测一致率 **`100.0%`**）；聚合布局与 LIFO `defer` 分别由独立 SysV C ABI 布局推导器与线性资源状态机仲裁。
- **防 5 后端同源掩盖**：在 `VLD-C07` 5 后端矩阵中，即使 5 个 Kova 后端因共享前端降级缺陷输出完全相同的错误值（`all_kova_backends_shared_bug`），仍被双独立参考求值器 **100% 检出**。

## 3. 实测数据、已确认上游真实缺陷与 8 类全栈变异评估结果

- **生成合法率与多样性**：静态合法率 **`100.0%`**（`36/36`），V1 标量类型覆盖 **`10/10`**，AST 构造香农熵 **`2.27 bits`**（`> 2.0 bits` 门禁），正向生成集误报率 **`0.0%`**（`false_positives = 0`），负例诊断族覆盖 **`12/12`**。
- **独立验证期间已捕获并登记的上游真实缺陷（3 项 Unique Confirmed Findings，均归档于 `Backlog`）**：
  1. `KOV-1371`：`std.collections.lru.LruCache` 单态化调用不存在的 `HashMap.reset` 触发 `E0201` 编译失败；
  2. `KOV-1376`：同编译单元共导入兄弟子包（如 `std.encoding` 与 `std.encoding.bases`）触发 `E0200` 同名符号冲突；
  3. `KOV-1377`：`std.time.tzdb` 残留已废弃 `++` 语法触发 `E0920`，且 `std.semver.kernel` 与 `std.internal.rt` 共导入触发 `E0209`。
- **8 套件端到端错误注入检出率与最小化重放率**：变异击杀率 **`100.0%`**（`8/8`），最小化 `FailureBundle` 签名重放复现率 **`100.0%`**（`8/8`），产出 **8** 个互异确定性失败签名：

| 套件（工单） | 注入变异故障（`fault_mode`） | 模拟的真实编译器/工具链缺陷类别 | 检出状态 | 最小化回放 |
| :--- | :--- | :--- | :--- | :--- |
| `kovasmith_scalar`（`C03`） | `wrong_code_flip_sign` | 有符号标量表达式代码生成符号翻转 | **Killed** | **100% 复现** |
| `kovasmith_negative`（`C04`） | `false_accept` | 前端类型/所有权/效果检查漏报非法程序 | **Killed** | **100% 复现** |
| `kovasmith_poly_agg`（`C05`） | `wrong_layout_ignore_tail_pad` | `@repr(.c)` 聚合结构体尾部对齐填充计算错误 | **Killed** | **100% 复现** |
| `kovasmith_lifecycle`（`C06`） | `fifo_defer_order` | 作用域退出时 `defer` 误按 FIFO 而非 LIFO 逆序清理 | **Killed** | **100% 复现** |
| `kovasmith_backends`（`C07`） | `all_kova_backends_shared_bug` | 5 个后端（Direct/LLVM/Wasm32）共性前端降级 wrong-code | **Killed** | **100% 复现** |
| `kovasmith_emi`（`C08`） | `emi_variant_miscompile` | `-O2` 在死分支 EMI 注入下的控制流错误优化 | **Killed** | **100% 复现** |
| `kovasmith_build_cas`（`C09`） | `stale_cas_false_hit` | 叶子模块语义修改后增量 CAS 误命中陈旧缓存产物 | **Killed** | **100% 复现** |
| `kovasmith_toolchain_compat`（`C10`） | `fmt_semantic_drift` | `kova fmt` 格式化改写源程序可观测运行时语义 | **Killed** | **100% 复现** |

## 4. 备选方案与否决理由

1. **否决「仅用多后端/多优化级别互作 Oracle（Differential-Only without Reference Evaluator）」**：无法发现 HIR/KIR 前端共性降级错误，已在 `all_kova_backends_shared_bug` 实验中证实必须保留独立参考求值器。
2. **否决「直接复用 `kova-pl/kova` 内部前端 AST / 类型检查器生成测试程序」**：会导致验证仓与被测编译器共变耦合（Co-evolution Coupling），一旦编译器类型规则改坏，生成器会同步顺从错误语义。
3. **否决「在 `kova-validation` 内重造一套独立 IR SMT 翻译验证器」**：与 `KOV-26` / `Formal Verification Research` 职责重复且维护成本极高；外部黑盒层专注可执行观测语义与源码级保签名缩减，TV/SMT 直接消费主仓既有证明证据。

## 5. 验收门禁与后续演进方向

- **CI 常驻门禁**：`Validation CI` 已将 `VLD-C01` 至 `VLD-C11`（含 `python3 -m vld evaluate-kovasmith`）全部纳入每次 PR 与 Nightly 必过门禁，要求真实编译器在线（缺省不静默退化为模拟自比对）、`false_positives == 0`、`mutation_score == 1.0`、`minimized_reproduction_rate == 1.0`。
- **与 `[P-KOV-122]` / `[P-KOV-123]` 的衔接**：`[P-KOV-122]` 在主仓排他窗口协调完成后接入 `channel=instrumented` 白盒 Sanitizer/边覆盖反馈（`VLD-H*`）；`[P-KOV-123]` 基于本里程碑产出的确定性套件构建分层预算调度、FailureBundle 去重索引与 Swarm 自动回流闭环（`VLD-O*`）。
