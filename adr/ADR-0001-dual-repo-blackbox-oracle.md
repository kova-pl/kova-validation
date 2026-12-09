# ADR-0001：建立独立 `kova-validation` 双仓黑盒 Oracle 与防篡改边界（KOV-1067 / VLD-F01）

- **关联工单**：`KOV-1067`（`[VLD-F01] 建立独立 kova-validation 仓库与双仓 ADR`）、`KOV-1260`（`[PSC-04] 建立标杆共用验证合同、阶段准入和 SWM 调度协议`）
- **基线锁定**：`kova-pl/kova` @ `ad43a1fac8a3c14cd6da97e3c22d12a809aa9e7a`（Stage-0 `v0.4.3`）
- **状态**：`Adopt`（独立实验分支 `exp/vld-f01-f03-psc04-oracle-v1`）

## 1. 为什么必须双仓物理隔离

在单仓模式下，编码 Agent Worker 在修改编译器（`stage1/`）、运行时（`rt/`）或跑语言特性 A/B 盲测（`KOV-1196` / `KOV-1202`）时，与验收测试夹具位于同一工作树内，存在三类系统性污染风险：
1. **测试夹具共变污染**：Worker 为通过编译或回归顺手弱化断言、改写错误码或吞掉 `Unsupported` 状态；
2. **留出集（Held-Out）上下文泄露**：Worker 通过 `grep` / 文件索引直接读取隐藏变形测试向量（违反 `KOV-1159` `MVS-E01` 防泄露协议）；
3. **跨分支比较基准漂移**：`exp/r1-*` 至 `exp/r12-*` 各实验分支若各自维护私有断言格式，无法由 `KOV-1307`（`PSC-06`）横向对比。

## 2. 双仓职责切分

| 维度 | `kova-pl/kova`（主仓与 `exp/*` 原型分支） | `kova-pl/kova-validation`（独立外部验证仓） |
| :--- | :--- | :--- |
| **核心职责** | 编译器 `stage1/`、运行时 `rt/`、标准库 `std/` 及单元自检 | 跨分支黑盒语义契约、留出集防泄露 Oracle、四阶段标杆准入与 SWM 审计回执 |
| **Worker 权限** | 允许在指定 `exp/*` 写集与独立 `.keel-cache/exp-*` 内读写 | Worker 执行期只暴露 `suites/public/`，严禁挂载 `suites/held_out/`，目录树做前后 SHA-256 锁定 |
| **失败诚实原则** | 编译器输出结构化 `D3` 诊断（`E0930`–`E0999`） | 严格区分 `Pass / CompileReject / RuntimeTrap / Unsupported / Inconclusive`，禁止把 `Unsupported` 折算为 `Pass` |

## 3. 防篡改目录树哈希锁（Immutable Corpus Tree Lock）

每次验收执行前后，`vld.psc04_scheduler.compute_corpus_tree_digest()` 对 `schemas/`、`locks/`、`suites/public/`、`suites/held_out/` 全部字节计算确定性 SHA-256 Merkle 摘要：
- 若 Worker 运行前后摘要不一致，直接判定 `Outcome = TamperDetected` 并作废整轮实验回执；
- 若 `suites/held_out/` 中出现任何未与 `suites/public/` 物理隔离的泄露标记或哈希碰撞，直接阻断准入。
