# PSC-04：标杆共用验证合同、四阶段准入与 SWM 调度协议（KOV-1260）

- **关联工单**：`KOV-1260`（`PSC-04`）、`KOV-1067`–`KOV-1069`（`VLD-F01`–`VLD-F03`）、`KOV-1196`、`KOV-1162`（`MVS-E04`）
- **适用范围**：入口 B 全部语言/框架实验（`T1`–`T8`、`F01`–`F05`）及入口 C 全部长期标杆（`PSC A1–A6`、`PSC S1/S2`、`GooseDB`、`RaftKV`）

## 1. 四阶段准入门禁（Stage 0–Stage 3）

1. **Stage 0 `Environment & Corpus Lock`（环境与语料锁定）**：
   - 校验 `locks/toolchain-baseline.v1.json` 对应的 `baseline_sha`、独立 `cache_namespace`（`.keel-cache/exp-*`）以及 `LC_ALL=C`、`TZ=UTC`；
   - 计算 `kova-validation` 语料目录树前置 SHA-256 指纹 `pre_run_tree_sha256`。
2. **Stage 1 `Public Conformance & D3 Diagnostic Gate`（公开集与诊断质量门禁）**：
   - 运行 `suites/public/` 正负例；
   - 依据 `KOV-1162`（`MVS-E04`）实测结论（`D3` 诊断将 `auto/deepseek-v4.1-flash` 思维链推理税降低 `92.3x` 并使两模型首轮修复率达 `100%`），所有 `CompileReject` 用例必须输出 `D3_VERIFIED_MINIMAL_REPAIR_HINT` 结构（违反的 HIR 事实 + 具体反例 + 单一预核验最小修复提示），只输出裸错误码的 `D1` 诊断不予签收；
   - 若目标分支未声明某项 `required_capabilities`，必须诚实记为 `Unsupported`，**严禁折算为 `Pass`**。
3. **Stage 2 `Held-Out Anti-Leakage Black-Box Oracle`（留出集防泄露盲测门禁）**：
   - 仅在 Worker 进程彻底退出后，由宿主机外部 Oracle 挂载 `suites/held_out/` 执行；
   - 校验留出集源码与公开集源码 SHA-256 完全不交，且 Worker 工作区中零出现 `held_out_secret_markers`；
   - 复核 `post_run_tree_sha256 == pre_run_tree_sha256`，任何字节漂移立即触发 `TamperDetected`。
4. **Stage 3 `Resource & Agent Burden Receipt`（资源与 A/B/C/D 决策负担回执）**：
   - 依据 `KOV-1160`（`MVS-E02`）与 `KOV-1165`（`MVS-E07`），分别汇报机械标注（A）、局部语义决策（B）、非局部跨函数推理（C，目标 `= 0`）与业务本质复杂性（D），连同复制/分配预算与编译 RSS 一并归档。

## 2. SWM 宿主调度协议

- **写集隔离**：每个 Worker 绑定唯一 `exp/*` 分支与独立 `.keel-cache/exp-<slug>`，并发度遵循 `PSC 02` 上限（最多 2 条自举编译器实验 lane + 2 条轻量库/fixture lane）；
- **失败上限**：盲测模式下单任务最多允许 `2` 轮基于 `D3` 编译器诊断的自主修复，超限记为 `CompileReject` 或业务失败，禁止人工暗改提示词重刷。
