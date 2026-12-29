# 路线图（Roadmap）

> 状态基线：2026-12-29（M1–M4 已落地；M5 已建立 R03 READY 的 v0.1.0 初始真实基准，仍只有 curated 片段；M6 证据强绑定、M7 动态调度、M8 可靠性整改、M9 复查整改、M10 审计整改、M11 Phase 5 自动 Lint 与交付门禁、M12 文档模块化与渐进加载已落地；Qiling 适配器、契约、黑板导入、1.4.6 静态受控目标与 1.4.11 动态 busybox 真实执行已落地；fuzz runner、结果契约、adapter 与黑板导入已落地但尚无固定 AFL++ 镜像真实 campaign；G-18 多 Agent 协同层已落地咨询式派单、租约 fencing、分片合并与覆盖汇总；仿真 L1–L4 已验证，其中 L3/L4 为 Malta 通用内核下的真实 nginx 服务，L5–L7 未验证）。当前仓库已交付 Phase 0–5 确定性流水线、覆盖率/Strict 门禁、
> 结构化契约、fail-closed 沙箱入口与合成基准；本文件描述在此之上的 **V2 渐进式架构**。
>
> 这是实施计划，不代表下列能力已经全部实现或通过测试。每个里程碑落地前都必须
> 以源码、测试和实际运行结果为准；未完成项不得写进 README / SKILL 的能力声明。

## 0. 一页概览

| 层次 | 当前状态（2026-11） | 目标状态 |
|---|---|---|
| 确定性流水线 | Phase 0–5 已落地；门禁可阻断 | 保持不变，作为控制平面与最终裁决者 |
| 黑板 / 动态探索 | M1 已落地：事实/候选/意图/提示持久化，事件日志 + 快照 + 去重 + 状态机；M7 已落地确定性调度（规则、去重、依赖、准入、重试、回写、阶段前进/回退）；G-18 已落地多 worker 协同（咨询式派单、CAS/租约 fencing、分片候选合并与覆盖汇总），不提供跨机队列或抢占 | Fact / Candidate / Intent / Hint 持久化，可回放、可去重、可预算 |
| 数据契约 | 36 种 schema，含 Fact / Intent / Hint / EmulationPlan / ServiceEmulationCase / EmulationRunRecord / EmulationServiceImport / EmulationResult / BoardState / BoardEvent、QilingPlan / QilingEvent / QilingImport、FuzzPlan / FuzzResult / FuzzImport、SchedulerRules / SchedulerResult、MultiAgentDispatch / MultiAgentMerge / MultiAgentCoverage、ToolIndex、ReportLintRun、DeliveryRecord、DeliveryPackageCheck、`evidence/1.1` 与 `emba-import/1.0`；状态转换由 [`board_transitions.py`](scripts/board_transitions.py) 校验，M6 起强制候选自带 run/固件、证据同 run/同固件/同目标并检查生命周期 | 随适配器扩展 `EmulationResult` 后端字段，保持向后兼容 |
| 沙箱 | [`sandbox_run.py`](scripts/sandbox_run.py) 已 fail-closed；目录与单文件输入、QEMU、Qiling 和解包均经该入口，`exec_paths.py` 清单无未分类调用；宿主机静态分析器仍是显式 opt-in 且触发 Coverage 硬缺口 | 所有不可信输入执行统一入口；隔离失败不回落宿主机 |
| EMBA / Qiling / QEMU / Fuzz | M3 的 EMBA 适配仅用于导入既有日志；M4 的 [`emu_plan.py`](scripts/emu_plan.py) / [`emu_run.py`](scripts/emu_run.py) 已落地并经沙箱执行 QEMU；[`emu_service.py`](scripts/emu_service.py) 已用真实 nginx 达到 L3/L4；Qiling 适配器已落地，静态受控目标已在 Qiling 1.4.6 下执行、动态 `busybox` 已在 Qiling 1.4.11 下执行并产出 Evidence；fuzz 适配器可经沙箱启动 AFL++ 并把 crash/未发现/阻断结果回写黑板 | 适配器只消费既有产物；整机仿真按架构/内核/init/网络判据执行，输出统一 `EmulationResult` |
| 检测质量评估 | 合成基准 + 回归门禁；真实基准 v0.1.0 已通过 `--require-real-ready`（3 个 curated 片段、3 个 reviewed 标签、真实基线 P/R/FPR）；仍有复核与覆盖边界 | 扩大独立设备 family、完整镜像与双人人工复核 |
| EALB | 校准工具已就绪，样本不足时标 `heuristic` | 用真实工时样本校准，并在报告中限定适用范围 |

**近期优先级**：M1（契约与黑板）、M2（资源与沙箱统一）、M3（EMBA 适配器）、M4（整机/定向仿真）已落地；2026-11-05 复查把 **M6 证据强绑定**与 **M7 动态调度闭环**提到 M5 之前并已落地：前者堵住「证据与候选不同 run/固件/目标也能升级」，后者把 Fact→Intent→执行→回写→阶段回退连成可审计闭环。2026-11-10 按 `writing-block.md` 完成 **M8 可靠性整改**（跨进程事务、CAS、确认策略、原子回写、遍历错误、输出权限、分析器隔离、真实基准门禁、故障注入）。2026-11-11 按 `AUDIT-2026-11-11.md` 完成 **M9 复查整改**（判据语义、CWE/真实基准、能力阶梯、哈希链/尾行恢复、CI、租约回收、Python 版本）。2026-11-19 按 `AUDIT-2026-11-19.md` 完成 **M10 审计整改**（fencing token、证据三层验证、真实基准完整契约、`report_lint`、fsync 错误分类、服务级运行记录模板、CI 证据留档）。2026-11-23 落地 **M11 Phase 5 自动 Lint 与交付门禁**：[`phase5_gate.py`](scripts/phase5_gate.py) 成为唯一正式入口，报告生成后先自动 strict `report_lint`，通过才跑 Coverage，最后由 [`delivery_gate.py`](scripts/delivery_gate.py) 把报告哈希、Coverage `gate-config` 绑定与可选 Evidence 复核串成可机器阻断的交付判定；失败写 `BLOCKED` 并保留现场。同日落地 **M5 真实基准工具链**（来源扫描、采集、标签复核、A–F 准入、清单组装、Holdout 隔离、端到端夹具），但真实样本数据仍为空；危险 sink 服务目标、多 applet 与厂商内核仍未验证。M0 的盘点动作持续进行，不单独占一个版本。

2026-12-29：**M5 v0.1.0 初始真实基准**已完成，清单达到 R03 `READY`，固定 `sink_scan` 基线可复现
Precision / Recall / FPR 与本地成本；真实报告上的 Phase 5 strict 实跑保留为 `BLOCKED` 证据。
详细结果与边界见 [`docs/audits/2026-12-29-g14-real-benchmark.md`](docs/audits/2026-12-29-g14-real-benchmark.md)。

2026-12-29：**G-16 fuzz 执行与回写链**已落地 `FuzzPlan` / `FuzzResult` /
`FuzzImport`、容器内 `fuzz_runner.py`、只经 `sandbox_run.py` 启动的
`adapter_fuzz.py`，以及 `board_store.py import --fuzz`。结果显式区分 crash、
no-crash-observed、blocked 与 incomplete；crash 必须对应适配器重新哈希的普通文件，
runner 自报不能升级。当前只有合成目标、假 sandbox 与假 AFL++ 自检，尚缺固定版本
AFL++ 镜像上的真实 campaign。

2026-12-29：**G-18 多 Agent 协同层**已落地
[`board_multiagent.py`](scripts/board_multiagent.py)：`dispatch` 只给 READY Intent 的
咨询性分配，执行权仍由 `board_scheduler.py claim` 的黑板锁、CAS、`lease_id` 与 `fence`
授予；`merge` 合并独立分片候选，按位置保留高置信度并写入 `dupes`，同 ID 内容冲突
及缺分片 fail-closed；`coverage` 汇总调度任务与分片完成度，不替代 Coverage Gate。
新增 `multiagent-dispatch/1.0`、`multiagent-merge/1.0`、`multiagent-coverage/1.0`
契约和 `multiagent_selftest.py`；当前仅在单机本地文件系统验证，不是分布式队列。

2026-12-29：**G-15 服务级仿真**已落地真实 L3/L4 记录。`emu_service.py` 经
`sandbox_run.py` 启动真实 OpenWrt rootfs 与 nginx，保存服务启动、guest 监听、
受控请求、HTTP 200、Access Log Trace 及所有补丁/限制；`board_store.py
import --emulation-record` 校验 run、Intent、固件与 artifact 哈希后回写黑板。
记录见 [`assets/qemu/real-run-service/README.md`](assets/qemu/real-run-service/README.md)。
本次服务级路径是 QEMU 全系统；Qiling 仍只覆盖单二进制 / 单 applet 的 L1/L2。
该记录不证明危险 sink（L7）、NVRAM（L5）、完整多进程/IPC（L6）或厂商 ath79 内核。

## 1. 设计原则

1. **确定性控制层不交给模型。** 证据完整性、覆盖率、Strict Gate、沙箱、预算和最终报告
   由代码执行；模型和工具只能提出线索，不能自行认定漏洞成立，也不能绕过硬门禁。
2. **事实与结论分离。** 「观察到 `connect()`」是 Fact；「因此存在 RCE」是 Candidate。
   普通运行事件、扫描告警、工具退出码 0 都不等于漏洞。
3. **失败要可区分。** `FAILED`、`BLOCKED`、`NOT_APPLICABLE`、`TIMED_OUT` 与
   「负面验证」是不同语义；不得把「仿真失败」解释成「漏洞不存在」。
4. **先单 Agent，后并发。** 初期采用单 Agent + 持久化黑板，先把事件日志、回放、去重
   和预算做对，再考虑多 Agent。
5. **复用现有目录。** 不为了架构图搬迁代码；在 `scripts/`、`references/`、`assets/`
   内渐进扩展，保持现有 CLI 与门禁语义。

## 2. 目标架构

```mermaid
flowchart TD
    A[固件身份与 SHA-256] --> B[Phase 0–5 确定性流水线]
    B --> C[结构化产物与 Evidence]
    C --> D[Blackboard：Fact / Candidate / Intent / Hint]
    D --> E[Planner / Scheduler]
    E --> F[预算、策略、资源准入]
    F --> G[Sandbox Runner]
    G --> H[EmbaAdapter / QilingAdapter / QemuAdapter]
    H --> I[EmulationResult 与 Evidence 归一化]
    I --> D
    D --> J[漏洞类型专属验证与状态转换]
    J --> K[Coverage Gate / Strict Gate]
    K --> L[报告与审计事件]
```

控制平面（Phase 0–5、门禁、沙箱、报告）继续负责「什么算完成」；黑板层负责
「下一步查什么」。两者通过版本化契约交换数据，不允许黑板直接改写门禁结论。

## 3. 黑板对象模型

黑板是审计过程的唯一可恢复状态源：`audit-board.json` 保存快照，
`audit-events.jsonl` 保存追加式事件日志。所有对象都绑定 `run_id`、固件 SHA-256、
来源与工具版本。

### Fact

有来源支持、带适用范围的客观观察，例如发现 ELF、解析出架构、EMBA 报告识别出服务、
某次仿真观察到 `connect()`。至少记录：

- `fact_id`、类型与值；
- 固件 SHA-256；
- Evidence 引用；
- 来源定位（文件、偏移、报告行、运行 ID）；
- 工具 / 规则版本；
- 时间与适用范围。

历史冲突保留，用 `supersedes` / `contradicts` 表达。Fact 不是全局永真结论，
换固件、换配置、换工具版本后必须重新确认。

### Candidate

未验证的漏洞线索：漏洞类型、目标组件、支持与反对证据、验证计划、状态、失败原因。
扫描告警或模型判断只能创建/更新 Candidate，不能直接升级为 `VERIFIED`。

### Intent

可执行任务：任务类型、目标、触发它的 Fact / Candidate / Evidence、前置条件、参数、
权限、预算、超时、重试上限、去重键、停止条件、预期产物。Intent 是调度单位，
不是结论。

### Hint

只影响优先级或触发受控审查；不是证据，不能单独改变漏洞状态或交付状态。

### 生命周期与回退

- Candidate 状态转换由显式函数执行：`validate_transition(candidate, target_state,
  evidence_set, policy)`。
- 跨阶段回退写 `BACKTRACK` 事件，记录触发证据、源/目标阶段、原因、预算与批准策略；
  不得悄悄覆盖旧结果。
- 阶段内循环必须有预算、去重、最大尝试次数和停止条件。

## 4. 统一契约：EmulationResult

不同后端可保留专属字段，但公共部分必须一致：

- `schema_version`、`run_id`、`intent_id`；
- `firmware_sha256`、`target_sha256`（适用时）；
- `backend` 与工具版本；
- `status`：`SUCCESS` / `PARTIAL` / `FAILED` / `BLOCKED` /
  `NOT_APPLICABLE` / `TIMED_OUT`；
- `environment`：架构、RootFS、配置、网络、依赖；
- `observations` 与 `evidence_refs`；
- `artifacts`：原始报告、日志、输出文件及 hash；
- `resource_usage`；
- `failure`：类别、原因、阶段、是否可重试；
- `limitations`：未覆盖内容、环境差异、解释边界。

`SUCCESS` 只表示任务按契约完成，不代表漏洞已验证；`PARTIAL` 不得静默折叠为成功。
所有产物绑定运行 ID、固件 hash、工具版本与参数，保留原始日志引用以支持复核和重放。

### Evidence 归一化

原始 syscall / Hook 日志按三层处理：

1. **事件过滤**：按任务目标、事件类别、调用来源与上下文过滤（网络关注
   `connect` / `sendto`，文件关注 `open` / `read` / `write`，进程关注
   `execve`）。规则版本化，保留原始日志引用或必要采样。
2. **命中后捕获上下文**：有限前后调用窗口、进程/线程、模块与地址、调用栈（可用时）、
   规范化参数、输入样本 ID、Hook 类型/位置、规则 ID、stdout/stderr 与原始产物引用；
   敏感值按数据分类脱敏。
3. **Evidence 归一化**：`evidence_id`、`run_id`、固件与目标二进制 hash、工具/版本、
   Hook 机制与位置、过滤规则 ID/版本、时间、事件类型、规范化参数、原始日志/产物引用
   及 hash、环境、资源消耗、解析状态与限制。

注意：`system()` 是 libc 等运行库函数，不是 Linux syscall；应标为库函数/API Hook，
`execve` 等才是 syscall Hook，二者不能混为同一种事件。

## 5. 门禁分层

G1–G7 必须是代码校验器，而不是 Prompt、README 或报告模板。每个 Gate 定义输入对象、
必需字段、验证逻辑、失败码、豁免策略和测试用例。

| 层 | 回答的问题 | 失败时 |
|---|---|---|
| Evidence Integrity Gate | 来源、身份、hash、运行关联、格式是否完整 | 证据不可用，不得进入结论 |
| Coverage Gate | 要求的阶段、目标、分析类别是否覆盖 | 披露缺口或阻断 |
| Strict Gate | 是否满足交付硬性条件 | 不交付 |
| Risk Disposition | 未解决问题如何披露、缓解或接受风险 | `PASS_WITH_DISCLOSURES` / `FAIL` |

要点：

- 不要对所有 Fact 强制要求漏洞触发字段。「发现一个 ELF」只需对象身份、来源证据、
  解析规则和适用范围；漏洞验证按漏洞类型定义标准。
- `Candidate → VERIFIED` 必须通过漏洞类型专属规则，并由显式状态转换函数执行；
  禁止任意代码直接写入 `VERIFIED`。校验失败返回结构化原因，例如
  `MISSING_TRIGGER_CONTEXT`、`EVIDENCE_NOT_BOUND_TO_RUN`、
  `TARGET_HASH_MISMATCH`、`EXPECTED_ACTUAL_NOT_SUPPORTED`、
  `VALIDATION_CRITERIA_NOT_MET`。
- Evidence 完整性通过只代表证据可用且可追溯，不代表漏洞自动成立。
- `ACCEPTED_WITH_RISK` 是风险处置状态，不是漏洞真实性状态；不能把
  `HYPOTHESIS` / `UNVERIFIED` 变成 `VERIFIED`。
- 交付状态可用 `PASS`、`PASS_WITH_DISCLOSURES`、`FAIL`，但必须定义
  可披露缺口与不可豁免要求。

## 6. 沙箱与资源准入

- 所有解包、二进制执行、仿真和外部工具调用统一经过 Sandbox Runner。
- Docker / Podman 或等效隔离启动失败时 **失败关闭**，不能退回宿主机执行。
- 限制网络、挂载、权限、CPU、内存、磁盘、进程数、运行时间和产物大小。
- 不向任务暴露宿主机凭据、SSH Agent、Docker Socket 或不必要的敏感目录。
- 记录镜像、配置、权限、挂载和网络策略版本；审计所有执行分支，防止工具分支绕过沙箱。
- 执行前由 Resource Manager 做资源准入。QEMU 可先从最多 1 个并发、Qiling 1–2 个
  并发开始校准，按实际硬件与耗时调整；资源不足时排队，而不是先启动再发现不足。

## 7. 适配器边界

### EmbaAdapter

先解析既有 EMBA 产物，再按需增加受控调用。校验 `run_id`、固件 hash、工具版本和
环境，结构化解析服务、ELF、架构、依赖、RootFS、启动信息、失败状态，并引用原始报告
和日志。必须区分三类观察，且三者不能互相替代：

1. 报告 / 静态分析识别出服务或二进制；
2. 仿真中实际观察到进程运行；
3. 在特定网络与运行配置下探测到端口响应。

**服务可达不等于 Qiling 可以接管服务。** 转入 Qiling 前必须明确目标二进制路径与 hash、
架构/ABI、解释器与依赖、RootFS 或替代环境、启动参数、配置和输入，并判断目标是否适合
用户态仿真。条件不足返回 `BLOCKED` 或 `NOT_APPLICABLE` 并说明原因。

### Qiling 与 QEMU 分流

- **Qiling**：目标二进制明确、依赖环境可构建、可用受控输入定向验证的用户态执行场景。
- **QEMU 全系统仿真**：依赖固件启动、init 流程、服务初始化、进程间交互或系统配置的场景。

复用 EMBA 代码、规则或其他上游资产前，核对具体版本的许可证、依赖和分发义务。

## 8. 里程碑

### M0：盘点现状（持续）

逐项核查遗留问题，区分「已实现 / 部分实现 / 有代码但未验证 / 未实现」；实际运行测试，
记录命令、版本、退出码与结果。重点确认 Strict、Coverage、沙箱和结构化证据的真实调用路径。

**现状**：2026-10 已完成一轮门禁、契约、沙箱入口与合成基准整改；M3/M4/M7 落地后
selftest 覆盖 40 组 / 516 条断言，[`exec_paths.py`](scripts/exec_paths.py) 已给出 57 个脚本 / 39 条子进程调用的
分类清单（`host-static-analyzer` 2 条，结构分析器另有 sandbox-client 路径；解包客户端归为 sandbox-client）。2026-11-06 增加 Phase 0 前置的 [`scripts/tool_index.py`](scripts/tool_index.py)：工具与能力清单外置在
[`assets/tool-registry.json`](assets/tool-registry.json)（`tool-registry/1.0`，41 个工具 / 54 项能力），探测这些实现的版本与
可用性，输出 `00-tool-index.json`；缺失工具给出官方文档、固定安装配方与 fallback，不让 Agent
在 Phase 1/4 才撞 `command not found`。注册表加载失败即退出 2，`--registry` 可替换。沙箱已在无运行时、Python 桩运行时与 **Ubuntu 24.04.5 + Docker 29.9.2** 下验证
fail-closed、资源准入、超时清理与容器内权限；[`sink_scan.py`](scripts/sink_scan.py) 的 ast-grep / semgrep
仍属宿主机静态解析。

2026-12-28 的 skill 缺口审计见 [`docs/audits/2026-12-28-skill-gap-audit.md`](docs/audits/2026-12-28-skill-gap-audit.md)：P0 文档/门禁不一致、G-04 `NOT_FOUND` 空理由绕过、G-12 领域词典/ADR 与 G-13 真实固件 dry-run 已完成，其余项按该文档的修复顺序推进。G-13 的命令、失败点、人工介入点与成功标准见 [`docs/audits/2026-12-28-skill-e2e-dryrun.md`](docs/audits/2026-12-28-skill-e2e-dryrun.md)。

**验收**：盘点结果以命令、版本、退出码记录并可复算；每条能力声明都能对应到源码或
测试，而不是只引用 README。记录随审计交付物保存，不在仓库里堆能力声明式文档。

### M1：契约与黑板

定义 Fact、Candidate、Intent、Evidence、EmulationResult、BoardState；实现事件日志、
快照、去重和合法状态转换；增加单元测试，并让 Phase 0–5 接入时不改变既有门禁语义。

**交付物**

- [`scripts/contracts.py`](scripts/contracts.py) 增加上述 schema 的校验器，并保持向后兼容；
- 黑板读写与事件日志（`audit-board.json` / `audit-events.jsonl`）；
- `validate_transition` 与结构化失败原因；
- Phase 0–5 的产物可以导入黑板，门禁仍只读原有结构化产物。

**现状（2026-10-27，已落地；2026-11-05 补 M7；2026-11-06 补 ToolIndex）**：[`contracts.py`](scripts/contracts.py) 当时扩到 16 种 schema（含六个黑板对象与 `evidence/1.1`；M3 后为 17 种，M4 后为 21 种，M7 后为 23 种，含 QilingPlan / QilingEvent / QilingImport 与 SchedulerRules / SchedulerResult；增加 Phase 0 工具索引后为 24 种，含 `tool-index/1.0`；M11 后先为 25 种，含 `delivery-record/1.0`；Phase 5 自动 Lint 后为 26 种，增加 `report-lint-run/1.0`；新增交付包检查后为 27 种，含 `delivery-package-check/1.0`；G-15 增加服务 case、运行记录与导入包后为 30 种；G-16 增加 fuzz 计划、结果与导入包后为 33 种；G-18 增加多 Agent 派单、合并与覆盖后为 36 种）；
[`board_events.py`](scripts/board_events.py) 提供 append-only 日志、`seq` 校验与回放；[`board_store.py`](scripts/board_store.py) 提供快照、去重、
导入与状态转换；[`board_transitions.py`](scripts/board_transitions.py) 提供候选状态机与类型化证据校验。selftest 第 21 组
覆盖重复事件幂等、非法转换拒绝、跨 run 证据拒绝、快照删除后恢复、坏事件行报错和
Phase 0–5 产物导入。M7 已补确定性调度（[`board_scheduler.py`](scripts/board_scheduler.py)），G-18 已补多 Agent 咨询式派单、租约 fencing、分片合并与覆盖汇总；**未实现**：跨机队列、抢占式调度与 Intent 预算执行器。

**验收**：重复事件可去重；非法状态转换被拒绝；快照可恢复；事件日志可回放；
新增单测不改变现有 selftest 的门禁断言。

### M2：资源管理与沙箱

所有执行路径统一经过 Sandbox Runner；实现预算、并发准入、超时、资源限制和失败关闭；
用测试证明隔离失败不会静默转到宿主机执行。

**现状（2026-10-28，已落地）**：[`resource_manager.py`](scripts/resource_manager.py) 提供 `sandbox-policy/1.0`、跨进程
文件锁槽位与墙钟预算；[`sandbox_run.py`](scripts/sandbox_run.py) 升到 `sandbox-run/1.1`，容器与显式宿主机路径
都先准入，退出码 **5** 表示排队超时或预算耗尽；[`exec_paths.py`](scripts/exec_paths.py) 用 AST 盘点执行路径并对
未分类调用退出 1；selftest 第 22 组覆盖策略拒绝、排队、预算、超时清理、输出目录权限与清单。

**真实环境复验（2026-10-28）**：Ubuntu 24.04.5 LTS、内核 6.8.0-147、Docker 29.9.0、
`debian:bookworm-slim`。容器内实测 `uid=65534`、仅 `lo`、`CapEff=0`、`NoNewPrivs=1`、
内存上限 512 MiB、固件与根文件系统只读；`/out` 初版因宿主机目录 0755 而 `Permission denied`，
修复为补 other rwx + sticky（0755 → 1757）后可写。隐藏 docker 后 auto 退出 3，且不创建
输出目录；`sleep 30` + `--timeout 2` 退出 124，容器与临时输出目录均被清理；持槽时
`--queue-timeout 1` 退出 5，`--queue-timeout 15` 排队 4.2s 后成功；`--budget 2` 在排队中
耗尽预算退出 5；该环境全量 selftest 为 221 条断言 / 22 组全通过。

**剩余边界**：QEMU、Qiling 与 `sandbox_extract.py` 已接入 [`sandbox_run.py`](scripts/sandbox_run.py)；
宿主机 ast-grep / semgrep 仍保留显式 opt-in 模式，默认不使用，命中时由 Coverage
记为 `analyzer-host` 硬缺口。宿主 unblob 的外包器不完整，完整提取应使用官方容器。

**交付物**

- 执行路径清单与统一入口；
- 预算、并发队列、资源准入；
- 隔离失败、超时、清理的集成测试；
- Linux + Docker 环境下的实测记录。

**验收**：断开 Docker 后任何不可信执行都返回非零且不落盘宿主机；并发超限时排队而非
先启动；超时后容器与临时产物被清理。

### M3：EmbaAdapter

先解析已有 EMBA 产物，再按需增加受控调用；用真实产物 fixture 验证服务、ELF、架构、
依赖和失败状态解析；确保静态发现、运行进程、端口响应各自有明确语义。

**现状（2026-10-30，已落地）**：新增 [`scripts/adapter_emba.py`](scripts/adapter_emba.py)，离线解析 F50 / P99 / S09 /
L15 / L10 / S115，输出 `emba-import/1.0`；F50 必需，缺可选日志为 `partial`，坏行报
`PARSE_ERROR`，缺 F50 / 版本不符 / 固件哈希不符为结构化失败。`--require p99,s09,s115`
把指定产物提升为本次审计必需，缺失即 `failed` + `MISSING_REQUIRED_ARTIFACT`。
三类观察落成不同 `Fact.type`（`service` / `runtime-process` / `port-response`），
证据类型分别为 `static` / `emulation` / `dynamic`，不存在互升路径。P99 的 ELF 落成
`elf`、PE32 落成 `file`；L10 无开放端口时不生成 `port-response`；F50 的
`user_emulation_state` 按计数解释。[`contracts.py`](scripts/contracts.py) 增加 `emba-import/1.0` 校验器
（含 requirements 自洽与 observations 一一对应），`board_store.py import --emba` 在写入前
核对 run / 固件 / status；重复解析输出字节一致，重复导入保持幂等。selftest 第 23 组
覆盖上述路径。仓库内 `assets/emba-sample/` 是按本机 EMBA HEAD `65b7870fb` 的真实
写入点构造的**合成夹具**：F50 的 `write_csv_log()` 会固定追加 NA 填充列，L10 的值带
`IP address:` / `Network mode:` 展示前缀，S09 表头第 4 列 `version_rule` 实际写入的是
app name；适配器分别做了 NA 过滤、前缀剥离与字段正名，并由 selftest 第 23 组钉住。

**未完成**：尚未用真实设备导出的 EMBA 日志复验；受控调用 EMBA（按需启动）未实现。

**EMBA 的定位**：它只是**可选的产物来源**，不是本 skill 的前提。没有现成日志时，
不要为了导入去跑 EMBA；直接走 M4 的轻量整机仿真方法论。

**验收**：同一份 EMBA 产物重复解析结果稳定；缺字段/版本不符时返回结构化失败；
三类观察在黑板中类型不同、不能互相升级；不启动任何仿真即可完成解析。

### M4：轻量整机仿真（EMBA 方法论，不依赖 EMBA）

把 EMBA 的整机仿真流程提炼成不依赖它的判据与命令：架构/内核/init/镜像/网络/观测/失败
分类。优先用 `qemu-system-*` + 最小 ext2 镜像 + user-mode 网络，不安装 EMBA、不跑它的
模块流水线。

**现状（2026-11-03，执行器、真实 rootfs 启动记录、Qiling 适配器、1.4.6 静态目标与 1.4.11 动态 busybox 真实执行已落地）**：[`references/emulation-methodology.md`](references/emulation-methodology.md)
覆盖 P0–P5、架构与 QEMU 矩阵、镜像构建、启动阶梯、网络模型、证据字段与失败分类。
[`emu_plan.py`](scripts/emu_plan.py) 已实现只读探测（架构/init/内核/镜像参数/QEMU argv/blockers，不执行）；
[`emu_run.py`](scripts/emu_run.py) 已实现计划与哈希复核、固定经 `sandbox_run.py --mode sandbox` 执行 QEMU、
串口分类与 `EmulationResult` 输出；`assets/qemu/Dockerfile` 提供含 QEMU 与 e2fsprogs 的
执行镜像。selftest 第 24 组用假 sandbox 验证计划契约、哈希阻断、串口分类、`kernel-format` 回归与结果字段；第 25 组验证 Qiling 计划、事件过滤、负例与黑板导入。

**Qiling 适配器（2026-11-02，已落地）**：[`adapter_qiling.py`](scripts/adapter_qiling.py) 提供 `plan` / `run` / `parse`，只读解析 ELF 架构/解释器/DT_NEEDED，经 `sandbox_run.py --mode sandbox` 执行容器内的 [`qiling_runner.py`](scripts/qiling_runner.py)，按 trigger marker 与 sink hook 重算事件，输出 `qiling-plan/1.0`、`qiling-event/1.0`、`qiling-import/1.0`。普通 `connect()` 只记 `observed`；runner 自报但未命中的 sink-hit 会降级；`host_fallback` 与沙箱不可用一律 `BLOCKED`。`board_store.py import --qiling` 先 evidence、再 fact、最后 `EmulationResult`，并拒绝缺 Intent、跨 run 或跨固件。

**真实 Qiling 执行记录（2026-11-02 / 2026-11-03）**：在 Ubuntu 24.04.5 + Docker 29.9.2 上，Qiling 1.4.6 执行静态 MIPS 受控目标 `qltest-static` 成功；`openat("/etc/QLTEST")` 命中 trigger marker，产生 1 条 sink-hit、`SUCCESS` 结果、3 条 evidence / 3 条 fact，并导入黑板（evidence 4 / facts 4 / intents 1 / emulation_results 1，`verify` 通过）。Qiling 1.4.11 执行同一固件自带的动态 MIPS/musl `busybox cat /etc/QLTEST` 成功，guest 退出码 0，`open("/etc/QLTEST")` 命中 sink，生成 1 条 sink-hit、`SUCCESS` 与 3 条 evidence / 3 条 fact，黑板计数相同。原始产物、哈希、复现命令与边界见 [`assets/qiling/real-run-static/README.md`](assets/qiling/real-run-static/README.md) 与 [`assets/qiling/real-run-busybox-sink/README.md`](assets/qiling/real-run-busybox-sink/README.md)。

**版本修正（2026-11-03）**：Qiling 1.4.6 对动态 musl `busybox` 的 `FAILED / memory-error / UC_ERR_WRITE_UNMAPPED` 只说明该版本/该镜像的动态加载问题；1.4.11 复验成功，不能概括为「Qiling 不支持 musl」或「固件动态目标不可执行」。旧动态失败产物已删除；1.4.6 的静态成功记录保留。两项成功都只覆盖受控输入，不构成漏洞结论。

**真实启动记录（2026-10-30）**：Hak5 WiFi Pineapple Nano 的 OpenWrt 19.07.2 rootfs（1,965 个普通文件）在 Ubuntu 24.04.5 + Docker 29.9.2 + QEMU 7.2.22 的 Malta 机器上启动到 BusyBox `/bin/sh`，观察信号为 `shell-prompt`；计划、结果、沙箱报告、串口与文件哈希保存在 `assets/qemu/real-run-malta/`。该次使用 OpenWrt Malta 通用内核，**不是厂商 ath79 内核**；厂商 raw 内核独立尝试得到 `FAILED / kernel-format`（QEMU: not ELF），只能说明格式/machine 不匹配，不能据此判断 rootfs 不可用。

**未完成**：厂商内核/原机语义、网络与服务探测、固件动态二进制的多 applet/服务路径；动态 `busybox` 只验证了 `cat /etc/QLTEST` 一个 applet。`backend_version` 在静态记录中为 `unverified`（QEMU 7.2.22 / Qiling 1.4.6），动态记录中 runner 报告 1.4.11。

**交付物**

- [`references/emulation-methodology.md`](references/emulation-methodology.md)（已落地）；
- [`emu_plan.py`](scripts/emu_plan.py)：只读探测 rootfs，输出启动计划（架构、init 候选、内核需求、镜像参数、
  QEMU argv、blockers），不执行（已落地，`emulation-plan/1.0`）；
- [`emu_run.py`](scripts/emu_run.py)：经 [`sandbox_run.py`](scripts/sandbox_run.py) 执行 QEMU，采集串口、退出码与清理结果，输出
  `EmulationResult`（已落地，`emulation-result/1.0`）；
- `assets/qemu/Dockerfile`：含 `qemu-system-*` 与 `e2fsprogs` 的执行镜像（已落地）；
- 一个真实 rootfs 的可复现启动记录（命令、内核 sha256、串口日志、退出码）——**已落地**，见 [`assets/qemu/real-run-malta/README.md`](assets/qemu/real-run-malta/README.md)；
- [`adapter_qiling.py`](scripts/adapter_qiling.py) / [`qiling_runner.py`](scripts/qiling_runner.py)：Qiling 定向仿真适配器与容器内 runner（已落地，三份 Qiling schema）；
- Qiling 受控目标可复核 Evidence——**已落地**：静态 MIPS 目标（1.4.6）见 `assets/qiling/real-run-static/`，动态 busybox（1.4.11）见 `assets/qiling/real-run-busybox-sink/`；二者都只覆盖受控输入。

**验收状态：通过（仅限记录范围）。** 已在未安装 EMBA 的 Linux 环境（Ubuntu 24.04.5 +
Docker 29.9.2）让一个真实 rootfs 在 30 秒预算内启动到 `/bin/sh`；厂商内核失败也以结构化
`FAILED / kernel-format` 记录并给出原因；没有把「启动成功」或「端口开放」升级为漏洞结论。
该通过项只覆盖「真实 rootfs 用户态启动」：厂商内核、网络、服务仍未验证；Qiling 分支已完成契约/适配器/真实沙箱执行，并对静态受控目标与动态 `busybox` 产出 Evidence，但未覆盖多 applet/服务路径，不能据此声明完整固件仿真完成。

**定向分支（Qiling）**：整机起不来但目标二进制明确、依赖可控时，走 [`adapter_qiling.py`](scripts/adapter_qiling.py)；
已实现事件过滤、上下文捕获、Evidence 归一化，区分 syscall / API / 库函数 Hook；selftest
第 25 组用合成事件证明普通 `connect()`、无标记 `system` 与未命中的自报 sink-hit 都不会
生成漏洞证据。**该分支对已记录目标通过**：静态 MIPS 受控目标在 Qiling 1.4.6、动态 `busybox` 在 Qiling 1.4.11
中经真实 [`sandbox_run.py`](scripts/sandbox_run.py) 运行 [`qiling_runner.py`](scripts/qiling_runner.py)，均在受控输入下产生可复核 Evidence（过滤规则版本化、原始日志可追溯、
`BLOCKED` 与 `FAILED` 可区分）；但只覆盖单目标/单 applet，未覆盖网络、服务、多 applet 与厂商内核，
不能声明完整固件仿真通过。

### M6：证据与状态转换强绑定（先行，2026-11-05 已落地）

**为什么先行**：2026-11-05 复查确认，旧 `validate_transition` 对 contracts 采用可选导入，
导入失败就跳过结构校验；run / 固件只在候选或参数「有值」时才比较；目标哈希只在
policy 与 evidence 同时给出时才检查；无 schema 的历史弱证据仍可用于升级。结果是
「证据来自别的 run / 别的固件 / 根本没有结构」也可能把候选推到 `validated`。这类
缺口会污染后续所有基准与报告，因此先于 M5 修复。

**已落地规则**

- 候选必须**自带**合法 `run_id`（非空、≤128、无空白/控制字符）与 `firmware_sha256`（64 hex）；
  命令行参数只做一致性交叉校验，不再为缺失字段兜底。
- 进入 `validated` / `confirmed` 的证据必须是 `evidence/1.1`；无 schema、其他 schema、
  validator 异常或返回非数组一律 fail-closed。
- 所有参与判定的证据必须同 run、同固件；命令注入/缓冲区溢出/路径穿越/认证绕过/SSRF/
  反序列化还必须带 `target_sha256` 且彼此一致。
- 证据生命周期参与判定：`revoked`、`superseded_by`、`expires_at` 过期、`status=failed`、
  同 `conflict_group` 结论不一致、同 `evidence_id` 不同内容、`supersedes` / `contradicts`
  命中本次选中证据，均拒绝升级。
- [`board_events.py`](scripts/board_events.py) 不再静默过滤找不到的 `evidence_refs`；validator 缺失时返回
  `CONTRACT_UNAVAILABLE`，不返回成功。`board_store.py transition` 在追加事件前先显式
  校验证据引用并跑状态机，失败不落日志。
- [`board_transitions.py`](scripts/board_transitions.py) 升到 `board-transitions/1.1`，`check` 新增 `--target-sha256`；
  [`contracts.py`](scripts/contracts.py) 的 `evidence/1.1` 增加 `target_sha256` / `content_sha256` / `revoked` /
  `revoked_at` / `expires_at` / `superseded_by` / `conflict_group` / `supersedes` /
  `contradicts` 与 `source.tool_version` / `source.reliability` 可选字段。

**测试**：selftest 第 21 组新增 EV-01..EV-11 负例，分别覆盖候选缺 run、缺固件、证据跨
run、固件不一致、缺目标哈希、缺 schema、contracts 不可导入、多条证据中混入异 run、
证据撤销、证据过期、同冲突组结论不一致、证据声明取代同时选中的证据；另测
`board_store.py transition` 引用不存在证据时返回 `EVIDENCE_REF_NOT_FOUND`。M6 完成时
全量 selftest 为 25 组 / 311 条断言；M7 后为 26 组 / 331 条；加入工具索引第 27 组后为
27 组 / 344 条；M8 可靠性整改加入第 28 组后为 28 组 / 369 条；2026-11-11 复查整改后为
28 组 / 397 条。

**边界**：历史 `evidence/1.0` 仍可由 [`contracts.py`](scripts/contracts.py) 读取以兼容旧产物，但**不能**用于
`validated` / `confirmed`；黑板导入阶段仍允许先落盘弱证据，升级时统一拒绝。M6 只解决
「证据与状态绑定」，不解决 BoardStore 多进程并发一致性、Evidence 撤销后的黑板级联失效、
真实固件基准或 EALB 校准——这些仍归 M5 与后续工程化项。

### M7：动态调度闭环（2026-11-05 已落地）

**为什么需要**：M1 只把 Fact / Candidate / Intent / Hint 存进黑板，没有把「事实触发任务、
任务领取、执行结果回写、失败重试、阶段前进/回退」连成闭环。缺这一层，黑板只是静态台账；
有了它，探索才能在不绕过门禁与资源准入的前提下持续推进，并且每一步都能从事件日志复核。

**已落地**

- [`scripts/board_scheduler.py`](scripts/board_scheduler.py)：确定性调度器（单 Intent 单租约，可由多个 worker 并发消费），子命令 `plan` / `next` / `claim` /
  `complete` / `backtrack` / `status` / `rules`；规则从 JSON 读取，不把调度策略写死在代码里。
- `scheduler-rules/1.0`：`when` 支持 `fact_type` / `value_present` / `value_truthy` /
  `value_equals`，未知键直接拒绝；模板只允许 `{value.path}` 这类占位符，不执行表达式。
- 去重键 `dedupe_key = sha256(rule, version, type, target, params)`：同一事实、同一规则、
  同一目标重复评估只返回 `deduped`，不重复创建 Intent，也不增长黑板 revision。
- 优先级：规则 `priority` 0..100；Hint 命中每条 +5、封顶 +15，只改排序，不能绕过门禁或
  把 Candidate 升级。`depends_on` 按规则拓扑排序，环直接拒绝；依赖 Intent 未完成则
  `WAITING`，依赖失败/取消/缺失则 `BLOCKED`，不会永久等待。
- 资源准入：`claim` 先调用 `resource_manager.check_request`；超时/内存/CPU/PID/镜像越界，或策略未允许
  host 时即退出 5，Intent 保持 `open`。`claim` 不占并发槽——真实槽位仍由 [`sandbox_run.py`](scripts/sandbox_run.py)
  在启动命令时获取，避免「领了任务不跑」把槽位耗光。
- 结果回写：`complete` 先用 `scheduler-result/1.0` 校验结果，再写 Evidence / Fact，最后改
  Intent 状态；SUCCESS / PARTIAL / NOT_APPLICABLE → `done`，FAILED / BLOCKED / TIMED_OUT
  且 `retryable=true` 时在 `max_retries` 内回到 `open` 并保留 `last_failure`，超限则 `failed`
  并记录 `outcome`；重复回写同一结果幂等。
- 阶段：`board_store.py advance` 写 `PHASE_ADVANCED`，只能逐阶段前进且必须带原因/可选证据；
  `backtrack` 只能从黑板当前阶段回退，必须带触发证据。两类事件都进追加日志，可 replay / verify。
- 契约：[`contracts.py`](scripts/contracts.py) 新增 `scheduler-rules/1.0`、`scheduler-result/1.0`，`intent/1.1` 扩
  `priority` / `depends_on` / `attempts` / `outcome` / `result_refs` / `last_failure`；
  `PHASE_ADVANCED` 进入 `board-event` 事件类型。

**测试**：selftest 第 26 组覆盖规则合法/未知键拒绝、结果无输出拒绝、Fact→Intent 可追溯、
重复 plan 去重且 revision 不变、next 只列 READY、紧策略 exit 5 且 Intent 保持 open、
claim attempts 递增、可重试失败回 open、超过 max_retries 转 failed + outcome、新 Fact 生成
新 Intent、SUCCESS 回写 Evidence/Fact、PHASE_ADVANCED、BACKTRACK 与最终 verify。全量为
M7 落地时 26 组 / 331 条断言；加入工具索引第 27 组后 27 组 / 344 条；M8 加入第 28 组后
28 组 / 369 条；2026-11-11 复查整改后 28 组 / 397 条。

**边界**：同一 Intent 同一时刻只有一个租约持有者，不同 Intent 可由多个 worker 并发处理；G-18 的 dispatch 只是咨询性分配，执行权由 `audit.lock` + CAS + 租约 fencing 决定，合并与覆盖汇总见 [`references/multi-agent.md`](references/multi-agent.md)。没有并发抢占、跨机队列或分布式锁；WorkspaceLock 本身仍是本地阻塞文件锁，不参与租约，`heartbeat` / `reclaim` 只保护 Intent 代际。
`stop_conditions` 作为 Intent 的执行契约记录，由执行器遵守，调度器只强制 `max_retries` 与
状态机；`claim` 的资源检查是预检，不代替 [`sandbox_run.py`](scripts/sandbox_run.py) 的真实槽位与预算；这层不判断漏洞，
只保证「谁在什么证据下做了什么、失败如何分类、下一步为什么这样走」可审计。

### M8：可靠性整改（2026-11-10 已落地）

**为什么需要**：`writing-block.md` 的复查指出，M1–M7 的闭环在**并发、崩溃、证据强度与不可信输入**上仍有缺口：黑板追加无跨进程锁（A01）、`confirmed` 与 `validated` 共用证据策略（A02）、结果回写可能留下半份 Evidence（A03）、目录遍历错误被静默忽略（A04）、沙箱输出目录向 other 开放写权限（A05）、结构分析器在宿主机解析不可信文件（A06）、基准只有合成集（A07）、`claim` 检查与写入非原子（A09）、缺少故障注入测试（A11）。这些不是新功能，而是让既有闭环在失败与竞争下仍然可信。

**已落地**：
- **A01 / A09 事务与 CAS**：[`board_store.py`](scripts/board_store.py) 升 `1.1`，新增 `WorkspaceLock`（`audit.lock`，Windows `msvcrt.locking` / POSIX `fcntl.flock`，默认 10 秒超时）。`append` 在一次锁内完成 reload → dedupe → seq → `apply_event` → 追加事件（fsync）→ 原子快照；`set_intent_status` 支持 `expected_status`，`board_scheduler.py claim` 用 `expected_status="open"`，两个 worker 只有一个能领取。
- **A02 confirmed 证据策略**：[`board_transitions.py`](scripts/board_transitions.py) 为每类漏洞增加 `confirm_evidence_types`；`confirmed` 只接受运行时/仿真证据（命令注入、路径遍历、认证绕过、SSRF、反序列化 → dynamic/emulation；缓冲区溢出另接受 fuzzing；硬编码凭据可接受 static/manual）。`policy.criterion_evidence` 必须把每个 `required_criteria` 绑到本轮 Evidence ID；候选自带 `poc` / `trigger` 不再兜底。错误码 `CONFIRM_EVIDENCE_REQUIRED` / `CONFIRM_CRITERIA_EVIDENCE_REQUIRED` / `CONFIRM_CRITERION_UNBOUND` / `CONFIRM_EVIDENCE_REF_*`。
- **A03 原子结果回写**：新事件 `INTENT_COMPLETED_WITH_RESULTS` 携带完整 `scheduler-result/1.0`；`apply_event` 在一次重放中校验 worker/attempt、ID 冲突、悬空引用，然后同时插入 Evidence/Fact 并更新 Intent。`board_store.complete_intent` 只追加这一条事件；`board_scheduler.py complete` 不再先逐条写证据。任一冲突整笔拒绝。
- **A04 目录遍历错误**：[`sink_scan.py`](scripts/sink_scan.py) 的 `os.walk` 增加 `onerror`，记录 `walk-error`（path/error），计入 `skipped_files` 与 `scan_integrity.walk_errors`；verdict 直接 `failed`。[`coverage_gate.py`](scripts/coverage_gate.py) 把 `walk-error` 列为硬缺口并映射 `LAYER1_WALK_ERROR`。
- **A05 输出权限**：[`sandbox_run.py`](scripts/sandbox_run.py) 不再 `mode | 0o1007`；`--out` 默认 0700。POSIX 非 root 以宿主 `uid:gid` 运行，root（或 Windows）才用 65534 并临时 chown；退出时恢复原 mode/uid/gid。
- **A06 结构分析器隔离**：[`sink_scan.py`](scripts/sink_scan.py) 新增 `--analyzer-mode none|host|sandbox`（默认 none）。sandbox 经 [`sandbox_run.py`](scripts/sandbox_run.py) 在容器内运行 semgrep/ast-grep（network none、固件只读、资源上限、路径 `shlex.quote`），只回布尔；host 必须 `--i-understand-analyzer-host-risk`。`engine_status.isolation` 记录 mode/image/network/firmware_mount/host_execution/last_run；[`coverage_gate.py`](scripts/coverage_gate.py) 把 `host_execution=explicit-opt-in` 记为 `analyzer-host` 硬缺口（`LAYER1_ANALYZER_HOST`）。2026-11-10 在 Ubuntu 24.04 + Docker 29.9.3 上用真实 ast-grep 0.51.1 与 semgrep 1.184.0 镜像验证了命中、字符串误报过滤、引擎缺失三条路径；semgrep 在全离线容器里需要 `HOME=/tmp` 与 `--disable-version-check`。
- **A07 真实基准门禁**：[`bench_eval.py`](scripts/bench_eval.py) 新增 `--require-real`；`dataset.kind != real` 或 `real_firmware` 为 pending/unknown 时拒绝并明确「真实固件基准尚未建立」。合成基准继续作为契约回归，不冒充真实质量。
- **A08 / A10 能力边界**：README 增加 Qiling/QEMU 能力阶梯（2026-11-11 起为 L1–L7，见 [`references/emulation-capability.md`](references/emulation-capability.md)）与 EMBA 适配器 Implemented / Not implemented 表，避免把「日志解析」写成「会跑 EMBA」。
- **A11 故障注入**：selftest 第 28 组用两个并发进程追加 16 条证据、双 worker 抢同一 Intent、构造含已存在 Evidence 的结果验证整笔拒绝、写坏快照验证恢复、monkeypatch `os.walk` 触发遍历错误、检查 analyzer 默认/host/sandbox 三档与 `--require-real`。

**验收**：`PYTHONIOENCODING=utf-8 python scripts/selftest.py` → EXIT=0，**28 组 / 397 条断言**（复查整改后）；第 28 组全部通过。[`exec_paths.py`](scripts/exec_paths.py) 实测 22 个脚本 / 15 条子进程调用，`host-static-analyzer` 降为 2 条，`_sandbox_structural` 归入 `sandbox-client`。

**边界**：真实固件基准仍未建立（A07 只是门禁，不是数据集）；仓库不附带 semgrep/ast-grep 镜像，sandbox 模式的镜像需自备；真实镜像验证只在 Ubuntu 24.04 + Docker 29.9.3 手工执行，尚未纳入 CI；并发测试只在单机本地文件系统上跑，网络文件系统的 `flock` 语义未验证；WorkspaceLock 本身没有租约/心跳，进程被 SIGKILL 后依赖 OS 释放，长事务会阻塞其他写者（Intent 层已在 2026-11-11 加入租约/心跳/回收）。A08 当时只到 shell；2026-12-29 的 G-15 已补真实 nginx L3/L4，多进程/NVRAM/危险 sink 与厂商内核仍未验证。

### M9：复查整改（2026-11-11 已落地）

**为什么需要**：2026-11-11 的静态复查在 M1–M8 上又发现八处「契约存在但语义不足」的问题：证据 ID 绑定不等于判据语义成立、基准匹配不看 CWE/类别、真实基准只查两个标志位、仿真能力没有分级、事件日志不能处理崩溃尾行、没有 CI、claim 没有租约、Python 最低版本不一致。这些问题会让「测试通过」高于「证据成立」。

**已落地**
- **P1-01 判据语义**：Evidence 新增 `supports`（criterion / kind / details）。每个 `required_criteria` 都按类型检查 Evidence 类型、kind、必填 details（可达链 `path`、输入来源、sink/`argv` 等），同一 `execve` 不能同时冒充输入可控与 sink 执行。新增 `CONFIRM_CRITERION_TYPE` / `CONFIRM_CRITERION_UNSUPPORTED` / `CONFIRM_CRITERION_SEMANTICS`；结果记录 `criterion_sources` 与 `shared_evidence`。
- **P1-02 基准匹配**：Finding 新增 `cwe`；匹配拆成定位（同文件、行差 ≤3）/ 类型（类别相等；CWE 相等或已登记父子，缺失按剩余维度并标 missing）/ 证据（符号或文本）三阶段，`matched=type_ok and (location_ok or evidence_ok)`。输出 `matching.policy/stats/decisions`，FN 写未匹配原因；一对一分配，重复命中不计 FP。
- **P1-03 真实基准**：`--require-real` 逐样本要求厂商/型号/硬件/版本/文件系统、来源 URL、获取日期、授权、分发限制、解包清单、标签依据与独立复核；真实集必须同时含漏洞/安全/困难负样本，`synthetic=false`，指标增加 `by_filesystem` / `by_vendor`。这些是自报元数据，不是第三方鉴证。
- **P1-04 能力阶梯**：新增 [`references/emulation-capability.md`](references/emulation-capability.md)，把仿真拆成 L1 单函数/基本块 → L7 端到端 PoC，规定每级判据、运行记录字段、失败分类与晋级规则。该里程碑完成时为 L1/L2 Verified、L3 仅到 shell；2026-12-29 G-15 已把 L3/L4 补为 Verified，L5–L7 仍 Designed Only。
- **P2-01 崩溃恢复**：board event 增加 `prev_hash` / `hash` 哈希链；`read_events` 只允许最后一条无换行尾行不完整并记 `truncated_tail`，中间坏行报 `PARSE_ERROR`；`append_event` 遇中间损坏抛 `LOG_CORRUPT`，遇尾行先隔离为 `.torn-<UTC>` 再截断；事件与快照都 fsync，快照替换后同步父目录。
- **P2-02 CI**：新增 [`.github/workflows/selftest.yml`](.github/workflows/selftest.yml)，Linux 3.10/3.12 与 Windows 跑全量 selftest；另有 Docker 沙箱成功路径与隐藏运行时的 fail-closed 路径。macOS 自检暂时停用，避免排队阻塞主验证。所有启用 job 失败即红，不设跳过。
- **P2-03 租约**：`claim` 写租约（默认 900 秒，上限 86400），`heartbeat` 续租，`reclaim` 回收过期 `claimed`，`complete` 过期拒绝；非持有者报 `WORKER_MISMATCH`，过期报 `LEASE_EXPIRED`。旧式无租约的 `claimed` 不误回收。
- **P3-01 版本**：README 与脚本统一 Python 3.10+，CI 覆盖 3.10/3.12。

**验收**：`PYTHONIOENCODING=utf-8 python scripts/selftest.py` → EXIT=0，**28 组 / 397 条断言**。

**边界**：真实固件基准数据集仍未建立（P1-03 只是门禁与指标）；CI 配置尚未在 GitHub 实跑；租约回收没有做 SIGKILL 时序注入，只用不完整尾行与中间坏行模拟崩溃；该里程碑当时 L4–L7 无真实记录。当前 G-15 已补 L4 服务记录，L5–L7 仍未验证。

### M10：审计整改（2026-11-19 已落地）

**为什么需要**：`AUDIT-2026-11-19.md` 指出 M9 之后仍有七处「验证强度不足」：调度结果不绑定 worker/attempt/租约代际，旧 worker 可回写；`supports` 只检查自述语义，没有独立产物；真实基准只查标志位，没有分区与 Holdout 隔离；审计简报没有机器检查；fsync 失败没有分类；L3 以上服务级仿真没有运行记录；CI 结果只写在提交说明里。

**已落地**
- **R-01 fencing**：`scheduler-result/1.1` 强制 `worker` / `attempt` / `lease_id`；`claim` 生成不可复用 token `L-<attempt>-<32 hex>` 并令 `fence=attempts`；`heartbeat` 必须带 `--lease-id`；`complete` 在写任何 Evidence/Fact 之前同时匹配 worker/attempt/lease_id/租约代际/过期时间，旧 token 报 `STALE_LEASE`；终态保留 `completed_worker` / `completed_attempt` / `completed_lease_id`，三者全等才算幂等重复。旧 `scheduler-result/1.0` 只识别、不能回写。
- **R-02 证据三层验证**：新增 [`scripts/evidence_verify.py`](scripts/evidence_verify.py)（Schema / Semantic / Artifact-backed）。`supports[].details.artifact` 必须给出 id 或 path、SHA256、可信工具与版本、固件/目标哈希及该 kind 的最低材料；验证器重算文件哈希并限制在 `artifact_root` 内。[`board_transitions.py`](scripts/board_transitions.py) 在 `confirmed` 调用它，失败码 `CONFIRM_ARTIFACT_MISSING` / `INVALID` / `UNVERIFIABLE` / `VERIFIER_UNAVAILABLE`，验证器缺失时 fail-closed。
- **R-03 真实基准完整契约**：[`bench_eval.py`](scripts/bench_eval.py) 增加 `r03/1.0` 四分区（`synthetic-dev` / `real-dev` / `real-holdout` / `real-negative`）、`--require-real-ready`、`bench-real-readiness/1.0`、`bench-validation/1.0` 与 `REAL_*` / `PARTITION_*` 错误码；Holdout 泄漏、架构/厂商覆盖、标签独立复核、负样本证据都阻断。`synthetic_metrics` 与 `real_metrics` 分开，真实指标仅在就绪且 `--split all` 时 `authoritative=true`。
- **R-04 报告检查**：新增 [`scripts/report_lint.py`](scripts/report_lint.py)，检查五区块、固定状态词、已完成不等于已验证、关键发现是否有可核对定位；`--format json` 输出 `report-lint/1.0`，`--strict` 把 warning 升级为失败。它不替代 Coverage Gate；M11 起由 [`phase5_gate.py`](scripts/phase5_gate.py) 在报告生成后自动以 strict 调用，[`delivery_gate.py`](scripts/delivery_gate.py) 再独立绑定当前报告。
- **R-05 fsync 分类**：`board_events.fsync_dir` 返回 `{status, platform, errno, error, fd_closed}`；Windows 记 `unsupported`，POSIX 只对 `ENOSYS` / `ENOTSUP` / `EOPNOTSUPP` 降级，其余 I/O 错误抛 `DIR_FSYNC_FAILED`；文件 fsync、目录 fsync、快照替换分别有结构化错误码，关键审计事件持久化失败不返回成功。
- **R-06 服务级运行记录**：新增 [`assets/emulation-run-record-template.json`](assets/emulation-run-record-template.json)（`emulation-run-record/1.0`，`status=NOT_RUN`）与 [`references/emulation-capability.md`](references/emulation-capability.md) §7，规定 L3/L4 必须记录固件/rootfs/架构/后端版本/启动参数/网络/服务命令/请求响应/Trace/失败范围；端口可达不等于请求到达，请求不等于 Sink，Sink 不等于漏洞。
- **R-07 CI 证据**：GitHub Actions run `43206175413`（head `a545a23`）completed/success，6 个 job 全部 success；`sandbox-docker` 实际执行 checkpoint/pull/execute，`sandbox-fail-closed` 验证无运行时 `--check` 非零且 `host_fallback=false`。证据写入 README，不再只引用提交说明。

**验收**：M10 完成时 `PYTHONIOENCODING=utf-8 python scripts/selftest.py` → EXIT=0，**30 组 / 441 条断言**；M5 工具链后为 **35 组 / 451 条断言**；M11 完成后为 **36 组 / 453 条断言**，Phase 5 自动 Lint 后为 **37 组 / 455 条断言**；[`evidence_verify_selftest.py`](scripts/evidence_verify_selftest.py) 独立 179/179 通过；CI run 43206175413 全部 job success。

**当时边界**：M10 完成时真实固件数据集仍未建立，`real_metrics` 为空且不得对外宣称真实检出率；2026-12-29 已补初始 v0.1.0（见 G-14 记录），但仍不能外推为商业设备总体检出率。L3/L4 服务级仿真只有模板与判据，未启动真实服务；fsync 故障注入是 monkeypatch，不是真实断电或 SIGKILL；产物验证只能拒绝已知的模型/代理工具名，不能证明工具本身没有伪造；CI 的 Docker 作业只跑沙箱冒烟，不跑真实固件。

### M11：Phase 5 自动 Lint 与交付门禁（2026-11-23 已落地）

**为什么需要**：[`report_lint.py`](scripts/report_lint.py) 能查报告，但原先不在 Phase 5 的正式执行路径上，Agent 可以跳过；报告检查后被改动、Coverage 通过的报告与实际交付的不是同一份，也没有统一入口阻断。

**已落地**
- **唯一正式入口**：新增 [`scripts/phase5_gate.py`](scripts/phase5_gate.py)。它先冻结报告 SHA256，以 strict 调用 [`report_lint.py`](scripts/report_lint.py) 并写 `report-lint-run/1.0`，通过后才运行 Coverage Gate，最后运行 Delivery Gate。lint 失败时**跳过 Coverage**，但仍生成 BLOCKED 的 `41-delivery.json` 保留现场。
- **自动 Lint 契约**：[`contracts.py`](scripts/contracts.py) 增加 `report-lint-run/1.0`（报告 path/sha256/size、strict、命令、退出码、`result_sha256`、`environment`）；`passed` 必须等价 `exit_code==0` 且 `result.passed`，结果中的 `report_sha256` 必须等于冻结值。
- **报告绑定**：[`delivery_gate.py`](scripts/delivery_gate.py) 在 lint 前记录报告 SHA256 与大小，lint 后重算；期间变化报 `REPORT_CHANGED_DURING_LINT`，不沿用旧结论。[`phase5_gate.py`](scripts/phase5_gate.py) 把同一个 lint 脚本传给 Delivery，避免预检缺失却用默认 lint 通过。
- **strict lint**：以子进程调用 `report_lint.py --strict --format json`，要求退出 0、`passed=true`、结果中的 `report_sha256` 等于冻结值；lint 程序缺失、异常退出、JSON 损坏都记 `BLOCKED`。
- **Coverage 绑定**：只接受 `gate-config/1.1` 且 `profile=strict`、`result=pass`、`blocked` 为空、所有 required 检查 PASS；`inputs.report.sha256` 必须与当前报告一致。
- **Evidence 可选**：未要求且无证据时记 `NOT_APPLICABLE`；`--require-evidence` 时缺证据直接 `BLOCKED`，提供则逐条调用 [`evidence_verify.py`](scripts/evidence_verify.py)。
- **独立记录**：输出 `delivery-record/1.0`，与报告分离，避免报告自引用最终哈希；[`contracts.py`](scripts/contracts.py) 校验 PASS/BLOCKED 两种形态，BLOCKED 允许保留缺失或错配的哈希现场。
- **测试**：[`phase5_gate_selftest.py`](scripts/phase5_gate_selftest.py) 41 条断言 / 11 个场景，覆盖正常 PASS、lint FAIL、lint 程序缺失/JSON 损坏、Coverage FAIL/结果缺失/报告哈希不匹配、lint 后报告被改、Evidence 必需但缺失、用法错误与重复运行；[`delivery_gate_selftest.py`](scripts/delivery_gate_selftest.py) 另有 70 条断言 / 18 个场景。

**验收**：`PYTHONIOENCODING=utf-8 python scripts/selftest.py` → EXIT=0，**37 组 / 455 条断言**；[`phase5_gate_selftest.py`](scripts/phase5_gate_selftest.py) 独立 41/41、[`delivery_gate_selftest.py`](scripts/delivery_gate_selftest.py) 独立 70/70 通过；`contracts.py --kind report-lint-run` 校验通过。

**边界**：不替代 Coverage Gate，只编排并消费其 `gate-config`；Evidence 默认可选，只有 `--require-evidence` 才强制；尚未对真实审计报告运行（测试全用临时夹具）；未把当前工作区接入并重跑 CI；报告哈希只证明交付的是同一文件，不证明报告内容真实；Delivery 会再次 lint，这是为了保证最终记录独立绑定当前报告，不是重复判定。

### M12：文档模块化与渐进加载（2026-11-26 已落地）

**为什么需要**：README 与 SKILL 各自复制了阶段命令、门禁判据、脚本表和黑板书细节，分别膨胀到 1045 行与 1258 行。Agent 每次都要整篇读取，改一处还要同步多处；细节越多，越容易把未实现能力写成已实现。

**已落地**
- **入口分层**：README 收敛为人类入口（定位、安装、快速开始、能力导航、仓库布局），SKILL 收敛为 Agent 执行入口（强制规则、Phase 骨架、四道门禁、黑板/调度不变量、证据原则、任务路由、停止条件）。两者不再复制深水区判据。
- **按任务加载**：新增 12 篇 Reference：architecture、phase-workflow、coverage-gate、blackboard、scheduler、firmware-ingestion、static-analysis、dynamic-analysis、evidence-contracts、benchmark、development-guide、troubleshooting。SKILL 的路由表把任务映射到具体文件，并明确禁止默认读取全部 Reference。
- **权威关系**：契约与脚本实现是字段与判据的权威；Reference 只解释和导航，不另造一套 schema；README 不承担 Agent 执行规则。
- **自动检查**：新增 [scripts/check_docs.py](scripts/check_docs.py)（doc-check/1.0），检查必需 Reference、本地链接、references 引用、代码围栏与 SKILL 关键不变量；主 selftest 新增第 38 组，既跑仓库自检，也用坏链接夹具验证必须失败。
- **计数同步**：程序脚本数、selftest 组数/断言数、Reference 篇数和仓库行数均由实测值回填，文档不再沿用旧数字。

**验收**：`PYTHONIOENCODING=utf-8 python scripts/selftest.py` → EXIT=0，**38 组 / 455 条断言**；`python scripts/check_docs.py` → PASS，29 个文档、0 个问题。

**边界**：只改文档、文档检查与 selftest，不改审计代码与门禁语义；链接检查不联网，外部 URL 是否可达不在检查范围；第 14 组只抽检文档中的命令与 --flag，不能证明每条示例都可直接执行；行数不是验收指标，安全约束不得为了缩短文档而删除。

### M5：真实固件基准

建立合法来源、可追溯且有人工作为真值复核的真实固件基准。评估 Precision、Recall、
误报/漏报、覆盖率、成本和可复现性。合成样本适合回归测试，但不能代替真实基准；
EALB 等启发式估算应使用真实样本校准并报告适用范围。

**现状**：`assets/bench/manifest.json` 仍为合成基准（`real_firmware: pending`），只验证
流水线契约与指标计算。2026-11-23 已落地完整工具链：
[`adapter_iotvulbench.py`](scripts/adapter_iotvulbench.py) / [`adapter_iot_vulhub.py`](scripts/adapter_iot_vulhub.py) 只读扫描真实来源，
[`adapter_iotpwnbench.py`](scripts/adapter_iotpwnbench.py) 只登记 IoTPwnBench 合成用例（`dataset.kind=synthetic`，不得计入真实指标），[`bench_firmware_ingest.py`](scripts/bench_firmware_ingest.py)
采集并映射标签路径且拒绝合成候选写入 `real-*` 分区，[`bench_label_review.py`](scripts/bench_label_review.py) 强制独立复核，[`bench_admission.py`](scripts/bench_admission.py) 跑 A–F
六门，[`bench_real_manifest.py`](scripts/bench_real_manifest.py) 组装并预检，[`bench_split_guard.py`](scripts/bench_split_guard.py) 审计 Holdout 隔离，
最后由 `bench_eval.py --require-real-ready` 评测。端到端临时夹具 24 条断言全通过。

2026-12-29 已建立 [`assets/bench/real/manifest.json`](assets/bench/real/manifest.json) v0.1.0：
3 个公开来源的真实 rootfs regular-file 片段（OWASP IoTGoat ARM + OpenWrt 18.06.2
holdout + OpenWrt 18.06.5 目标性 hard-negative），3 个 reviewed 标签，manifest
`readiness = READY`，split audit 无告警。固定 `sink_scan` 基线的可复现结果为
Precision 0.076923、Recall 0.333333、FPR 1.000000，总扫描成本 0.22 秒 / 峰值 RSS
16 MiB。完整命令、成本、失败样本和限制见
[`docs/audits/2026-12-29-g14-real-benchmark.md`](docs/audits/2026-12-29-g14-real-benchmark.md)。
该数据集仍是 curated 片段，且复核依据是上游公告/修复提交和独立分析，不是新双人人工复核，
因此不得外推为商业设备厂商总体性能。

**验收**：基准清单含来源与许可；标签有复核人/时间；固定命令可复现指标；报告同时给出
Precision / Recall / F1 / FPR、成本与失败样本；真实基准与合成基准分开报告。

**工具链验收（已完成）**：M11 与 Phase 5 自动 Lint 落地后主 selftest 37 组 / 455 条断言全通过；独立测试
[`bench_ingest_selftest.py`](scripts/bench_ingest_selftest.py) 156/156（POSIX 跳过 junction 1 项）、[`bench_review_selftest.py`](scripts/bench_review_selftest.py) 49/49、
[`bench_real_manifest_selftest.py`](scripts/bench_real_manifest_selftest.py) 8 个用例 26/26、[`bench_source_selftest.py`](scripts/bench_source_selftest.py) 18/18；
[`bench_real_pipeline_selftest.py`](scripts/bench_real_pipeline_selftest.py) 25/25 跑通 ingest → review → admission → manifest →
split → `--require-real-ready`。初始真实基线与 Phase 5 实跑另见 G-14 记录；这些只证明
流水线、门禁和固定基线，不代表完整 skill 的真实固件检出能力。

## 9. 代码落位（复用现有目录）

不新建 `src/` 大搬迁；按现有约定渐进扩展：

```text
scripts/
  tool_index.py         # 已新增：Phase 0 前置工具探测（tool-index/1.0）
assets/
  tool-registry.json    # 已新增：工具/能力注册表（tool-registry/1.0，41 tools / 54 capabilities）
  contracts.py          # 现有：增加 Fact / Intent / EmulationResult / BoardState 校验
  board_store.py        # 新增：快照、查询、去重
  board_events.py       # 新增：append-only 事件日志与回放
  board_transitions.py  # 新增：validate_transition 与状态机
  adapter_emba.py       # 已新增：EMBA 产物离线解析（emba-import/1.0，可选）
  emu_plan.py           # 已新增：只读探测 + 启动计划（不执行）
  emu_run.py            # 已新增：经 sandbox_run 执行 QEMU 并归一化
  adapter_qiling.py     # 已新增：Qiling 计划/执行/事件归一化（qiling-plan/event/import 1.0）
  bench_source_common.py / adapter_iotvulbench.py / adapter_iot_vulhub.py  # 已新增：真实基准来源层
  adapter_iotpwnbench.py                                                   # 已新增：IoTPwnBench 合成来源适配（不得计入真实指标）
  bench_firmware_ingest.py / bench_label_review.py / bench_admission.py    # 已新增：采集、复核、准入
  bench_real_manifest.py / bench_split_guard.py                            # 已新增：清单组装与 Holdout 审计
  qiling_runner.py      # 已新增：容器内 Qiling Hook runner（无宿主模式）
  sandbox_run.py        # 现有：作为统一执行入口
  coverage_gate.py      # 现有：消费黑板导出的结构化产物
references/
  data-contracts.md     # 现有：同步新增 schema
  emulation-methodology.md # 已新增：不依赖 EMBA 的整机仿真方法论
  ...
tests/                  # 新增时再引入；当前先用 selftest.py 承载集成回归
```

目录调整必须服务于可测试性，不做纯审美搬迁。

## 10. 质量指标

每次审计输出：输入 hash、阶段状态、覆盖缺口、Candidate 状态分布、Evidence 来源完整率、
仿真成功/部分成功/超时/不可执行比例、资源消耗、真实基准 Precision/Recall、未解决假设、
人工决策与风险披露。不要只用扫描条数或模型候选数代表质量。

## 11. 主要风险与对策

| 风险 | 对策 |
|---|---|
| Fact 缺少来源/范围 | 绑定 Evidence、固件 hash 和运行上下文 |
| EMBA 静态结果被当作运行时事实 | 类型化 Fact，明确来源类别 |
| 把 EMBA 当仿真前提，安装/跑批耗时数小时 | 只导入既有日志；主路径按 [`emulation-methodology.md`](references/emulation-methodology.md) 用 QEMU 轻量启动 |
| Qiling 日志噪声大 | 过滤、上下文捕获、归一化三层处理 |
| Gate 只在 Prompt 中 | 代码校验器和状态转换测试 |
| 沙箱仅覆盖主路径 | 统一入口并测试失败关闭 |
| 只有合成样本 | 增加真实固件和人工复核 |
| 仿真失败被视为漏洞不存在 | 区分 `BLOCKED`、`FAILED`、`NOT_APPLICABLE` 和负面验证 |
| 过早多 Agent 并发 | 先做单 Agent、事件日志与回放 |

## 12. 实施前检查清单

- [ ] 所有执行路径均经过 Sandbox Runner。
- [ ] 每个任务绑定 `run_id`、固件 hash、工具版本和环境。
- [ ] EMBA 静态发现、实际进程和端口响应分开记录。
- [ ] 服务可达不会自动意味着 Qiling 可接管。
- [ ] syscall Hook 与库函数/API Hook 类型不同。
- [ ] Evidence 保留原始产物引用及 hash。
- [ ] Fact 字段按对象类型校验。
- [ ] Candidate → VERIFIED 由漏洞类型专属规则控制。
- [ ] Evidence Integrity、Coverage、Strict、Risk Disposition 分层。
- [ ] 失败、超时、不适用和负面验证结果可区分。
- [ ] 有真实固件基准和人工复核记录。
- [ ] 测试实际运行并记录结果，而非只引用 README 声称的数量。

## 13. 非目标

- 不在 M1–M2 之前引入多 Agent 并发或自动漏洞利用。
- 不把 EMBA / Qiling / QEMU 的输出直接当结论。
- 不为追求目录布局而大规模搬迁现有脚本、CLI 与门禁语义。
- 不用合成基准的数字对外宣称真实固件检测能力。

## 14. 完成定义

当以下条件同时成立，V2 架构才算落地：

- 任一 Fact 都能追到 Evidence、固件 hash 与运行上下文；
- Fact / Candidate / Intent / EmulationResult / BoardState 均有代码校验器；
- 所有解包、执行、仿真与外部工具调用都经过 Sandbox Runner，隔离失败 fail-closed；
- 整机仿真主路径不依赖 EMBA，能在只有 QEMU + 基础镜像的环境复现；
- `Candidate → VERIFIED` 只能由漏洞类型专属 `validate_transition` 改变；
- Evidence Integrity / Coverage / Strict / Risk Disposition 四层相互独立；
- 真实固件基准可复现地给出 Precision / Recall / 成本，合成基准只作回归；
- 失败、超时、`BLOCKED`、`NOT_APPLICABLE` 与负面验证在报告里可区分。
