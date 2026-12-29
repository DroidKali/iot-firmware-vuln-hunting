# 架构与文档地图

本文件说明审计体系的层次、权威关系与文档分工。需要执行细节时，按 [SKILL.md](../SKILL.md) 的路由表加载对应 Reference，不要一次读完所有文档。

## 1. 三层结构

| 层 | 内容 | 位置 |
|---|---|---|
| 方法论层 | 什么算漏洞、什么算证据、如何选路 | [references/methodology.md](methodology.md)、[vuln-conditions.md](vuln-conditions.md)、[high-order-taint.md](high-order-taint.md) |
| 决策判据层 | 覆盖、状态、优先级、门禁 | [scripts/coverage_gate.py](../scripts/coverage_gate.py)、[board_transitions.py](../scripts/board_transitions.py)、[evidence_verify.py](../scripts/evidence_verify.py) |
| 原子能力层 | 扫描、提取、仿真、模糊、报告 | scripts/*.py、assets/ |

工作方式是「侦察 → 选路 → 调用 → 反馈 → 调整」，不是固定工具链。整链工具（FAT、Firmadyne、EMBA、FACT、firmwalker）只能做交叉验证，不能替代逐文件审计。

## 2. 两层执行模型

**宏观流水线（Phase 0–5）** 定义审计阶段和产物。阶段是审计范围的边界，不是调度单位。

**黑板调度（Blackboard + Scheduler）** 在阶段内部把 Fact 变成 Intent，领取、执行、回写。它不能跳过阶段，也不能绕过门禁。

| 问题 | 归属 |
|---|---|
| 现在该审计哪个文件 | Phase 2 Tier + Phase 3 计划 |
| 某个 Fact 该触发什么动作 | Scheduler 规则 |
| 动作能否执行 | 资源准入 + 沙箱 |
| 结论是否成立 | Evidence 验证 + 状态机 + Coverage Gate |
| 报告能否交付 | Report Lint + Delivery Gate |

## 3. 数据流

    Phase 0  tool-index / metrics / scope
    Phase 1  manifest / rootfs / extraction attempts
    Phase 2  tiering / EALB / audit plan
    Phase 2.5 review-list（计划 vs 声明 vs 结论）
    Phase 3  layer1 sinks / candidates / verified
    Phase 4  emulation / qiling / fuzz / evidence
    Phase 5  phase5_gate（report lint → coverage → delivery）

黑板是并行台账：board-events.jsonl 是真相源，board-state.json 是加速快照。事件带 seq、dedupe_key 和 SHA256 哈希链。多 worker 通过同一 Intent 的 CAS 与租约 fencing 互斥，不同 Intent 可并行领取；静态分片写独立文件后再由合并器汇总。

## 4. 权威关系

文档与实现冲突时，以实现为准，并修文档。

| 主题 | 权威 |
|---|---|
| schema 与字段 | [scripts/contracts.py](../scripts/contracts.py)、[references/data-contracts.md](data-contracts.md) |
| 候选生命周期 | [scripts/board_transitions.py](../scripts/board_transitions.py) |
| 事件、快照、哈希链 | [scripts/board_events.py](../scripts/board_events.py)、[scripts/board_store.py](../scripts/board_store.py) |
| 调度规则与租约 | [scripts/board_scheduler.py](../scripts/board_scheduler.py) |
| 多 Agent 派单、合并与覆盖 | [scripts/board_multiagent.py](../scripts/board_multiagent.py) |
| 覆盖判定 | [scripts/coverage_gate.py](../scripts/coverage_gate.py) |
| 证据产物验证 | [scripts/evidence_verify.py](../scripts/evidence_verify.py) |
| 基准指标 | [scripts/bench_eval.py](../scripts/bench_eval.py) |
| 报告规则 | [scripts/report_lint.py](../scripts/report_lint.py) |
| AI 行为约束 | [SKILL.md](../SKILL.md) |
| 人类入口 | [README.md](../README.md) |

## 5. 对象模型（摘要）

| 对象 | 含义 | 不能做什么 |
|---|---|---|
| Fact | 已观察到的事实，带证据引用 | 不能直接当漏洞结论 |
| Candidate | 待验证的漏洞假设 | 不能冒充 Fact |
| Hint | 影响优先级的提示 | 不能改变范围或绕过门禁 |
| Intent | 调度器生成的待执行动作 | 不能绕过资源准入 |
| Evidence | 可复核的证据记录 | 不能只有文字断言 |
| GateResult | 门禁判定 | 不能手改成 PASS |

字段与生命周期见 [references/data-contracts.md](data-contracts.md)、[references/blackboard.md](blackboard.md)。

## 6. 文档分工

| 文档 | 读者 | 用途 |
|---|---|---|
| [README.md](../README.md) | 人类 | 项目介绍、安装、快速开始、导航 |
| [SKILL.md](../SKILL.md) | Agent | 全局规则、阶段骨架、任务路由、交付要求 |
| [GLOSSARY.md](../GLOSSARY.md) | 人类与 Agent | 领域术语、边界与权威来源 |
| [docs/adr/](../docs/adr/) | 人类与 Agent | 关键架构决策及其取舍 |
| [docs/audits/](../docs/audits/) | 人类与维护者 | 真实固件 dry-run、缺口审计与整改证据 |
| [references/phase-workflow.md](phase-workflow.md) | Agent | 每阶段输入、动作、退出条件 |
| [references/firmware-ingestion.md](firmware-ingestion.md) | Agent | Phase 0–2.5 操作细节 |
| [references/static-analysis.md](static-analysis.md) | Agent | Phase 3 三层审计 |
| [references/dynamic-analysis.md](dynamic-analysis.md) | Agent | Phase 4 沙箱、仿真、模糊 |
| [references/coverage-gate.md](coverage-gate.md) | Agent | G1–G7、档位、判据 |
| [references/blackboard.md](blackboard.md) | Agent | 事件、快照、状态机 |
| [references/scheduler.md](scheduler.md) | Agent | 规则、租约、重试、回溯 |
| [references/multi-agent.md](multi-agent.md) | Agent | 并发派单、分片合并、覆盖汇总与边界 |
| [references/evidence-contracts.md](evidence-contracts.md) | Agent | 证据与产物验证 |
| [references/benchmark.md](benchmark.md) | Agent | 合成/真实基准 |
| [references/development-guide.md](development-guide.md) | 维护者 | 脚本、测试、CI、发布 |
| [references/troubleshooting.md](troubleshooting.md) | Agent | 常见失败与排错 |
| [references/methodology.md](methodology.md) 等 | Agent | 深水区方法论，按任务加载 |

## 7. 不变量

- 未验证的 Candidate 不得写成 CONFIRMED。
- 没有可复核 Evidence 的结论不得进报告第 4 区块。
- Hint 只影响排序，不影响范围、证据标准和门禁。
- Coverage、Evidence、Report Lint、Delivery 四个 Gate 独立判定，不能互相替代。
- 任何执行不可信固件的路径必须经过 sandbox_run，失败即停（fail-closed）。
- 合成基准数据不得进入真实分区，真实指标只来自已准入真实样本。

## 8. 相关文档

- [SKILL.md](../SKILL.md)：全局规则与路由。
- [GLOSSARY.md](../GLOSSARY.md)：领域术语与权威来源。
- [docs/adr/](../docs/adr/)：架构决策记录。
- [docs/audits/2026-12-28-skill-e2e-dryrun.md](../docs/audits/2026-12-28-skill-e2e-dryrun.md)：真实固件 dry-run 评测与成功标准。
- [references/data-contracts.md](data-contracts.md)：36 种 schema 的字段与约束。
- [references/multi-agent.md](multi-agent.md)：多 Agent 派单、租约、分片合并与覆盖汇总。
- [ROADMAP.md](../ROADMAP.md)：里程碑与当前能力边界。
- [references/atomic-capabilities.md](atomic-capabilities.md)：54 项原子能力与缺失替代路径。
