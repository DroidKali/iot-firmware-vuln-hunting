# IoT 固件漏洞审计

本上下文描述从固件输入到可交付报告的对象、判据、门禁与执行状态；字段与约束以代码契约为最终权威。

## Language

### 输入与契约

**Firmware**:
供审计的厂商固件镜像或升级包，以镜像哈希作为身份锚点。
权威来源：[data-contracts.md §2](references/data-contracts.md) · [SKILL.md §1](SKILL.md)

**RootFS**:
从 **Firmware** 解包得到的目标文件系统，是分层与静态审计的直接输入。
权威来源：[phase-workflow.md](references/phase-workflow.md) · [firmware-ingestion.md](references/firmware-ingestion.md)
_Avoid_: 固件镜像

**FirmwareManifest**:
记录厂商、型号、版本、架构与镜像哈希的固件身份唯一事实源，供后续阶段与报告共同引用。
权威来源：[data-contracts.md §2](references/data-contracts.md) · [contracts.py](scripts/contracts.py)
_Avoid_: 设备清单

**AuditTask**:
声明一次审计的范围、档位与预算，并引用 **FirmwareManifest** 作为审计对象。
权威来源：[data-contracts.md §3](references/data-contracts.md) · [contracts.py](scripts/contracts.py)
_Avoid_: 审计计划

**run_id**:
一次审计运行的稳定标识，所有 **Fact**、**Candidate**、**Evidence** 与 **EmulationResult** 必须与它绑定。
权威来源：[evidence-contracts.md](references/evidence-contracts.md) · [board_transitions.py](scripts/board_transitions.py)
_Avoid_: 会话 ID

### 事实、证据与结论

**Fact**:
黑板中有证据引用、绑定运行与固件的客观观察，本身不构成漏洞结论。
权威来源：[data-contracts.md §13](references/data-contracts.md) · [blackboard.md](references/blackboard.md)
_Avoid_: 证据、结论

**Candidate**:
待验证的漏洞假设，必须由 **Evidence** 支撑并经状态机升级，不能冒充 **Fact**。
权威来源：[data-contracts.md §4](references/data-contracts.md) · [board_transitions.py](scripts/board_transitions.py)
_Avoid_: 漏洞、Finding

**Hint**:
用于提升 **Intent** 优先级的人工提示或线索，不是证据，也不改变范围或门禁。
权威来源：[data-contracts.md §14](references/data-contracts.md) · [scheduler.md](references/scheduler.md)
_Avoid_: 证据、结论

**Intent**:
由已有 **Fact**、**Candidate**、**Evidence** 或上游 **Intent** 触发、可追溯的待执行动作。
权威来源：[data-contracts.md §14](references/data-contracts.md) · [scheduler.md](references/scheduler.md)
_Avoid_: 任务、计划

**Evidence**:
可独立复核的观察记录，绑定 `run_id`、固件哈希、来源与判据支撑，是升级结论的唯一支点。
权威来源：[evidence-contracts.md](references/evidence-contracts.md) · [contracts.py](scripts/contracts.py)

**supports**:
**Evidence** 中的判据声明数组，逐项把具体 `criterion` 绑定到 `kind`、`details` 与可选 **Artifact**。
权威来源：[evidence-contracts.md §2](references/evidence-contracts.md) · [evidence_verify.py](scripts/evidence_verify.py)
_Avoid_: 证据列表

**Artifact**:
**Evidence** 判据绑定并可独立复核的原始产物，记录路径或 ID、SHA256、大小与可信工具版本。
权威来源：[evidence-contracts.md §3](references/evidence-contracts.md) · [evidence_verify.py](scripts/evidence_verify.py)
_Avoid_: 附件

**Finding**:
报告第 4 区块中的漏洞条目，置信度只取 `CONFIRMED` 或 `HYPOTHESIS`，并保留 **Evidence** 引用。
权威来源：[data-contracts.md §5](references/data-contracts.md) · [contracts.py](scripts/contracts.py)
_Avoid_: Candidate

**EmulationResult**:
QEMU、Qiling 等后端共用的仿真结果契约，区分成功、部分成功、不适用、阻塞、超时与失败。
权威来源：[data-contracts.md §15](references/data-contracts.md) · [contracts.py](scripts/contracts.py)

### 黑板与调度

**BoardEvent**:
追加式黑板日志中的一条不可变记录，携带序号、去重键与哈希链，是重放和校验的真相源。
权威来源：[blackboard.md §1](references/blackboard.md) · [board_events.py](scripts/board_events.py)

**BoardState**:
由 **BoardEvent** 日志重建的黑板快照，用于加速读取，本身不是真相源。
权威来源：[blackboard.md §1](references/blackboard.md) · [board_store.py](scripts/board_store.py)

**Lease**:
Scheduler 授予 **Intent** 领取者的限期执行权，记录持有者、尝试次数与租约代际。
权威来源：[scheduler.md §4](references/scheduler.md) · [board_store.py](scripts/board_store.py)
_Avoid_: 锁

**Fencing token**:
每次领取 **Intent** 时单调递增的 `fence`，与当次尝试绑定；旧代 token 永久失效，用于拒绝迟到回写。
权威来源：[scheduler.md §4](references/scheduler.md) · [board_store.py](scripts/board_store.py)
_Avoid_: lease_id

### 覆盖与风险

**Tier**:
按外部输入可达性对 **RootFS** 文件划分的审计层级，取值为 T1、T2、T3 或 SKIP。
权威来源：[methodology.md §1](references/methodology.md) · [fw_triage.py](scripts/fw_triage.py)
_Avoid_: 优先级

**EALB**:
把各 **Tier** 的代码量单元加权求和得到的审计工作量估算，用于计算 Agent 数与预算分片。
权威来源：[methodology.md §2](references/methodology.md) · [fw_triage.py](scripts/fw_triage.py)
_Avoid_: LOC、代码行数

**Coverage Gate**:
判定审计范围是否覆盖、结论是否越界的门禁，按 light、standard、strict 三档运行。
权威来源：[coverage-gate.md](references/coverage-gate.md) · [coverage_gate.py](scripts/coverage_gate.py)

**strict 档位**:
用于正式审计的 **Coverage Gate** 档位，要求 **G4–G7**、报告类型映射与身份输入齐全，必需检查未执行即失败。
权威来源：[coverage-gate.md §1](references/coverage-gate.md) · [phase5_gate.py](scripts/phase5_gate.py)
_Avoid_: 严格模式

**G1–G3**:
计划、声明与结论三方对齐的审阅清单判据，分别拦截声明与勾选不一致、计划漏声明与勾选无结论。
权威来源：[coverage-gate.md §5](references/coverage-gate.md) · [coverage_gate.py](scripts/coverage_gate.py)

**G4–G7**:
入口级覆盖、绕过矩阵、跨请求写面与跨请求污点图的四个覆盖判据，**strict 档位** 强制启用。
权威来源：[coverage-gate.md §5](references/coverage-gate.md) · [methodology.md §3](references/methodology.md)

**cve-hit**:
仅表示组件版本落在 CVE 影响区间的线索状态，不等于代码存在或漏洞成立。
权威来源：[methodology.md §4](references/methodology.md) · [SKILL.md §2.5](SKILL.md)
_Avoid_: 漏洞命中

**cve-reachable**:
已在固件内定位受影响代码、追出外部可达调用链并确认未修复的 CVE 状态。
权威来源：[methodology.md §4](references/methodology.md) · [SKILL.md §2.5](SKILL.md)
_Avoid_: 已确认可利用

**cve-exploitable**:
在隔离环境中动态复现成功或形成完整利用链的 CVE 状态。
权威来源：[methodology.md §4](references/methodology.md) · [SKILL.md §2.5](SKILL.md)

**cve-nonreachable**:
因代码不存在、入口不可达或已修复而不成立的 CVE 状态。
权威来源：[dynamic-analysis.md](references/dynamic-analysis.md) · [SKILL.md §2.5](SKILL.md)
_Avoid_: 不受影响

### 门禁与评测

**Evidence 验证**:
对 **Evidence** 执行 Schema、Semantic 与 **Artifact** 三层检查，确认判据支撑和原始产物可独立复核。
权威来源：[evidence-contracts.md §4](references/evidence-contracts.md) · [evidence_verify.py](scripts/evidence_verify.py)

**Report Lint**:
检查报告结构、固定状态词、证据定位与凭据脱敏的独立门禁，不判断漏洞真实性。
权威来源：[report-lint.md](references/report-lint.md) · [report_lint.py](scripts/report_lint.py)

**Delivery Gate**:
只接受同一报告哈希、strict **Report Lint** 与 strict **Coverage Gate** 均通过的交付门禁。
权威来源：[coverage-gate.md §11](references/coverage-gate.md) · [delivery_gate.py](scripts/delivery_gate.py)
_Avoid_: 发布门禁

**Benchmark**:
用合成集与真实集分别评测契约和检测能力的基准；合成集不能外推真实检测质量。
权威来源：[benchmark-real.md](references/benchmark-real.md) · [bench_eval.py](scripts/bench_eval.py)
_Avoid_: 测试集

**Holdout**:
真实基准中只用于最终评测、不得参与规则、阈值或提示词调参的数据分区。
权威来源：[benchmark-real.md](references/benchmark-real.md) · [bench_split_guard.py](scripts/bench_split_guard.py)

