---
name: iot-firmware-vuln-hunting
description: 面向 IoT / 嵌入式固件的系统化漏洞挖掘流水线。当需要分析固件镜像、路由器 / 摄像头 / IPC / 智能门锁 / 智能家居设备固件、rootfs 镜像、嵌入式 ELF 二进制，或执行固件提取、静态审计、敏感信息与 SBOM/CVE 排查、模拟运行、网络服务模糊测试、漏洞验证与报告输出时使用。触发场景包括「帮我挖这个固件的漏洞」「分析这个路由器固件」「这个设备固件里有没有后门 / 硬编码口令」「固件安全评估」「firmware security assessment」等。
agent_created: true
---

# IoT 固件漏洞挖掘

## 1. 目的与适用范围

本 Skill 给 Agent 一套可执行的固件审计骨架：定界、解包、分层、静态追踪、隔离验证、证据校验、门禁与报告。它不替代漏洞知识，也不保证「跑完就有漏洞」。

适用：

- 固件镜像、rootfs、升级包；
- 路由器、摄像头、IPC、门锁、智能家居、NAS；
- 嵌入式 ELF、CGI、守护进程、启动脚本；
- 静态审计、敏感信息、SBOM/CVE 排查、仿真、模糊测试、报告。

不适用：

- 没有书面授权的目标；
- 要求直接入侵生产设备或在宿主机执行不可信固件；
- 只想要「一键出 0day」而不接受证据与复核。

### 1.1 运行约定

- 所有脚本都从 skill 根目录运行（示例中的 `scripts/...`、`assets/...` 相对 skill 根）；安装为 skill 后不要把脚本复制进被测项目。
- 审计产物写到目标项目的 `fw-audit/<target>/`；`$TARGET` 是目标短名（如 `rt-ac1200`），全流程使用同一个目录。

## 2. 强制规则

### 2.1 授权与范围

- 开始前必须有书面授权；范围、时间、允许的动作写进 00-scope.md。
- 授权不清时停止并询问，不靠推测扩大范围。
- 不下载、不安装额外工具，除非用户明确同意；默认只输出计划与指引。

### 2.2 执行边界

- 不可信固件只能在 [sandbox_run.py](scripts/sandbox_run.py) 的隔离环境执行；没有运行时即失败关闭，退出 3。
- 禁止在宿主机直接运行固件脚本、CGI、守护进程或 QEMU/Qiling。
- host 执行只能显式 --mode host --i-understand-host-risk，并记录理由。
- 解包只解析格式，不执行固件内容。

### 2.3 证据与结论

- 每条结论必须有可复核证据；没有证据只能写 HYPOTHESIS，并写清缺哪一步。HYPOTHESIS 不计入漏洞数。
- 结论只有两态：CONFIRMED 或 HYPOTHESIS；没有「大概」「疑似成立」。
- CONFIRMED 必须通过 evidence_verify 的 Schema、Semantic、Artifact 三层检查。
- 空结果写 NOT_FOUND，并写清审了什么、为什么排除。
- 不编造函数名、地址、CVE、命令输出或运行结果。

### 2.4 状态与对象

- Fact 是观察到的事实，Candidate 是待验证假设，Hint 只影响优先级。
- Intent 是由 Fact 触发、可追溯的待执行动作；执行结果只能回写为 Evidence/Fact，不能直接改结论。
- Candidate 不得冒充 Fact；Hint 不得改变范围或绕过门禁。
- 候选状态必须落盘，取值来自固定枚举；终态不可再转换。

### 2.5 覆盖与 CVE

- T1 覆盖率 100%，T2 ≥95%；未审文件必须列理由。
- 组件版本命中只记 cve-hit；三问（代码在、入口可达、未修复）齐才升 cve-reachable，动态复现才升 cve-exploitable，任一不成立记 cve-nonreachable。
- 不得把 cve-hit 写成「存在漏洞」「可 RCE」；没有三问不评分、不进漏洞统计。
- 同一 CVE 只能出现在报告 ④ 或 ⑥ 之一，迁移是移动不是复制。

### 2.6 凭据

- 报告不出现明文口令、密钥、token；需要展示时只留指纹并给位置索引。
- 完整凭据值写入 50-secrets.local，不进入报告、事件日志或提交历史；交付前确认该文件未被打包。

## 3. 流水线 Phase 0–5

阶段是范围边界；阶段内部由 Scheduler 调度，但不能跳过阶段或绕过门禁。

### Phase 0 · 定界与度量

输入：授权、镜像、工作目录。动作：记录 SHA256/范围；tool_index 盘点能力；fw_triage 做文件级度量；按 [data-contracts.md](references/data-contracts.md) 写 `00-manifest.json`（`firmware-manifest/1.0`）。输出：00-scope.md、00-tool-index.json、00-metrics.json、00-manifest.json。退出：上述产物齐全，工具缺失已记为限制。

### Phase 1 · 侦察与解包

输入：镜像与度量。动作：file/magic → 熵/头部 → 按格式解包；每轮记 attempts；校验 rootfs_ok。输出：01-extract/、01-manifest.json。退出：rootfs 可审计，或明确记录不可解包原因。

### Phase 2 · 分层与预算

输入：rootfs。动作：按 tier-rules 分层；算 EALB；生成计划；按 [data-contracts.md](references/data-contracts.md) 写 `20-tasks.json`（`audit-task/1.0`）。输出：02-tiering.json、03-audit-plan.md、20-tasks.json。退出：每个文件有 Tier，计划覆盖全部文件。

### Phase 2.5 · 覆盖矩阵复核

输入：计划。动作：比对计划、声明、结论，找 G1/G2/G3。输出：25-review-list.md。退出：无缺口；G2 只能补审或书面 waiver。

### Phase 3 · 静态审计

输入：计划与复核清单。动作：Layer 1 规则扫描；Layer 2 Track A/B/C 追踪；Layer 3 反编译确认；按需生成 `entrypoints.json`（G4，见 [methodology.md](references/methodology.md)）与 `taint-graph.json`（G7，见 [static-analysis.md](references/static-analysis.md)）。输出：10-layer1-sinks.json、20-findings-candidates.jsonl、30-findings-verified.md；按需 entrypoints.json、taint-graph.json。退出：每文件有 finding 或 NOT_FOUND；T1/T2 覆盖达标。

### Phase 4 · 动态验证

输入：待验证候选。动作：选整机/Qiling/fuzz/硬件；经 sandbox 执行；回写证据与 Fact。输出：evidence/、仿真记录、EmulationResult。退出：每个进入动态验证的候选有结论或明确阻塞。

### Phase 5 · 门禁、沉淀与报告

输入：报告初稿与全部产物。动作：只从 [phase5_gate.py](scripts/phase5_gate.py) 进入，依次 Report Lint、Coverage、Delivery；沉淀规则。输出：report.md、40-report-lint.json、40-coverage.md、40-coverage.gate-config.json、41-delivery.json。退出：退出码 0。

阶段状态 `30-stages.json`（`audit-stages/1.0`）随阶段推进维护，Phase 5 消费。阶段细节按需加载 [references/phase-workflow.md](references/phase-workflow.md)。

## 4. 四道门禁

四道门禁独立判定，不能互相替代：

| 门禁 | 回答 | 实现 |
|---|---|---|
| Coverage Gate | 范围是否覆盖、结论是否越界 | [scripts/coverage_gate.py](scripts/coverage_gate.py) |
| Evidence | 证据是否真实、可复核 | [scripts/evidence_verify.py](scripts/evidence_verify.py) + 状态机 |
| Report Lint | 报告结构、状态词、证据定位是否合规 | [scripts/report_lint.py](scripts/report_lint.py) |
| Delivery | 上述结果是否绑定同一份报告 | [scripts/phase5_gate.py](scripts/phase5_gate.py)、[delivery_gate.py](scripts/delivery_gate.py) |

Coverage Gate 是外层控制，Agent、工具和 Scheduler 都不能绕过。Coverage 通过不代表证据真实；Lint 通过不代表覆盖完整；任何一道失败都不得出最终报告。

Phase 5 唯一入口：

```bash
python scripts/phase5_gate.py \
    --report fw-audit/$TARGET/report.md \
    --out-dir fw-audit/$TARGET \
    --require-evidence \
    --evidence fw-audit/$TARGET/evidence/E-001.json \
    --artifact-root fw-audit/$TARGET/evidence \
    -- \
    --plan fw-audit/$TARGET/03-audit-plan.md \
    --verified fw-audit/$TARGET/30-findings-verified.md \
    --candidates fw-audit/$TARGET/20-findings-candidates.jsonl \
    --review-list fw-audit/$TARGET/25-review-list.md \
    --tiering fw-audit/$TARGET/02-tiering.json \
    --entrypoints fw-audit/$TARGET/entrypoints.json \
    --taint-graph fw-audit/$TARGET/taint-graph.json \
    --layer1 fw-audit/$TARGET/10-layer1-sinks.json \
    --stages fw-audit/$TARGET/30-stages.json \
    --manifest fw-audit/$TARGET/00-manifest.json \
    --audit-task fw-audit/$TARGET/20-tasks.json \
    --require-structural
```

strict 默认要求 `--manifest` 与 `--audit-task`，缺任一必需输入都会被门禁阻断，不会静默跳过。先冻结报告 SHA256，再 strict Lint；lint 失败不跑 Coverage，但仍写 BLOCKED 的 41-delivery.json 保留现场。

## 5. 黑板与调度不变量

- 事件日志是真相源，快照可重建；事件带 seq、dedupe_key、哈希链。
- 写事件先隔离截断尾行，再 fsync 文件和父目录；失败不得返回成功。
- Intent 状态：open、claimed、done、failed、cancelled。
- 领取带 lease_id 与 fence；旧 token 永久失效，迟到结果拒绝且不写 Evidence/Fact。
- 阶段前进只能逐阶段（PHASE_ADVANCED）；回退只能从当前阶段（BACKTRACK），两者都要原因。
- 阶段内循环受 EALB 预算与最大重试约束；不得无限重试，也不得用回退掩盖未完成的覆盖。
- Scheduler 不判断漏洞，不绕过资源准入，不替代门禁。

细节：[references/blackboard.md](references/blackboard.md)、[references/scheduler.md](references/scheduler.md)。

## 6. 证据与验证原则

- 证据必须绑定 run_id、firmware_sha256；按漏洞类型还要 target_sha256。
- supports 的每个判据必须有匹配的 kind 与 details；一条证据不能同时冒充可达性、输入来源和 sink 执行。
- 产物要有路径或 ID、SHA256、大小、工具及版本；模型/代理/人工不能作工具。
- 证据被撤销、过期、取代、冲突时不得升级。
- 报告只引用已验证结论；复现步骤、预期/实际结果、证据 ID 缺一不可。

细节：[references/evidence-contracts.md](references/evidence-contracts.md)。

## 7. 任务路由

按当前任务加载，不要一次读完所有 Reference。

| 任务 | 加载 |
|---|---|
| 需要全局架构、权威关系与文档分工 | [references/architecture.md](references/architecture.md) |
| 需要全局阶段与规则 | 本文件 + [references/phase-workflow.md](references/phase-workflow.md) |
| 解包、Tier、EALB、审阅清单 | [references/firmware-ingestion.md](references/firmware-ingestion.md) |
| Layer 1/2/3、污点、入口覆盖 | [references/static-analysis.md](references/static-analysis.md) |
| 沙箱、QEMU、Qiling、fuzz、L1–L7 | [references/dynamic-analysis.md](references/dynamic-analysis.md) |
| 覆盖判据、G1–G7、档位 | [references/coverage-gate.md](references/coverage-gate.md) |
| 黑板事件、状态机、租约 | [references/blackboard.md](references/blackboard.md)、[references/scheduler.md](references/scheduler.md) |
| 证据判据、产物验证 | [references/evidence-contracts.md](references/evidence-contracts.md) |
| 报告结构、状态词、Lint | [references/report-lint.md](references/report-lint.md)、[references/reporting-style.md](references/reporting-style.md) |
| 评分与报告模板 | [references/reporting.md](references/reporting.md) |
| 基准与指标 | [references/benchmark.md](references/benchmark.md)、[references/benchmark-real.md](references/benchmark-real.md) |
| 工具能力与降级 | [references/atomic-capabilities.md](references/atomic-capabilities.md)、[references/resource-index.md](references/resource-index.md) |
| 深水区方法论 | [references/methodology.md](references/methodology.md)、[references/high-order-taint.md](references/high-order-taint.md) |
| 仿真方法/模糊 | [references/emulation-methodology.md](references/emulation-methodology.md)、[references/emulation-fuzzing.md](references/emulation-fuzzing.md) |
| 排错 | [references/troubleshooting.md](references/troubleshooting.md) |

加载规则：

1. 只读当前任务需要的文件；
2. 任务范围变化再补载；
3. 不因未加载降低安全标准；
4. 不默认读取 references/ 全部文件；
5. 结束记录实际使用了哪些 Reference。

**最小阅读集**：开始一次新审计先读本文件 + [phase-workflow.md](references/phase-workflow.md) + [firmware-ingestion.md](references/firmware-ingestion.md)；进入 Phase 3 再加 [static-analysis.md](references/static-analysis.md)；进入 Phase 4 再加 [dynamic-analysis.md](references/dynamic-analysis.md)；进入 Phase 5 再加 [coverage-gate.md](references/coverage-gate.md) 与 [report-lint.md](references/report-lint.md)。

## 8. 执行工作流

1. **开工检查**：授权、镜像哈希、工作目录、工具可用性。
2. **阶段循环**：进入阶段 → 执行 → 落盘 → 自检 → 退出或回退。
3. **候选管理**：每条候选有 ID、状态、证据引用；状态变化走状态机。
4. **动态验证**：先准入，再沙箱，再回写；失败分类记录。
5. **门禁**：Phase 5 唯一入口；失败回对应阶段。
6. **收尾**：报告、证据索引、未做事项、限制、下一步。

不要用对话记忆代替落盘；不要在阶段未完成时跳到报告。

## 9. 报告与交付

报告必须包含第 0 区块工作简报 + 7 个技术区块：执行摘要、目标与范围、攻击面地图、漏洞详情、加固与配置缺陷、组件风险（未验证）、附录。

- 首句用固定状态词写范围与结果；
- 关键发现不超过 5 条，位置写到 path:line 或 path:0xoffset；
- 「已完成」不得当成「已验证」；
- 未验证的组件 CVE 单独成节，不计入漏洞总数；
- 只对已验证可达的漏洞评分；用 P0–P3 与暴露、触发、影响三个维度，未验证项不评分。

报告写完后由 phase5_gate 自动 Lint；Lint 规则见 [references/report-lint.md](references/report-lint.md)。

## 10. 失败与停止条件

出现以下情况必须停止并报告：

- 授权缺失或范围不清；
- 镜像哈希变化；
- 隔离环境不可用且无 host 授权；
- 关键证据无法复核；
- 门禁连续两轮不过且无 waiver；
- 预算耗尽但覆盖未达标。

停止时写：做到哪、缺什么、为什么、下一步需要谁决定。不得用「环境问题」概括。

## 11. Reference 加载纪律

- 本文件只保留全局约束与路由，不复制 Reference 全文。
- Reference 之间不互相全量复制；深水区细节只在一处定义。
- 契约、schema、算法以代码与 [data-contracts.md](references/data-contracts.md) 为准。
- 文档与实现冲突时，以实现为准并修文档。

## 12. 自检与脚本

```bash
python scripts/selftest.py
```

当前 39 组、498 条断言。第 14 组核对文档命令与真实 CLI 一致；第 37 组跑 Phase 5 编排测试；第 38 组跑仓库内 Markdown（跳过以 `.` 开头的目录和文件）的链接、越界与围栏检查；第 39 组跑 issue tracker 离线契约（manifest 与文档同步、fake gh 预检）。

常用入口：

| 目的 | 脚本 |
|---|---|
| 工具盘点 | [scripts/tool_index.py](scripts/tool_index.py) |
| 度量/分层 | [scripts/fw_triage.py](scripts/fw_triage.py) |
| Layer 1 扫描 | [scripts/sink_scan.py](scripts/sink_scan.py) |
| 黑板 | [scripts/board_store.py](scripts/board_store.py) |
| 调度 | [scripts/board_scheduler.py](scripts/board_scheduler.py) |
| 沙箱 | [scripts/sandbox_run.py](scripts/sandbox_run.py) |
| 证据验证 | [scripts/evidence_verify.py](scripts/evidence_verify.py) |
| 覆盖门禁 | [scripts/coverage_gate.py](scripts/coverage_gate.py) |
| Phase 5 编排 | [scripts/phase5_gate.py](scripts/phase5_gate.py) |
| 报告 Lint | [scripts/report_lint.py](scripts/report_lint.py) |

脚本完整列表与维护说明见 [references/development-guide.md](references/development-guide.md)。
