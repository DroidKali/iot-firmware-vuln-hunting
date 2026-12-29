# 2026-12-28 Skill 缺口审计

- 审计日期：2026-12-28
- 基线提交：`660c804`（fix: 修复 binwalk-ng 替换的复审发现）
- 范围：仓库根 [SKILL.md](../../SKILL.md)、[README.md](../../README.md)、[references/](../../references)、[scripts/](../../scripts) 与 [ROADMAP.md](../../ROADMAP.md)
- 说明：本次是文档/契约/门禁层面审计，没有对真实固件执行端到端审计；真实基准与能力缺口以 ROADMAP 自述为证据。
- 文中的 `path:line` 以基线提交 `660c804` 为准；本轮修复后的位置请看当前文件。
- 记录方式：按 [issue-tracker.md](../agents/issue-tracker.md) 的写前检查，沙箱内 DNS 被拦截，`gh auth status`（2.45.0）把连接失败误报为 token 无效；联网复核后 token 有效（账号 DroidKali）。剩余缺口已同步到 GitHub Issues（见下节）。

## 方法与复现

1. 通读 [SKILL.md](../../SKILL.md)、[README.md](../../README.md)、[references/phase-workflow.md](../../references/phase-workflow.md)、`coverage_gate.py`、`phase5_gate.py`、`delivery_gate.py`、`report_lint.py` 与 [ROADMAP.md](../../ROADMAP.md) 的边界说明。
2. 审计开始时 `python scripts/selftest.py`：39 组 / 482 条断言全部通过；G-14 完成后为 40 组 / 508 条——以下问题均不在审计开始时的断言覆盖范围内。
3. 探针 A：仅给 `--plan`/`--verified` 运行 `python scripts/coverage_gate.py --profile strict`，退出码 1（缺 `--layer1` 触发「必需检查未执行」，G4 也因缺 `--entrypoints` 失败）。
4. 探针 B：`30-findings-verified.md` 只写 `### NOT_FOUND: bin/busybox`（无语义正文）时，T1 覆盖率报 100% PASS。

## 发现总览

| ID | 级别 | 结论 | 状态 |
|---|---|---|---|
| G-01 | P0 | `SKILL.md`/`README.md` 的 Phase 5 命令无法通过自身 `strict` 门禁 | 已修 |
| G-02 | P0 | Phase 3 产物名 `20-candidates.jsonl` 与门禁消费的 `20-findings-candidates.jsonl` 不一致 | 已修 |
| G-03 | P0 | Phase 5 的必需输入（`00-manifest.json`、`20-tasks.json`、`30-stages.json`、`entrypoints.json`、`taint-graph.json`）在 Phase 0–4 产物清单中没有产出归属 | 已修 |
| G-04 | P1 | `NOT_FOUND` 标题无理由也能满足覆盖门禁 | 已修 |
| G-05 | P1 | 报告引用的 `E-###` 不与 `evidence_verify` 结果交叉绑定 | 已修 |
| G-06 | P1 | 凭据脱敏无自动门禁，仅靠 checklist | 已修（report_lint + delivery_package_check） |
| G-07 | P1 | `--require-evidence` 在 `phase5_gate` 中为 opt-in；省略 `--require-manifest`/`--audit-task` 时不强制 | 已修 |
| G-08 | P2 | `$TARGET`、`fw-audit/` 与脚本运行目录（cwd）约定未定义 | 已修 |
| G-09 | P2 | 缺少「新审计最小阅读集」，references 共 7,660 行 | 已修 |
| G-10 | P2 | 文档命令校验只查 flag 存在性，不查命令可运行性与产物名一致性 | 已修 |
| G-11 | P2 | 停止条件、阶段表在 `SKILL.md` 与 `phase-workflow.md` 重复维护，已出现漂移（见 G-02） | 已修 |
| G-12 | P2 | 未建立 `GLOSSARY.md`/ADR；仓库约定允许缺失，但术语密度高 | 已修 |
| G-13 | P2 | 无 skill 级端到端评测（只有脚本/文档契约断言） | 已修 |
| G-14 | P3 | 真实固件基准未建立；Phase 5 未在真实审计报告上运行 | 已完成（初始 v0.1.0；见 [2026-12-29 记录](2026-12-29-g14-real-benchmark.md)） |
| G-15 | P3 | 动态验证只证到 Qiling 单 applet / L2–L3；L4–L7 无真实记录 | 已完成（QEMU 真实 nginx L3/L4；Qiling 仍 L1/L2，L5–L7 未验证） |
| G-16 | P3 | fuzz 仅有方法论文档，没有 runner / 结果契约 / adapter | 已完成（契约/runner/adapter/黑板导入；尚无固定 AFL++ 镜像真实 campaign） |
| G-17 | P3 | 沙箱未覆盖全部执行路径（解包工具、Qiling/QEMU 尚未全部接入） | 已完成（默认路径经 `sandbox_run.py`；显式 host opt-in 留有门禁与审计） |
| G-18 | P3 | 多 Agent 并发编排未实现 | 已完成（单机派单/租约/分片合并/覆盖汇总；非跨机队列或抢占） |

## GitHub Issues

跟踪 issue：[#1](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/1)（G-01 至 G-18 的子 issue 均已关闭；#1 保持开放作为审计来源与完成记录入口）。

| 项 | Issue |
|---|---|
| G-06 | [#2](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/2) |
| G-06 打包检查 | [#12](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/12) |
| G-07（剩余） | [#3](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/3) |
| G-11 | [#4](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/4) |
| G-12 | [#5](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/5) |
| G-13 | [#6](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/6) |
| G-14 | [#7](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/7) |
| G-15 | [#8](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/8) |
| G-16 | [#9](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/9) |
| G-17 | [#10](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/10) |
| G-18 | [#11](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/11) |

## 本轮修复（2026-12-28）

- **G-01/G-02/G-03**：[SKILL.md](../../SKILL.md) 与 [README.md](../../README.md) 的 Phase 5 命令对齐 [phase-workflow.md](../../references/phase-workflow.md) 的完整 strict 形式（含 `--require-evidence` 与全部必需输入）；统一产物名为 `20-findings-candidates.jsonl`；[phase-workflow.md](../../references/phase-workflow.md) 补齐 `00-manifest.json`、`20-tasks.json`、`entrypoints.json`、`taint-graph.json`、`30-stages.json` 的产出归属与 `40-coverage.gate-config.json` 输出。
- **G-04**：[coverage_gate.py](../../scripts/coverage_gate.py) 的 `parse_verified` 只在 `NOT_FOUND` 段落带说明正文时计入覆盖；否则列 `not_found_no_reason` 并新增失败检查项「NOT_FOUND 结论附理由」。`selftest` 增加空标题拒绝用例。
- **G-05**：[delivery_gate.py](../../scripts/delivery_gate.py) 新增 `REPORT_EVIDENCE_UNVERIFIED`：提供 `--evidence` 时，报告里每个 Evidence ID 必须能解析到通过 `evidence_verify` 的记录（`E-###` 与 `[E###]` 归一化匹配）；[delivery_gate_selftest.py](../../scripts/delivery_gate_selftest.py) 增加正/负用例（独立脚本断言 70 → 75）。
- **G-06（report_lint 侧）**：[report_lint.py](../../scripts/report_lint.py) 新增 `CREDENTIAL_PLAINTEXT`（error）：扫描整份报告（含代码块、表格、HTML 注释）中的赋值式/自然语言式明文口令、PEM 私钥与常见 token；占位符与指纹白名单放行，JSON 不回显命中值；[selftest.py](../../scripts/selftest.py) 第 29 组增加 5 项 CLI 断言（486 → 491）。`50-secrets.local` 的交付包检查已由 [#12](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/12) 落地。
- **G-07**：正式审计命令统一带 `--require-evidence`；`coverage_gate.py --profile strict` 默认要求 `--manifest` 与 `--audit-task`（后者 `manifest_id` 必须与清单一致），`standard` 下 `--require-manifest` 显式强制时缺文件也判失败；`gate-config` 记录有效强制值与 `audit_task` 输入哈希；`selftest.py` 第 13/14 组补齐正负例和文档命令断言（491 → 498）。
- **G-08/G-09**：[SKILL.md](../../SKILL.md) 新增 §1.1 运行约定（skill 根运行、产物写 `fw-audit/<target>/`、`$TARGET` 定义）与 §7 最小阅读集；[README.md](../../README.md) 快速开始补充 cwd/`$TARGET` 说明。
- **G-10**：[selftest.py](../../scripts/selftest.py) 第 14 组现在也扫描 README 的缩进代码块，并新增「Phase 5 文档命令包含 strict 必需输入」「文档不再使用旧产物名 20-candidates.jsonl」两项断言；断言总数 482 → 486。
- **G-11**：阶段目标/动作/产物/退出条件只在 [phase-workflow.md](../../references/phase-workflow.md) 维护，[SKILL.md](../../SKILL.md) §3 只保留阶段边界与运行硬规则并链接过去；停止条件只在 SKILL §10 维护，phase-workflow 改为链接；[selftest.py](../../scripts/selftest.py) 第 14 组增加 2 条防漂移断言（498 → 500）。
- **G-12**：新增 [GLOSSARY.md](../../GLOSSARY.md) 收录高频领域术语并为每条绑定权威来源，补 4 篇 [ADR](../adr/) 记录证据强绑定、strict fail-closed、真实基准边界与事件日志/租约隔离；[selftest.py](../../scripts/selftest.py) 第 38 组增加 3 条防漂移断言（500 → 503）。
- **G-13**：用 OpenWrt 25.12.6 x86-64 官方镜像完成 Phase 0–2、Layer 1 与 Phase 5 fail-closed dry-run，记录真实命令、产物、失败点与人工介入点；新增 [2026-12-28-skill-e2e-dryrun.md](2026-12-28-skill-e2e-dryrun.md) 和 [e2e_dryrun_check.py](../../scripts/e2e_dryrun_check.py)，并在 [selftest.py](../../scripts/selftest.py) 第 40 组增加 3 条正负例断言（503 → 506）。
- **G-14（2026-12-29）**：建立 3 个公开来源的 R03 READY 初始真实基准、固定 `sink_scan` 基线与成本记录，并在真实审计报告上执行 Phase 5 strict 门禁；修复材料锚点、负样本门槛与报告结尾格式问题，主 selftest 增加 hard-negative-only 与换行回归断言（506 → 508）。详见 [2026-12-29-g14-real-benchmark.md](2026-12-29-g14-real-benchmark.md)。
- **G-15（2026-12-29）**：新增 `emu_service.py` 与 `emulation_record.py`，经 `sandbox_run.py` 启动真实 OpenWrt rootfs 与 nginx，记录 init/进程启动、guest 监听、受控请求、响应和服务处理 Trace，并以 `emulation-run-record/1.0` 驱动 `EmulationResult` / Evidence 回写；L3/L4 已有真实服务记录。Qiling 仍停留在单二进制/单 applet 的 L1/L2，L5–L7（NVRAM、完整多进程/IPC、危险 sink）仍只是 Designed Only。
- **G-16（2026-12-29）**：新增 `FuzzPlan` / `FuzzResult` / `FuzzImport` 契约、仅经 `sandbox_run.py` 启动的 fuzz adapter、容器内 AFL++ runner 与 `board_store.py import --fuzz`；结果区分 `crash`、`no-crash-observed`、`blocked` 与 `incomplete`，crash 必须由 adapter 重新扫描并 SHA256 复核，runner 自报不能升级证据。当前由合成目标、假 sandbox 与假 AFL++ 自检覆盖，尚无固定版本 AFL++ 镜像上的真实 campaign。
- **G-17（2026-12-29）**：复核 `exec_paths.py` 的执行路径分类，补齐 `sandbox_extract.py` 与 QEMU/Qiling/fuzz 的沙箱客户端入口；默认不可信输入执行路径统一经 `sandbox_run.py`，`--mode host` 和 `sink_scan.py` 宿主机分析器仅保留显式 opt-in，并会在 Coverage 中留下硬缺口。审计记录见 [2026-12-29-g17-sandbox-coverage.md](2026-12-29-g17-sandbox-coverage.md)。
- **G-18（2026-12-29）**：新增 `board_multiagent.py` 与 `multiagent-dispatch/1.0`、`multiagent-merge/1.0`、`multiagent-coverage/1.0` 契约：dispatch 只给 READY Intent 的咨询性分配，执行权仍由黑板 CAS、`lease_id` 与 `fence` 授予；merge 按位置保留高置信度并记录 `dupes`，同 ID 内容冲突或分片缺失即拒绝；coverage 汇总调度任务与分片完成度。`multiagent_selftest.py` 覆盖并发 claim、迟到结果、冲突合并与缺分片 fail-closed；边界仍是单机本地锁，不是跨机队列或抢占式调度。

## P0：文档与门禁不可对齐

### G-01 Phase 5 命令照抄会失败

- 证据：`SKILL.md` §4（118–124 行）与 `README.md` 快速开始（129–135 行）只传 `--plan`/`--verified`/`--candidates`；`scripts/phase5_gate.py:283` 强制向 coverage 注入 `--profile strict`；`scripts/coverage_gate.py:2177-2193` 在 strict 下把缺 `--layer1`/`--review-list`/`--candidates` 等记为必需检查未执行；`:2228-2234` 将其并入失败。
- 复现：探针 A 退出码 1。
- 验收：文档里的 Phase 5 命令与 `references/phase-workflow.md:144-166` 的完整命令一致（或明确引用该命令），且 `selftest` 能拦住不合规的命令。

### G-02 产物名不一致

- 证据：`SKILL.md:90` 与 `references/phase-workflow.md:13` 写 `20-candidates.jsonl`；门禁与其余文档用 `20-findings-candidates.jsonl`（`SKILL.md:124`、`references/phase-workflow.md:153`、`scripts/coverage_gate.py:11`）。
- 验收：全仓库统一为 `20-findings-candidates.jsonl`，并加回归检查。

### G-03 Phase 5 输入无产出归属

- 证据：`references/phase-workflow.md:144-166` 传入了 `00-manifest.json`、`20-tasks.json`、`30-stages.json`、`entrypoints.json`、`taint-graph.json`；`SKILL.md` 的 Phase 0–4 产物清单里没有它们。产出方式散落在 `references/data-contracts.md:401-405`、`references/methodology.md:414`、`references/static-analysis.md:114`。
- 验收：主流程（SKILL + phase-workflow）明确这些文件的产出阶段与契约，不再需要 agent 猜。

## P1：硬规则与门禁的落差

### G-04 `NOT_FOUND` 无语义正文也能通过

- 证据：`scripts/coverage_gate.py:235-242` 只要标题匹配 `NOT_FOUND` 就把路径加入 `covered`；不检查正文。
- 复现：探针 B 得到 T1 100% PASS。
- 验收：`NOT_FOUND` 标题下必须有理由正文（至少不是空的/不是仅文件字段）；否则阻断并给出可读失败项。

### G-05 报告 Evidence ID 不绑定证据记录

- 证据：`scripts/report_lint.py:610-641` 只要求出现 `E-###` 形态；`scripts/phase5_gate.py:336` 的 `--require-evidence` 为可选项。报告可以引用不存在的 `E-999`。
- 验收：`delivery_gate` 提供证据文件时，报告引用的每个 Evidence ID 必须能解析到通过 `evidence_verify` 的记录；未提供证据文件时，至少不得把引用当"已验证证据"。

### G-06 凭据脱敏无自动门禁

- 证据：`scripts/report_lint.py` 无口令/密钥模式检查；规则只在 `references/reporting.md:366` 的 checklist 与 `SKILL.md` §2.6。
- 实现（2026-12-28）：`report_lint` 增加整篇报告的明文凭据扫描（含代码块、表格、HTML 注释）、占位符/指纹白名单、error 级别与不回显输出；`references/report-lint.md` 与 `references/reporting.md` 同步规则。
- 打包侧：交付前由 [`delivery_package_check.py`](../../scripts/delivery_package_check.py) 检查 staging 目录与最终 ZIP/tar，已由 [#12](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/12) 落地。

### G-07 严格输入仍可被"少传参数"绕过

- 证据：`scripts/phase5_gate.py:336` 的 `--require-evidence` 默认为假；`scripts/coverage_gate.py:2181-2187` 中 `--manifest`/`--audit-task` 在未传 `--require-manifest` 时不是必需项。`SKILL.md` 的简版命令连 `--require-evidence` 也没有。
- 验收：正式审计的规范命令包含 `--require-evidence`；是否默认 `--require-manifest` 需在文档中给出明确口径。
- 实现（2026-12-28）：规范命令继续显式携带 `--require-evidence`；`coverage_gate.py --profile strict` 默认强制 `--manifest`、`--audit-task` 契约与 `manifest_id` 一致性；`--require-manifest` 保留给 `standard`/CI 显式强制。`selftest.py` 覆盖缺项、合法项、显式强制和文档命令不漏传。

## P2：作为 Agent Skill 的工程化

### G-08 运行目录与 `$TARGET` 未定义

- 证据：全仓库只在示例中出现 `fw-audit/$TARGET/...`（`SKILL.md:118-124`、`README.md:104-135`），没有说明 `$TARGET` 如何命名、`fw-audit/` 相对谁、通过 `npx skills add` 安装后 `python scripts/...` 的 cwd 应该是哪。脚本按相对路径示例（`scripts/sink_scan.py --rules assets/sink-rules.json`）。
- 验收：`SKILL.md` 增加一段运行约定：脚本从 skill 根运行；产物写到目标项目根 `fw-audit/<target>/`；`<target>` 规则固定。

### G-09 缺最小阅读路径

- 证据：`SKILL.md` §7 给了按任务路由表，但没有"从零开始一次审计最少读哪几个 reference"。7,660 行 references 全部读不现实。
- 验收：给出最小阅读集（开始：本文件 + phase-workflow + firmware-ingestion；Phase 3：static-analysis；Phase 4：dynamic-analysis；Phase 5：coverage-gate + report-lint）。

### G-10 文档校验只查 flag

- 证据：`scripts/selftest.py:879-902` 只校验文档命令中的 `--flag` 在脚本 CLI 中存在，不校验命令是否可运行、缺必需参数、产物名是否一致。
- 验收：增加"Phase 5 文档命令包含 strict 必需输入"与"旧产物名不得出现"的断言；后续可扩展成 golden fixture 实跑。

### G-11 重复维护

- 证据：`SKILL.md:204-212` 与 `references/phase-workflow.md:171-181` 各写一份停止条件；`SKILL.md` §11（219 行）声称"不复制 Reference 全文"。
- 验收：二者择一保留正文，另一处只留链接；或加同步检查。
- 实现（2026-12-28）：停止条件以 SKILL §10 为唯一来源，phase-workflow 只留链接；阶段总览与各阶段细节以 phase-workflow 为唯一来源，SKILL §3 只留阶段边界、状态文件与 Phase 5 入口规则；selftest 检查组 14 同时验证两处没有重新复制正文。

### G-12 未建立 GLOSSARY / ADR

- 证据：根目录没有 `GLOSSARY.md`，没有 `docs/adr/`；`docs/agents/domain.md` 允许缺失时静默继续，但 Fact/Candidate/Intent/EALB/G1–G7 等术语散在长文里。
- 验收：至少建立 `GLOSSARY.md` 收录高频领域术语；关键架构决策补 ADR。
- 实现（2026-12-28）：[GLOSSARY.md](../../GLOSSARY.md) 按主题收录输入契约、事实/证据、黑板调度、覆盖风险与门禁评测术语；[docs/adr/](../adr/) 记录 4 项关键取舍。术语定义保持简短，字段与约束链接到代码契约和 Reference；selftest 第 38 组检查核心术语、权威来源、ADR 数量和关键决策覆盖，doc-check 自动检查新 Markdown 的链接与围栏。

### G-13 无 skill 级评测

- 证据：482 条断言测脚本与文档契约，不测"一个干净 agent 只读 SKILL.md 能否走完 Phase 0–5"。
- 验收：选一个真实固件做端到端 dry-run，记录命令、产物与失败点。
- 实现（2026-12-28）：选用 OpenWrt 25.12.6 x86-64 generic squashfs combined EFI 官方镜像（SHA256 `61a55050…`，无漏洞标签），执行 Phase 0–2 与 Layer 1，记录 `unblob` 递归污染、`unsquashfs` 设备节点失败、`sasquatch` 干净提取和工具缺失；Phase 5 在未完成人工审计时以 9 项 Coverage 检查失败和 `EVIDENCE_REQUIRED` 阻断，未伪造 Finding/NOT_FOUND。可重复校验脚本验证 manifest/audit-task 契约、哈希、rootfs 清洁度、tier/计划覆盖、Layer 1 完整性与阶段契约；详细记录见 [dry-run 评测](2026-12-28-skill-e2e-dryrun.md)。

## P3：能力闭环（ROADMAP 已承认）

- G-14 真实固件基准未建立（`ROADMAP.md:440`、`:446`、`:464`）；Phase 5 未在真实审计报告上运行（`ROADMAP.md:499`）。
- G-15 Qiling 只验证了一个 applet（`ROADMAP.md:318`）；L4–L7 服务/网络/多进程无真实记录（`ROADMAP.md:464`）。
- G-16 fuzz 无 runner/结果契约：`references/emulation-fuzzing.md:55`、`:280` 是手写 `afl-fuzz` 命令，`scripts/` 下无 fuzz 执行器。
- G-17 沙箱未覆盖全部执行路径（`ROADMAP.md:16`、`:256`）。
- G-18 多 Agent 并发编排未实现（`ROADMAP.md:14`）。

## 修复顺序

1. G-01、G-02、G-10：先让文档命令可运行，并加回归断言，避免后续改文档再漂移。
2. G-03、G-07、G-08、G-09：补齐主流程的输入产出归属、运行约定与最小阅读路径。
3. G-04、G-05、G-06：把靠自觉的硬规则机械化。
4. G-11、G-12、G-13：治理与评测。
5. G-14 至 G-18：能力建设，按 ROADMAP 里程碑推进。
