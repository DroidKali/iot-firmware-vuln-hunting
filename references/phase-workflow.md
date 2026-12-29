# 阶段工作流（Phase 0–5）

本文件定义每个阶段的进入条件、动作、产物和退出条件。阶段是范围边界；阶段内部由 Scheduler 调度，但不能跳过阶段或绕过门禁。

## 总览

| 阶段 | 目标 | 主要产物 | 退出条件 |
|---|---|---|---|
| 0 | 定界与度量 | 00-scope.md、00-tool-index.json、00-metrics.json、00-manifest.json | 镜像哈希、范围、工具可用性明确 |
| 1 | 侦察与解包 | 01-extract/、01-manifest.json | rootfs_ok 为真或记录加密/内核失败 |
| 2 | 分层与预算 | 02-tiering.json、03-audit-plan.md、20-tasks.json | 每个文件有 Tier，计划覆盖全部文件 |
| 2.5 | 覆盖矩阵复核 | 25-review-list.md | 计划/声明/结论三方对齐 |
| 3 | 静态审计 | 10-layer1-sinks.json、20-findings-candidates.jsonl、30-findings-verified.md；按需 entrypoints.json、taint-graph.json | 每文件有结论或 NOT_FOUND |
| 4 | 动态验证 | evidence/、仿真记录、30-findings-verified.md 更新 | 候选有结论；失败有原因 |
| 5 | 门禁与报告 | report.md、40-report-lint.json、40-coverage.md、40-coverage.gate-config.json、41-delivery.json | Lint、Coverage、Delivery 全过 |

阶段未达标时回退：Phase 3 覆盖不足回 Phase 2.5；Phase 4 需要更多静态线索回 Phase 3；Phase 5 门禁失败回对应阶段补审。回退必须显式记录，不得静默降级。

阶段状态 `30-stages.json`（`audit-stages/1.0`，契约见 [data-contracts.md](data-contracts.md)）随阶段推进维护，Phase 5 消费。

## Phase 0 · 定界与度量

**进入条件**：已有合法授权、镜像文件可读、审计工作目录已创建。

**动作**：

1. 记录镜像路径、SHA256、大小、来源、授权依据到 00-scope.md。
2. 盘点工具：

```bash
python scripts/tool_index.py --profile all --out fw-audit/$TARGET/00-tool-index.json
```

3. 文件级度量与初步攻击面：

```bash
python scripts/fw_triage.py fw-audit/$TARGET/firmware.bin \
    --out fw-audit/$TARGET/00-metrics.json
```

4. 按 [data-contracts.md](data-contracts.md) 写 `00-manifest.json`（`firmware-manifest/1.0`）：镜像路径、SHA256、架构、文件系统与来源；Phase 5 的 `--manifest` 消费它。

**判据**：镜像哈希为 64 位十六进制；范围外的目录/文件写明理由；工具缺失记为限制，不假装可用。工具索引是 fail-closed 的：registry 损坏时不返回空清单。

**退出**：00-scope.md、00-tool-index.json、00-metrics.json、00-manifest.json 齐全。

## Phase 1 · 侦察与解包

**进入条件**：Phase 0 产物齐全，镜像哈希已固定。

**动作**：

1. 侦察顺序：file/magic → 熵与头部 → 选择提取路径。
2. 不可信镜像的解析默认经 `sandbox_extract.py`；其他解包器也必须经 `sandbox_run.py` 的 `--mode sandbox`，不得在宿主机直接运行。
3. 按格式走分支：SquashFS、UBI、JFFS2、ext/F2FS/EROFS/cramfs/romfs、cpio/tar/gzip/xz/zstd、内核；未知格式用 unblob。
4. 每轮提取记入 extraction attempts（工具、命令、退出码、产物、失败原因）；沙箱 JSON 记录输入哈希、镜像、网络、退出码与超时。
5. 校验 rootfs_ok：
   - (a) bin、usr、etc、lib 至少两个存在；
   - (b) 至少一个 ELF 或一个脚本；
   - (c) bin/sh、bin/busybox、etc/init.d 至少一个存在。
6. 提取后做四件事：文件清单、SUID/SGID、启动链、action keyword。

**失败处理**：成败看产出，不看退出码。退出码非 0 但 rootfs_ok 为真只记 warning；退出码 0 但只 carve 裸块或 manifest 为空才是失败，必须换路。进程级（工具崩溃/超时/权限）与产物级（空目录/无可识别文件系统/chunk unhandled）分开记录。换路保留已获得的 carve 块、内核与 DTB。加密镜像不能靠换工具硬解，回到 Phase 1 记录为阻塞。详细判据见 [firmware-ingestion.md](firmware-ingestion.md) §2.3。

**退出**：rootfs 可审计，01-manifest.json 登记文件路径、大小、哈希、类型；或明确记录不可解包及原因。

## Phase 2 · 分层与预算

**进入条件**：rootfs 可用。

**动作**：

1. 按 tier-rules.json 给每个文件分 Tier：R0 为 SKIP、R2 外部入口 T1、R3 启动配置 T1、R4 库 T2、R5 兜底 T2、R6 纯静态 T3；Layer 1 命中 P0/P1 由 R1 提升为 T1，R1b/R1c 为审计中动态提升，R7 对 P2/P3 保持 T3/SKIP 并标 review_flag。兜底规则必须最后匹配。
2. 计算 EALB：ELF 取 .text KB，脚本按行数除以 40；T1 权重 1.0、T2 0.5、T3 0.1。
3. 生成审计计划：

```bash
python scripts/fw_triage.py --rootfs fw-audit/$TARGET/rootfs \
    --tier --budget 800 \
    --out fw-audit/$TARGET/02-tiering.json \
    --plan fw-audit/$TARGET/03-audit-plan.md
```

4. 依据 `02-tiering.json` 写 `20-tasks.json`（`audit-task/1.0`，见 [data-contracts.md](data-contracts.md)），Phase 5 的 `--audit-task` 消费它。

**判据**：每个文件恰好一个 Tier；计划声明的范围不少于实际文件；EALB 只作预算，不是工期承诺。

**退出**：02-tiering.json、03-audit-plan.md 与 20-tasks.json 一致。

## Phase 2.5 · 覆盖矩阵复核

**进入条件**：Phase 2 计划已生成。

**动作**：逐文件复核计划、声明、实际结论，产出 25-review-list.md。三类缺口：

- G1：声明审了但清单没勾；
- G2：计划里有但声明没提；
- G3：勾了但没有结论。

G1/G3 可以自动修复（重派/重总结），G2 不得自动修复，只能补充分片或书面 waiver。最多两轮，超轮次回硬门禁。

**退出**：25-review-list.md 无 G1/G2/G3；每个 T1 文件有明确处置。

## Phase 3 · 静态审计

**进入条件**：计划与复核清单一致。

**动作**：

1. Layer 1：规则扫描全部文件，产出 10-layer1-sinks.json。

```bash
python scripts/sink_scan.py fw-audit/$TARGET/rootfs \
    --rules assets/sink-rules.json \
    --json fw-audit/$TARGET/10-layer1-sinks.json
```

2. 检查 scan_integrity：complete 为假时不得声称完整扫描；partial/failed 需要豁免或补扫。
3. Layer 2：Track A 从 sink 向上追输入，Track B 从入口向下追 sink，Track C 处理跨请求持久化污点。
4. Layer 3：对重点函数做反编译/反汇编确认，伪代码不能单独作证据。
5. 每个文件写一条结论：finding ID 或 NOT_FOUND。
6. 按需生成 G4 的 `entrypoints.json` 与 G7 的 `taint-graph.json`（见 [methodology.md](methodology.md) §5.1.2、[static-analysis.md](static-analysis.md)）。

**判据**：T1 覆盖率 100%，T2 ≥95%；候选必须有结构化状态；promotions 有后续分析。

**退出**：30-findings-verified.md 覆盖全部计划文件；`20-findings-candidates.jsonl` 可被 Coverage Gate 解析；需要 G4/G7 审计时 `entrypoints.json` / `taint-graph.json` 已就绪。

## Phase 4 · 动态验证

**进入条件**：存在待验证候选，且有可用的隔离执行环境。

**动作**：

1. 选择验证方式：整机仿真、单二进制 Qiling、模糊测试、硬件接口。
2. 所有不可信执行经 [sandbox_run.py](../scripts/sandbox_run.py)；先做资源准入，再启动。
3. 记录运行参数、镜像/内核、网络模式、请求、响应、Trace、失败原因。
4. 回写证据与 Fact；通过状态机把候选推到 validated 或 confirmed。

**判据**：证据带 artifact（路径或 ID、SHA256、工具及版本、固件/目标哈希）；confirmed 必须通过 evidence_verify 三层验证；失败要有分类，不得用「环境问题」一句带过。

**退出**：每个进入动态验证的候选有结论（confirmed/not_reproduced/blocked_by_environment/not_applicable），或明确记录未覆盖范围。

## Phase 5 · 门禁、沉淀与报告

**进入条件**：报告初稿完成，静态与动态结论已落盘。

**动作**：

1. 只从 [phase5_gate.py](../scripts/phase5_gate.py) 进入：先冻结报告 SHA256，再 strict Lint，再 Coverage，最后 Delivery。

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

Coverage 的 strict 档位默认要求 `--manifest` 与 `--audit-task`；缺任一会阻断。

2. lint 失败不跑 Coverage，但仍写 BLOCKED 的 41-delivery.json 保留现场。
3. 缺口回对应阶段补审；报告中的结论只能引用已验证证据。
4. 已确认的漏洞模式沉淀到 50-rules/。
5. 交付包由外部打包步骤生成；仓库没有自动打包器。打包前对已排除 `50-secrets.local` 的 staging 目录运行 `delivery_package_check.py`，打包后再对最终 ZIP/tar 运行一次，任一次非 0 都不得交付。

**退出**：phase5_gate 退出码 0；40-report-lint.json、40-coverage.md、40-coverage.gate-config.json、41-delivery.json 四件齐全。若已创建交付包，还须保留最后一次 PASS 的 package-check 结果。

## 停止条件

停止条件是全局硬规则，唯一维护位置见 [SKILL.md](../SKILL.md) §10；本文件不重复列表。

## 相关文档

- 阶段操作细节：[firmware-ingestion.md](firmware-ingestion.md)、[static-analysis.md](static-analysis.md)、[dynamic-analysis.md](dynamic-analysis.md)。
- 门禁：[coverage-gate.md](coverage-gate.md)、[evidence-contracts.md](evidence-contracts.md)。
- 黑板与调度：[blackboard.md](blackboard.md)、[scheduler.md](scheduler.md)。
- 报告：[reporting.md](reporting.md)、[reporting-style.md](reporting-style.md)、[report-lint.md](report-lint.md)。
