# 2026-12-28 Skill 级端到端 dry-run 评测

- 对应缺口：G-13（issue #6）
- 结论：Phase 0–2 与 Layer 1 在真实 OpenWrt 镜像上可复现；Phase 2.5/3/4 未完成人工审计，Phase 5 按 strict 门禁预期 fail-closed。
- 评审日期：2026-12-28
- 执行环境：Linux x86_64、Python 3.12.3；本机 `tool_index.py` 统计 41 项工具（可用 22、降级 1、缺失 18）。
- 工作目录：本轮原始产物位于外部临时目录 `/tmp/g13-openwrt/`，不提交固件或运行产物；仓库内只保留本记录与可重复校验脚本。

## 1. 样本与边界

| 项目 | 值 |
|---|---|
| 固件 | OpenWrt x86/64 generic squashfs combined EFI |
| 版本 | 25.12.6 |
| 来源 | <https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/openwrt-25.12.6-x86-64-generic-squashfs-combined-efi.img.gz> |
| 大小 | 12,498,825 bytes |
| SHA256 | `61a550501581023f5f27817a5ec36edeb574e549483c47720e41d366be0bbf05` |
| 许可证 | OpenWrt 镜像 GPL-2.0-only；随镜像分发的组件以各自许可证为准 |
| 标签 | 无漏洞标签，不是 reviewed negative sample |

该样本只用于真实固件的流程烟测：验证 Phase 0–2、Layer 1 和 Phase 5 的 strict fail-closed 路径。不能据此宣称漏洞检出率、准确率或真实厂商基准指标；真实基准仍是 G-14 的独立工作。

后续结果：G-14 已于 [2026-12-29 记录](2026-12-29-g14-real-benchmark.md) 建立初始真实基准，并在另一份真实阶段性报告上复现 Phase 5 strict 阻断记录。

## 2. 环境和工具边界

`00-tool-index.json` 的结构化结果：

- 41 项工具，22 available / 1 degraded / 18 missing；
- P0 度量与定界：`ready`；
- P1 提取与侦察：`partial`，缺 `binwalk-ng`、`cramfsck`、`dump.f2fs`、`fsck.erofs`、`jefferson`、`ubireader_extract_images`、`vmlinux-to-elf`；
- P3 三层审计：`partial`，缺 `firmwalker`、`ghidra`、`ida-mcp`、`pyghidra-mcp`、`radare2`；
- P4 动态验证：`partial`，缺 `frida`、`gdb-multiarch`、`honggfuzz`、`qiling`、`qiling-image`；
- 可用工具包括 `python3`、`file`、`binwalk` 3.1.1、`unblob` 26.6.4、`unsquashfs` 4.6.1、`sasquatch`、`qemu-system-x86_64`、`qemu-system-mips` 和 `docker` 29.10.2。

`binwalk` 3.1.1 不是注册表要求的 `binwalk-ng` 4.x；`ast-grep` 可用于后续结构确认，但本轮没有启用 `--analyzer-mode host/sandbox`。结构引擎未运行是已知降级，不把正则结果当作结构确认。

## 3. 可复现执行过程

以下命令以 `fw-audit/openwrt-x86-64` 作为目标工作目录；本轮实际执行时该目录放在 `/tmp/g13-openwrt/dryrun/`。

### 3.1 Phase 0：定界、工具索引和度量

```bash
export TARGET=openwrt-x86-64
export WORK=fw-audit/$TARGET
mkdir -p "$WORK"

python3 scripts/tool_index.py --profile all --out "$WORK/00-tool-index.json"
python3 scripts/fw_triage.py "$WORK/firmware.img.gz" --out "$WORK/00-metrics.json"
```

人工写入 `00-scope.md` 和 `00-manifest.json`。本轮 `00-manifest.json` 使用 `firmware-manifest/1.0`，镜像路径为相对清单目录的 `firmware.img.gz`，并记录 `unpack.rootfs=01-extract/rootfs` 与 `unpack.tool=sasquatch (...)`。

### 3.2 Phase 1：提取与 rootfs 校验

先用 `unblob` 侦察并记录失败路线：

```bash
unblob -e "$WORK/01-extract" -f -v \
  --report "$WORK/01-unblob-report.json" \
  --log "$WORK/01-unblob.log" \
  "$WORK/firmware.img.gz"
```

`unblob` 递归展开了 rootfs 内层压缩归档，`fw_triage.py` 对污染结果统计到 1306 个文件，并出现 42 个 `*_extract` 目录；该树不能作为最终 rootfs。

随后从包含 SquashFS 的镜像段提取（本轮 SquashFS v4 LE 位于 offset `0x1040000`、长度 `0x5d1000`）：

```bash
dd if="$WORK/firmware.img" of="$WORK/rootfs.squashfs" \
  bs=1 skip=$((0x1040000)) count=$((0x5d1000))
unsquashfs -f -d "$WORK/unsquashfs-root" "$WORK/rootfs.squashfs"
sasquatch -le -no-exit-code -ignore-errors -f \
  -d "$WORK/01-extract/rootfs" "$WORK/rootfs.squashfs"
```

实际结果：

- `unsquashfs` 退出码 2：容器内创建字符设备 `dev/console` 失败（`Operation not permitted`）；日志显示创建了 940 个普通文件、121 个目录、229 个符号链接，但不采用该产物；
- `sasquatch` 退出码 0：提取出相同的 940 个普通文件、121 个目录、229 个符号链接，0 个字符设备、0 个 FIFO、0 个 socket、0 个 hardlink；
- `01-extract/rootfs` 无嵌套 `*_extract` 目录，`bin/busybox`、`etc/init.d/` 等启动标记存在，`rootfs_ok=true`；
- 提取尝试写入 `01-manifest.json`，保留 `unblob` 的 `partial`、`unsquashfs` 的 `failed` 和 `sasquatch` 的 `success`。

### 3.3 Phase 2：分层、预算和任务声明

```bash
python3 scripts/fw_triage.py \
  --rootfs "$WORK/01-extract/rootfs" \
  --tier --budget 800 \
  --out "$WORK/02-tiering.json" \
  --plan "$WORK/03-audit-plan.md" \
  --pretty
```

结果：940 个普通文件全部得到 Tier；T1 99、T2 640、T3 161、SKIP 40；ELF 171 个，架构为 x86_64；EALB 4670.61，建议 6 个 Agent。`03-audit-plan.md` 列出 900 个非 SKIP 文件（99 + 640 + 161），SKIP 40 个只在 tiering 中保留。

人工依据 `02-tiering.json` 写入 `20-tasks.json`（`audit-task/1.0`），并让它回指 `00-manifest.json` 的 `id`：

```json
{
  "schema": "audit-task/1.0",
  "task_id": "AT-OPENWRT-25.12.6-X86-64-DRYRUN",
  "manifest_id": "FW-OPENWRT-25.12.6-X86-64",
  "profile": "strict",
  "scope": {
    "t1_count": 99,
    "t2_count": 640,
    "skip_count": 40,
    "ealb_total": 4670.61
  },
  "agents": 6,
  "created_at": "2026-12-28T08:50:34Z"
}
```

### 3.4 Phase 3：Layer 1 扫描

```bash
python3 scripts/sink_scan.py \
  "$WORK/01-extract/rootfs" \
  --rules assets/sink-rules.json \
  --json "$WORK/10-layer1-sinks.json" \
  --pretty
```

实际结果：

- 退出码 0；
- `scan_integrity.verdict=complete`，`files_scanned=940`，`files_skipped=0`，`files_partial=0`，`walk_errors=[]`；
- 558 条正则初筛命中：P0=354、P1=64、P2=53、P3=87；
- `engine_status.verdict=skipped`，原因是未启用结构分析器；命中只能作为候选线索，不能作为漏洞结论。

### 3.5 可重复校验脚本

```bash
python3 scripts/e2e_dryrun_check.py \
  --workspace "$WORK" \
  --firmware "$WORK/firmware.img.gz" \
  --json "$WORK/e2e-dryrun-check.json" \
  --pretty
```

本轮结果：`verdict=pass`，18/18 项检查通过。脚本校验 Phase 0–2 必需产物、固件 SHA256/大小、manifest 与 audit-task 契约、rootfs 清洁度与 `rootfs_ok`、tiering 对 rootfs 文件的完整覆盖、非 SKIP 计划一致性、Layer 1 完整性、阶段契约和 Phase 5 交付记录；结构引擎 skipped 记为可接受降级。

### 3.6 Phase 5 门禁的预期阻断

在诚实记录“尚未完成人工审计”的前提下，本轮还生成了最小报告、空候选 envelope、无结论的 `30-findings-verified.md`、空 `25-review-list.md` 和 `30-stages.json`，然后运行：

```bash
python3 scripts/phase5_gate.py \
  --report "$WORK/report.md" \
  --out-dir "$WORK" \
  --require-evidence \
  --artifact-root "$WORK/evidence" \
  -- \
  --plan "$WORK/03-audit-plan.md" \
  --verified "$WORK/30-findings-verified.md" \
  --candidates "$WORK/20-findings-candidates.jsonl" \
  --review-list "$WORK/25-review-list.md" \
  --tiering "$WORK/02-tiering.json" \
  --entrypoints "$WORK/entrypoints.json" \
  --taint-graph "$WORK/taint-graph.json" \
  --layer1 "$WORK/10-layer1-sinks.json" \
  --stages "$WORK/30-stages.json" \
  --manifest "$WORK/00-manifest.json" \
  --audit-task "$WORK/20-tasks.json" \
  --require-structural
```

实际结果：退出码 1，phase5_gate 记录为 `BLOCKED`。`40-report-lint.json` 的 strict Lint 通过；`40-coverage.gate-config.json` 记录 `scan_integrity=complete`、manifest 与 audit-task 通过；Coverage 因 9 项未通过而失败：

1. T1 覆盖率 0/99；
2. T2 覆盖率 0/640；
3. 无未审文件：缺失 900 个（非 SKIP 计划）；
4. 结构引擎完整性：skipped；
5. 审计阶段：phase-2.5、phase-3、structural-engine 非 success；
6. 候选处置率：候选清单为空；
7. 审阅清单与结论一致：739 个 T1/T2 文件未声明；
8. 入口级覆盖 G4：strict 要求入口枚举，未提交 `entrypoints.json`（本轮阈值下适用文件为 0，仍按 strict 记为未执行/失败）；
9. 跨请求污点图 G7：未提交 `taint-graph.json`。

`41-delivery.json` 为 `BLOCKED`，并保留 `COVERAGE_FAILED`、`COVERAGE_BLOCKED`、`COVERAGE_REQUIRED_NOT_PASS` 和 `EVIDENCE_REQUIRED` 等原因。这个阻断是 skill-level dry-run 的可接受结果：门禁没有把未完成的静态/动态工作静默当成通过。

### 3.7 沙箱探测

```bash
python3 scripts/sandbox_run.py --check --json "$WORK/sandbox-check.json"
```

结果退出码 3（fail-closed）：`docker` 因 `/var/run/docker.sock` 权限不可用，`podman` 未安装。本轮没有执行任何固件内容；后续 Phase 4 必须在可用隔离运行时中执行。

## 4. 失败点与人工介入点

| 类型 | 观察 | 处理 / 人工介入 |
|---|---|---|
| 提取污染 | `unblob` 递归展开内部压缩归档，`fw_triage` 统计到 1306 个文件并出现 `*_extract` | 人工识别污染，改用 SquashFS 直接提取；不得把该树送入 Phase 2 作为最终 rootfs |
| 设备节点权限 | `unsquashfs` 无法在容器内创建 `dev/console`，退出 2 | 人工改用 `sasquatch`，记录失败尝试；动态运行前需补齐并重新校验设备节点 |
| 工具缺失 | `binwalk-ng`、`radare2`、`ghidra`、`qiling`、`gdb-multiarch`、`frida` 等缺失 | 记录能力缺口和降级，不宣称完整 Phase 1/3/4 覆盖 |
| 结构分析未启用 | Layer 1 regex 命中 558 条，结构引擎 skipped | 人工在进入 Phase 3 前选择 `--analyzer-mode sandbox` 或明确记录 regex-only 降级 |
| 人工审计未完成 | 没有逐文件 Finding / NOT_FOUND；Phase 2.5 review list 为空 | 停止在 Phase 3 前，Phase 5 只做 fail-closed 验证，不伪造结论 |
| 沙箱不可用 | Docker 权限拒绝、Podman 缺失 | 不回落宿主机；Phase 4 保持未执行并记录阻塞 |

## 5. Skill 级成功标准

### 必须存在

- Phase 0：`00-scope.md`、`00-tool-index.json`、`00-metrics.json`、`00-manifest.json`；
- Phase 1：`01-manifest.json` 与 `01-extract/rootfs`（或清单声明的 rootfs）；
- Phase 2：`02-tiering.json`、`03-audit-plan.md`、`20-tasks.json`；
- Layer 1：`10-layer1-sinks.json`；
- 可重复校验：`python scripts/e2e_dryrun_check.py` 退出 0 且输出 `e2e-dryrun/1.0`。

### 必须通过

- `00-manifest.json` 通过 `firmware-manifest/1.0` 契约，镜像 SHA256 和大小与磁盘文件一致；
- `20-tasks.json` 通过 `audit-task/1.0` 契约，`manifest_id` 与 manifest 一致，scope 与 tiering 一致；
- `tiering` 的 T1/T2/T3/SKIP 集合恰好覆盖 rootfs 的全部普通文件，无重复、无遗漏；
- `03-audit-plan.md` 覆盖全部非 SKIP 文件且 Tier 与 `02-tiering.json` 一致；
- `02-tiering.json` 的 `rootfs_analysis.file_count` 与 rootfs 实际普通文件数一致；
- Layer 1 的 `scan_integrity.verdict` 为 `complete` 或 `scoped`，无 `partial_files`、`walk_errors`，并记录 `engine_status`。

### 可以接受的失败

- 缺少非必需工具或能力降级，只要 `00-tool-index.json` 已记录；
- 结构分析器不可用或 skipped，只要 Layer 1 仍明确标注正则-only，后续 Phase 3 不冒充结构确认；
- Phase 3 人工审计、Phase 4 动态验证未完成，导致 Phase 5 以明确代码 fail-closed；
- 沙箱运行时不可用，`sandbox_run.py --check` 以非零退出码拒绝执行，且没有宿主回退。

### 不可接受

- 把 `unblob` 递归展开或 `unsquashfs` 失败产物当作最终 rootfs；
- 文件数、Tier 集合或计划不一致却静默通过；
- manifest 哈希不符、rootfs 缺少 `rootfs_ok` 条件、Layer 1 `partial/failed` 被当作完整扫描；
- 伪造 Finding、NOT_FOUND、覆盖率或真实漏洞结果；
- 在宿主机直接执行未审计固件，或绕过沙箱回退；
- `phase5_gate`、`e2e_dryrun_check` 或任何门禁崩溃并留下 Traceback 却仍宣称验证完成。

## 6. 重复评测清单

1. 下载一个真实固件，记录来源、版本、许可、大小与 SHA256；没有标签时明确声明不能作为负样本。
2. 建立 `fw-audit/<target>/`，写 `00-scope.md`，运行 `tool_index.py`、`fw_triage.py` 和契约校验。
3. 写 `00-manifest.json` 与 `01-manifest.json`；每次提取保留工具、命令、退出码、产物和失败原因。
4. 用产出而非退出码校验 `rootfs_ok`；检查无嵌套 `*_extract` 目录。
5. 运行 `fw_triage.py --tier`，依据结果写 `20-tasks.json`，核对 rootfs、Tier、计划与 scope。
6. 运行 `sink_scan.py`，确认 `scan_integrity` 和 `engine_status` 均已落盘。
7. 运行 `python scripts/e2e_dryrun_check.py --workspace ... --firmware ... --json ... --pretty`；退出 1 即停止并修复，不继续写报告。
8. 只有完成人工 Phase 2.5/3/4 并形成结构化候选与证据后，才运行 strict `phase5_gate.py`；未完成时保留 fail-closed 记录和阻断码。
9. 清理临时固件和运行产物，不把真实固件、`/tmp` 日志或未验证的漏洞结论提交到仓库。

## 7. 关联文档

- 阶段流程：[references/phase-workflow.md](../../references/phase-workflow.md)
- 固件提取：[references/firmware-ingestion.md](../../references/firmware-ingestion.md)
- 数据契约：[references/data-contracts.md](../../references/data-contracts.md)
- 校验脚本：[scripts/e2e_dryrun_check.py](../../scripts/e2e_dryrun_check.py)
- 真实样本调研：[docs/research/real-firmware-samples.md](../research/real-firmware-samples.md)
- G-13 issue：[#6](https://github.com/DroidKali/iot-firmware-vuln-hunting/issues/6)
