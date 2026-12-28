# Coverage Gate 与交付判定

[coverage_gate.py](../scripts/coverage_gate.py) 是覆盖与纪律的机械判定。它只回答「证据是否够、范围是否漏、结论是否越界」，不判断漏洞本身是否真实；真实性由 Evidence 与状态机负责。

## 1. 入口与档位

正式审计用 strict；Phase 5 由 [phase5_gate.py](../scripts/phase5_gate.py) 调用，不直接调 coverage_gate。

```bash
python scripts/coverage_gate.py --profile strict \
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
    --require-structural \
    --report fw-audit/$TARGET/report.md \
    --out fw-audit/$TARGET/40-coverage.md
```

| 档位 | 行为 |
|---|---|
| light | 只查覆盖率 |
| standard | 默认；未执行的高级检查以 SKIPPED 列出，不判失败 |
| strict | 强制 G4/G5/G6/G7/Base、`--manifest` 与 `--audit-task`；必需检查未执行即失败 |

strict 会强制 bypass_check、cross_request、type_base、type_base_strict、require_entrypoints 与 require_manifest 为真，并要求 `--audit-task` 通过契约且 `manifest_id` 与 `--manifest` 一致。`--require-manifest` 保留给 standard/CI 显式强制。

## 2. 四态结果

| 状态 | 含义 | 是否影响 result |
|---|---|---|
| PASS | 已执行且满足 | 否 |
| FAIL | 已执行且不满足 | 是 |
| WARN | 降级但可继续，例如结构引擎 partial | 否，但必须写进报告 |
| SKIPPED | 本次没有执行，不是通过 | strict 下必需项失败；standard 下仅显式 `--require-manifest` 的项失败 |

旧版把未启用检查从表里删掉，导致 exit 0 被误读成全部通过；四态就是修这个。

## 3. 覆盖判据

- T1 文件覆盖率必须 100%：每个文件有 finding ID 或 NOT_FOUND。
- T2 覆盖率 ≥95%，未审文件必须列理由。
- 候选必须有结构化 status，取值：hypothesis、pending_static_analysis、pending_dynamic_validation、validated、confirmed、not_reproduced、not_found、not_applicable、blocked_by_environment。
- 重复 ID、未知状态、confirmed 缺 evidence 都失败。
- 候选文件为空需显式 --allow-empty-candidates；文件缺失直接失败。
- 所有 promotions 必须有升级后的分析。
- 审阅清单必须无 G1/G2/G3。

### 3.1 报告完整性与 finding 字段

给了 --report 时，[coverage_gate.py](../scripts/coverage_gate.py) 的 check_report_fields 会检查报告结构：

- 必须有「漏洞详情」区块；缺区块是 FAIL，不是 SKIPPED。
- 按 ### F-xxx 切块，每条 finding 必须有 9 个字段：类型、位置、优先级、置信度、CVSS 3.1、Source、Sink、完整调用链、证据。
- 置信度只允许两态；HYPOTHESIS 必须写清缺哪一步；标题不得带 P0–P3 或「严重」等评级。

有 finding 时任一必填字段缺失即 FAIL；没有 finding 时只检查区块是否存在。实现位置：[scripts/coverage_gate.py](../scripts/coverage_gate.py):1552。

### 3.2 类型到 DKTSS Base

check_type_base 从 [reporting.md](reporting.md) 的 Base 表解析合法类型。报告里每个「类型:」标签必须命中 Base 表，或写出「映射依据」；否则记 unmapped。

- 不给 --type-base 时不执行该检查；
- 给了 --type-base 但标签未命中，默认 WARN：报告可以继续，但必须补类型或映射依据；
- --type-base-strict 时是 FAIL；strict 档位强制打开 type_base 与 type_base_strict。

实现位置：[scripts/coverage_gate.py](../scripts/coverage_gate.py):670。Base 表本身见 [reporting.md](reporting.md) §3.1。

## 4. 候选输入形态

strict 只接受带 envelope 的结构化文件：

    {"schema": "candidates/1.0", "candidates": [ ... ]}

或无 envelope 的 JSONL（mode=structured），但 strict 要求 envelope。带 --legacy-text-candidates 才允许旧文本行，且该模式在 gate-config 中标记为兼容模式（mode=legacy-text），不得用于正式交付。

非法行不再静默跳过：解析失败写进「候选文件解析失败」表，行号/原因/片段，并触发 CAND_PARSE_ERROR。

## 5. G1–G7

| 判据 | 检查 | 失败码/行为 |
|---|---|---|
| G1 | 声明审了但 review-list 没勾 | CHECK_FAILED，可用 --auto-recover 修 |
| G2 | 计划有但声明没提 | CHECK_FAILED，永不自动修 |
| G3 | 勾了但没有结论 | CHECK_FAILED，可用 --auto-recover 修 |
| G4 | 入口级覆盖 | 适用文件需入口枚举与逐入口结论 |
| G5 | 绕过矩阵 | 断言「有防护/不可利用」必须有 B1–B12 |
| G6 | 跨请求写面 | 持久化来源的 finding 必须声明写入面 |
| G7 | 污点图 | 写请求≠读请求、键一致、两端 addr+evidence |

G4 适用 T1 且 text_kb > 200 的服务型 ELF（bin/sbin/usr/bin/usr/sbin，排除 .so）。判据：有记录；handlers 数 ≥ handler_table_count；每个入口有非空 conclusion；全局入口审计率 ≥ --entrypoint-audit-min（默认 100）。豁免只有文件级 waiver 或 entrypoints=none + reason，且留痕。显式给 --entrypoints 但文件不存在 → 失败，不静默跳过。

G5 触发词：已鉴权、已过滤、已验签、已限长、有效校验、不可利用。修复建议不算断言。

G6 触发：nvram、acosNvramConfig、nvram_safe_get、uci，以及 /tmp、/var、/dev/shm、/mnt、/data、persist 等运行时写入路径。固件内静态 .conf/.cfg 不触发。

G7 需要 --taint-graph：写面与读面必须分属不同 action + 键一致 + 两端有地址与证据；跨进程读要给 via_control。

## 6. 扫描完整性

--layer1 读取 sink_scan 的 scan_integrity：

| verdict | 处理 |
|---|---|
| complete | 通过 |
| scoped | 只有 --scan-waiver 逐条豁免才通过 |
| partial | 阻断，未豁免缺口记 LAYER1_* |
| failed | 阻断 |

缺口来源：partial_files、stat-failed、read-error、too-large、skip-dir、excluded。豁免文件需 file + reason + 豁免理由/复核人。complete_raw 为假时不得写「完整扫描」。

结构引擎：engine_status.verdict=failed 无条件失败；partial 默认 WARN，加 --require-structural 即失败。

## 7. 阶段与契约

- --stages 读 audit-stages/1.0：必需阶段必须 success；声明与实测不一致记 STAGE_INCONSISTENT。
- --manifest 读 firmware-manifest/1.0：schema、id、vendor、product、version、arch、image.path/sha256/size；strict 默认必填，standard 下用 --require-manifest 显式强制；哈希不符记 MANIFEST_HASH_MISMATCH。
- --audit-task 读 audit-task/1.0：task_id、manifest_id、profile、scope、agents；strict 默认必填；manifest_id 必须与 --manifest 一致，否则 AUDIT_TASK_MISMATCH。

## 8. CVE 纪律（V0–V4）

触发条件是 --report：

| 码 | 违规 |
|---|---|
| V0 | 缺「组件风险（未验证）」区块 |
| V1 | 版本命中的 CVE 被写成漏洞断言 |
| V2 | 把组件 CVE 混进漏洞统计表 |
| V3 | 给未验证 CVE 打 P0–P3/CVSS |
| V4 | 同一 CVE-ID 同时出现在 ④ 与 ⑥（应移动而非复制） |

## 9. 输出与退出

- 40-coverage.md：判据表、待补审清单、扫描完整性、阶段状态、候选解析失败、清单契约。
- 40-coverage.gate-config.json：profile、每项输入 SHA256、每项检查状态、blocked 码、summary（含 warn）、gate 版本。
- 退出码 0 通过；1 未通过；2 用法/输入错误。

blocked 是机器可读的：CHECK_FAILED、CHECK_NOT_EXECUTED、CAND_PARSE_ERROR、CAND_INPUT_INVALID、LAYER1_*、MANIFEST_*、STAGE_*、AUDIT_TASK_*。

## 10. 自动修复边界

--auto-recover 只把 G1/G3 转成计划，最多两轮；G2 永不自动。它生成 40-coverage.auto-recover.json，由编排层执行，不改变审计范围、不编造结论。

## 11. 与其他 Gate 的关系

- Coverage 通过不代表证据真实；Evidence 由 evidence_verify 与状态机检查。
- Coverage 通过不代表报告可读；Report Lint 独立检查结构与措辞。
- Delivery Gate 只接受 profile=strict、result=pass、blocked 为空且报告哈希一致的 gate-config。

## 相关文档

- 阶段：[phase-workflow.md](phase-workflow.md)。
- 证据：[evidence-contracts.md](evidence-contracts.md)。
- 报告：[report-lint.md](report-lint.md)、[reporting.md](reporting.md)。
- 字段：[data-contracts.md](data-contracts.md)。
