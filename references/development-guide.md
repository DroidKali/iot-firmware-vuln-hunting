# 维护与开发

本文件面向修改本仓库的人。审计执行者只需读 [SKILL.md](../SKILL.md) 与对应任务 Reference。

## 1. 仓库布局

| 路径 | 内容 |
|---|---|
| [SKILL.md](../SKILL.md) | Agent 入口与全局规则 |
| [README.md](../README.md) | 人类入口 |
| [GLOSSARY.md](../GLOSSARY.md) | 领域术语与权威来源 |
| [ROADMAP.md](../ROADMAP.md) | 里程碑与能力边界 |
| docs/audits/ | 真实固件 dry-run、缺口审计与整改证据 |
| docs/adr/ | 关键架构决策记录 |
| references/ | 按任务加载的专业文档 |
| scripts/ | 全部可执行工具（Python 标准库为主） |
| assets/ | 规则库、模板、基准清单、真实运行记录 |
| .github/workflows/ | CI |

## 2. 脚本分类

| 类别 | 代表 | 说明 |
|---|---|---|
| 采集/解包 | [fw_triage.py](../scripts/fw_triage.py)、[tool_index.py](../scripts/tool_index.py)、[sandbox_extract.py](../scripts/sandbox_extract.py) | Phase 0–2 |
| 静态扫描 | [sink_scan.py](../scripts/sink_scan.py)、[taint_graph.py](../scripts/taint_graph.py)、[entrypoints_init.py](../scripts/entrypoints_init.py) | Phase 3 |
| 黑板/调度 | [board_events.py](../scripts/board_events.py)、[board_store.py](../scripts/board_store.py)、[board_transitions.py](../scripts/board_transitions.py)、[board_scheduler.py](../scripts/board_scheduler.py)、[board_multiagent.py](../scripts/board_multiagent.py) | 状态、调度与多 Agent 协同 |
| 沙箱/仿真 | [sandbox_run.py](../scripts/sandbox_run.py)、[resource_manager.py](../scripts/resource_manager.py)、[emu_plan.py](../scripts/emu_plan.py)、[emu_run.py](../scripts/emu_run.py)、[adapter_qiling.py](../scripts/adapter_qiling.py)、[adapter_emba.py](../scripts/adapter_emba.py) | Phase 4 |
| 证据 | [evidence_verify.py](../scripts/evidence_verify.py) | confirmed 前验证 |
| 门禁 | [coverage_gate.py](../scripts/coverage_gate.py)、[report_lint.py](../scripts/report_lint.py)、[delivery_gate.py](../scripts/delivery_gate.py)、[phase5_gate.py](../scripts/phase5_gate.py)、[delivery_package_check.py](../scripts/delivery_package_check.py) | Phase 5 / 交付包 |
| 基准 | [bench_eval.py](../scripts/bench_eval.py) 与 bench_* 工具链 | 评测 |
| 评测 | [e2e_dryrun_check.py](../scripts/e2e_dryrun_check.py) | 真实固件 Phase 0–2/Layer 1 dry-run 产物校验 |
| 自检 | [selftest.py](../scripts/selftest.py)、[exec_paths.py](../scripts/exec_paths.py) | 开发验证 |

## 3. 契约

[contracts.py](../scripts/contracts.py) 是 schema 权威，当前 36 种。新增字段或对象时：

1. 先改 [contracts.py](../scripts/contracts.py) 的 VALIDATORS 与 validate_*；
2. 更新 [data-contracts.md](data-contracts.md)；
3. 在 selftest 加正例与负例；
4. 检查所有消费方（board_*、coverage_gate、evidence_verify、bench_eval）。

文档与代码冲突时以代码为准，并修文档。

## 4. 测试

```bash
python scripts/selftest.py

python scripts/exec_paths.py --root scripts --json /tmp/exec-paths.json
```

selftest 当前 40 组、516 条断言。每组独立目录，失败会保留现场。新增脚本若调用子进程，必须在 [exec_paths.py](../scripts/exec_paths.py) 的 KNOWN 登记分类，否则 unclassified 会失败。Windows 没有文件 symlink 权限时，文件 symlink 子项会显式打印 SKIP，不算作通过。第 40 组用合成固件夹具验证 [e2e_dryrun_check.py](../scripts/e2e_dryrun_check.py) 的正例、哈希不符和递归 `*_extract` 污染负例。

独立测试：[evidence_verify_selftest.py](../scripts/evidence_verify_selftest.py)（179）、[bench_ingest_selftest.py](../scripts/bench_ingest_selftest.py)（156，POSIX 跳过 junction 1 项）、[bench_review_selftest.py](../scripts/bench_review_selftest.py)（49）、[bench_real_pipeline_selftest.py](../scripts/bench_real_pipeline_selftest.py)（25）、[bench_source_selftest.py](../scripts/bench_source_selftest.py)（18）、[delivery_gate_selftest.py](../scripts/delivery_gate_selftest.py)（75）、[delivery_package_check_selftest.py](../scripts/delivery_package_check_selftest.py)（12）、[emu_service_selftest.py](../scripts/emu_service_selftest.py)（32）、[phase5_gate_selftest.py](../scripts/phase5_gate_selftest.py)（41）、[multiagent_selftest.py](../scripts/multiagent_selftest.py)（30）。它们由主 selftest 调用。

## 5. 文档检查

`python scripts/check_docs.py` 检查仓库内全部 Markdown（跳过以 . 开头的目录和文件）的本地链接与真实路径边界（symlink/junction 越界报 LINK_ESCAPE，包括未被链接引用的目录）、references 引用、12 篇必需 Reference、代码围栏和 SKILL 关键不变量；输出 doc-check/1.0，退出 0/1/2。主 selftest 第 38 组同时验证通过路径、新增文档范围、GLOSSARY/ADR 防漂移与坏链接/越界负例。第 39 组运行 issue tracker 离线契约：manifest 校验、issue-tracker.md 命令双向同步，以及 fake gh 的预检/权限/回读测试。第 40 组校验真实固件 dry-run 的 Phase 0–2/Layer 1 成功标准。

selftest 第 14 组解析文档中带 bash 标记的命令块，核对脚本与 --flag 是否存在。写文档时：

- 只写真实 CLI；
- 续行用反斜杠；
- 不把子命令参数写到父命令；
- 改了 flag 同步改文档。

## 6. CI

[.github/workflows/selftest.yml](../.github/workflows/selftest.yml) 在 push/PR 跑 Linux（3.10、3.12）、Windows（3.12）、Docker 沙箱与无运行时 fail-closed 检查；macOS 自检暂时停用，避免排队阻塞主验证。CI 只证明这些环境能跑，不证明审计结论正确。

## 7. 加规则

1. 规则写进 [assets/sink-rules.json](../assets/sink-rules.json) 或 50-rules/；
2. 注明来源 finding 与命中条件；
3. 跑 sink_scan 看误报/漏报；
4. 在 selftest 加样例；
5. 不把规则写成自然语言断言。

## 8. 发布前检查

- selftest 全绿；
- 文档链接有效；
- 脚本行数与 README 表一致；
- 没有临时日志、build/、__pycache__；
- git diff 不含无意改动；
- CHANGELOG/ROADMAP 的能力状态与实际一致。
- 高风险或多文件 diff 在提交前做一次独立复核：Spec（是否完整实现 issue/spec）与 Standards（是否符合仓库约定）；环境提供 `/code-review` 时直接运行它。

## 9. 禁止事项

- 不把整改台账、临时报告放进仓库；
- 不伪造真实样本、指标或 CI 结果；
- 不为了让测试过而放宽安全判据；
- 不在文档里发明不存在的字段或命令；
- 不绕过 sandbox 执行不可信固件。

## 相关文档

- 架构：[architecture.md](architecture.md)。
- 契约：[data-contracts.md](data-contracts.md)。
- 排错：[troubleshooting.md](troubleshooting.md)。
