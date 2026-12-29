# G-14 Phase 5 报告留档片段（脱敏）

原始阶段性审计报告不提交到公开仓库；本地原始文件的目标名与目录已脱敏为
`fw-audit/<target>/report.md`，SHA-256
`cced6287174a48453c7b2f916a8c47104eeb11dd97fec9e1ce26a5ed6560a238`，
大小 36,481 bytes，报告版本 `v1.0-partial`。

与 Phase 5 门禁相关的原文状态为：

- T1/T2 全量覆盖未达标，Phase 5 门禁返回 `BLOCKED`，不能作为最终交付；
- Layer 1 扫描完整性为 `partial`，包含 1 个 too-large 与 5 个 line-limit 缺口；
- 结构引擎为 `partial`，部分命中缺少结构确认；
- 报告 Lint 为 0 error / 0 warning；
- 隔离动态验证覆盖了报告列出的重点后端链路，但整机仿真未完成。

完整的机器可读门禁记录见同目录：

- `40-report-lint.sanitized.json`
- `40-coverage.gate-config.sanitized.json`
- `41-delivery.sanitized.json`

这些文件是原始运行记录的路径脱敏副本；状态、哈希、计数与阻断原因保持不变。
