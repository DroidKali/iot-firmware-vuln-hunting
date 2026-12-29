# AGENTS.md

本仓库是 `iot-firmware-vuln-hunting` skill 的源码。Agent 使用者入口见 [SKILL.md](SKILL.md)，人类入口见 [README.md](README.md)。

适用范围：本仓库的 Agent 工作约定。

## Agent 约定

### Git 推送

`git push` 失败时先做一次只读诊断；仍无法连接 GitHub，就保留本地提交并说明情况，由用户手动推送。GitHub API 用于 issue 操作，不用于重建或改写 Git 提交。

### Issue tracker

GitHub Issues（`DroidKali/iot-firmware-vuln-hunting`），默认使用 `gh` CLI 操作；没有 CLI 时的授权替代通道与前置检查见 [docs/agents/issue-tracker.md](docs/agents/issue-tracker.md)。

### Triage 标签

五个标准 triage 标签使用默认名。详见 [docs/agents/triage-labels.md](docs/agents/triage-labels.md)。

### 领域文档

本仓库按单上下文（single-context）领域文档约定组织：若存在根目录 `GLOSSARY.md` 和 `docs/adr/`，按需读取；尚未建立时，遵循 [docs/agents/domain.md](docs/agents/domain.md) 的缺失处理规则。
