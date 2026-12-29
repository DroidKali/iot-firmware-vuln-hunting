# Issue tracker：GitHub

适用范围：本仓库的 Agent 如何用 GitHub Issues 读写 issue 与 spec。

本仓库的 issue 与 spec 都放在 GitHub Issues 里，默认使用 `gh` CLI 操作；没有 `gh` CLI 时按「操作前检查」第 6 条处理。关键操作的机器可读契约见 [issue-tracker.contract.json](issue-tracker.contract.json)。

## 操作前检查

每次会话第一次读写 issue 前，先依次确认：

1. `gh --version`：记录版本；`gh` 不存在时按第 6 条处理。版本较旧时不直接放弃：某子命令不受支持时，按第 5 条改用兼容 `gh api` 写法；仍不可行再停下并说明。
2. `gh auth status`：未登录或认证失效就停下，让用户先完成 `gh auth login`。
3. `gh repo view --json nameWithOwner,viewerPermission`：确认目标是 `DroidKali/iot-firmware-vuln-hunting`。只向用户自己的仓库提 issue；在 fork 或 worktree 中 `gh` 可能默认指向上游父仓库，不是这个仓库就先和用户确认。
4. 只读操作（查看、搜索、列表）先做。写操作（创建 issue、改标签、关闭 issue、加依赖、指派）前，确认用户意图，并确认当前账号有写权限：`viewerPermission` 为 `TRIAGE`、`WRITE`、`MAINTAIN` 或 `ADMIN` 才可写，`READ` 只能读。每次写操作前都重新确认目标仓库（`gh repo view --json nameWithOwner`）与用户意图，不要只在会话开始时确认一次。
5. 当前 `gh` 版本不支持某子命令时，改用下文写明的兼容 `gh api` 写法；仍不可行就如实报告，不要假装成功。
6. 任一步不满足就停下并说明原因。默认使用 `gh` CLI；没有 `gh` CLI 时，只有用户明确授权且权限可核验的 GitHub API / Connector 才可按其权限模型继续，并遵守相同的仓库目标确认、用户意图确认、最小权限和写后回读规则；不具备条件就停止并要求用户选择，不得自行寻找未授权写入通道。

写操作完成后，用对应的读命令回读确认（命令见下面「写后回读」）。回读结果与预期不一致时，明确报告失败并停止，不得报告成功。

## 约定

- **创建 issue**：`gh issue create --title "..." --body "..."`。多行正文用 heredoc。
- **读取 issue**：`gh issue view <number> --json number,title,body,labels,comments`。
- **列出 issue**：`gh issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'`，按需加 `--label` 与 `--state` 过滤。
- **把 issue 设为父 issue 的子 issue**：`gh issue create --parent <parent> ...`，或事后 `gh issue edit <parent> --add-sub-issue <child>`（`gh` 2.94+）。旧版 `gh`：`gh api --method POST repos/<owner>/<repo>/issues/<parent>/sub_issues -F sub_issue_id=<child-db-id>`（用数据库 id，见下面的**阻塞关系**）。不支持 sub-issue 时，在子 issue 正文顶部写 `Part of #<parent>`。
- **阻塞关系**：GitHub 原生的 **issue dependencies** 是权威且 UI 可见的表示。添加边：`gh issue create --blocked-by <n>,<n> ...`，或 `gh issue edit <child> --add-blocked-by <blocker>`（`gh` 2.94+）。旧版 `gh`：`gh api --method POST repos/<owner>/<repo>/issues/<child>/dependencies/blocked_by -F issue_id=<blocker-db-id>`，其中 `<blocker-db-id>` 是阻塞者的数字**数据库 id**（`gh api repos/<owner>/<repo>/issues/<n> --jq .id`，_不是_ `#number`，也_不是_ `node_id`）。依赖功能不可用时，在子 issue 正文顶部写一行 `Blocked by: #<n>, #<n>`。所有 blocker 都关闭后，ticket 才算 unblocked。
- **统计未关闭的 blocker**：`gh api repos/<owner>/<repo>/issues/<n> --jq .issue_dependencies_summary.blocked_by`（只计 open 的 blocker；0 表示可以开工）。`gh issue view <n> --json blockedBy` 也会列出已关闭的 blocker，需要过滤：`--jq '[.blockedBy.nodes[] | select(.state == "OPEN")] | length'`。
- **评论 issue**：`gh issue comment <number> --body "..."`。
- **加 / 删标签**：`gh issue edit <number> --add-label "..."` / `gh issue edit <number> --remove-label "..."`。
- **关闭**：先用 `gh issue comment <number> --body "..."` 发说明，再 `gh issue close <number>`。对已关闭的 issue，`gh issue close --comment` 会丢掉评论但依然退出 0。若该 issue 对应审计表中的条目，关闭后同步审计文档状态与父跟踪 issue，并按写后回读确认；不能只关闭 issue。

`gh` 会根据 `git remote -v` 推断仓库；在 clone 里运行时它会自动这么做。写操作前仍必须显式确认目标仓库，不能依赖默认推断。

### 写后回读

- **创建 issue**：`gh issue view <number> --json number,title,body,labels`
- **子 issue**：`gh issue view <parent> --json subIssues`
- **阻塞关系**：`gh issue view <child> --json blockedBy`
- **评论**：`gh issue view <number> --json comments`
- **加 / 删标签**：`gh issue view <number> --json labels`
- **关闭**：`gh issue view <number> --json state`

## 契约与离线测试

本页关键操作的机器可读契约在 [issue-tracker.contract.json](issue-tracker.contract.json)。修改本页的 `gh` 命令时，同步修改 manifest；`python scripts/issue_contract.py` 校验 manifest 与文档是否双向同步，`python scripts/selftest.py` 第 39 组再跑 fake `gh` 的契约测试（不访问真实 GitHub）。

手动只读检查（不创建或修改 issue）：`gh --version`、`gh auth status`、`gh repo view --json nameWithOwner,viewerPermission`、`gh issue create --help`、`gh issue edit --help`、`gh api repos/<owner>/<repo>/issues/<n> --jq .issue_dependencies_summary.blocked_by`。真实 GitHub API 兼容性只做这种手动只读检查，不放进每次 selftest，也不自动创建或修改真实 issue。

## 当 skill 说「发布到 issue tracker」

创建一个 GitHub issue。

## 当 skill 说「取相关 ticket」

按上面**读取 issue** 的方式读取。
