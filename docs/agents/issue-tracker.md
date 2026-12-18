# Issue tracker：GitHub

适用范围：本仓库的 Agent 如何用 GitHub Issues 读写 issue 与 spec。

本仓库的 issue 与 spec 都放在 GitHub Issues 里，所有操作都用 `gh` CLI。

## 操作前检查

每次会话第一次读写 issue 前，先依次确认：

1. `gh --version`：`gh` 不存在或版本过旧就停下，把情况告诉用户。
2. `gh auth status`：未登录或认证失效就停下，让用户先完成 `gh auth login`。
3. `gh repo view --json nameWithOwner,viewerPermission`：确认目标是 `DroidKali/iot-firmware-vuln-hunting`。只向用户自己的仓库提 issue；在 fork 或 worktree 中 `gh` 可能默认指向上游父仓库，不是这个仓库就先和用户确认。
4. 只读操作（查看、搜索、列表）先做。写操作（创建 issue、改标签、关闭 issue、加依赖、指派）前，确认用户意图，并确认当前账号有写权限（`viewerPermission` 不是 `READ`）。
5. 当前 `gh` 版本不支持某子命令时，改用下文写明的兼容 `gh api` 写法；仍不可行就如实报告，不要假装成功。
6. 任一步不满足就停下并说明原因。不要擅自改用其他写入渠道；只有用户同意后才能换。

写操作完成后，用对应的读命令回读确认。

## 约定

- **创建 issue**：`gh issue create --title "..." --body "..."`。多行正文用 heredoc。
- **读取 issue**：`gh issue view <number> --json number,title,body,labels,comments`。
- **列出 issue**：`gh issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'`，按需加 `--label` 与 `--state` 过滤。
- **把 issue 设为父 issue 的子 issue**：`gh issue create --parent <parent> ...`，或事后 `gh issue edit <parent> --add-sub-issue <child>`（`gh` 2.94+）。旧版 `gh`：`gh api --method POST repos/<owner>/<repo>/issues/<parent>/sub_issues -F sub_issue_id=<child-db-id>`（用数据库 id，见下面的**阻塞关系**）。不支持 sub-issue 时，在子 issue 正文顶部写 `Part of #<parent>`。
- **阻塞关系**：GitHub 原生的 **issue dependencies** 是权威且 UI 可见的表示。添加边：`gh issue create --blocked-by <n>,<n> ...`，或 `gh issue edit <child> --add-blocked-by <blocker>`（`gh` 2.94+）。旧版 `gh`：`gh api --method POST repos/<owner>/<repo>/issues/<child>/dependencies/blocked_by -F issue_id=<blocker-db-id>`，其中 `<blocker-db-id>` 是阻塞者的数字**数据库 id**（`gh api repos/<owner>/<repo>/issues/<n> --jq .id`，_不是_ `#number`，也_不是_ `node_id`）。依赖功能不可用时，在子 issue 正文顶部写一行 `Blocked by: #<n>, #<n>`。所有 blocker 都关闭后，ticket 才算 unblocked。
- **统计未关闭的 blocker**：`gh api repos/<owner>/<repo>/issues/<n> --jq .issue_dependencies_summary.blocked_by`（只计 open 的 blocker；0 表示可以开工）。`gh issue view <n> --json blockedBy` 也会列出已关闭的 blocker，需要过滤：`--jq '[.blockedBy.nodes[] | select(.state == "OPEN")] | length'`。
- **评论 issue**：`gh issue comment <number> --body "..."`。
- **加 / 删标签**：`gh issue edit <number> --add-label "..."` / `--remove-label "..."`。
- **关闭**：先用 `gh issue comment <number> --body "..."` 发说明，再 `gh issue close <number>`。对已关闭的 issue，`gh issue close --comment` 会丢掉评论但依然退出 0。

`gh` 会根据 `git remote -v` 推断仓库；在 clone 里运行时它会自动这么做。

## PR 作为 triage 入口

**PR 作为需求入口：否。**（如果本仓库把外部 PR 当作 feature request，把这里改成 `yes`；`/triage` 会读取这个标记。）

设为 `yes` 时，PR 走与 issue 相同的标签和状态，命令用对应的 `gh pr`：

- **读 PR**：`gh pr view <number>`，然后 `gh pr view <number> --comments`（非 TTY 下 `--comments` 只打印评论，不含正文），diff 用 `gh pr diff <number>`。
- **列出待 triage 的外部 PR**：`gh api --paginate 'repos/{owner}/{repo}/pulls?state=open' --jq '.[] | select(.author_association | IN("OWNER","MEMBER","COLLABORATOR") | not) | {number, title, author: .user.login, author_association, labels: [.labels[].name]}'`。
- **评论 / 打标签 / 关闭**：`gh pr comment`、`gh pr edit --add-label`/`--remove-label`、`gh pr close`。

GitHub 的 issue 与 PR 共用一套编号，所以孤立的 `#42` 可能是两者之一：先用 `gh pr view 42` 解析，失败再回退 `gh issue view 42`。

## 当 skill 说「发布到 issue tracker」

创建一个 GitHub issue。

## 当 skill 说「取相关 ticket」

按上面**读取 issue** 的方式读取。
