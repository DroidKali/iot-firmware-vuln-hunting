# report-lint：审计报告工作简报 Linter

`scripts/report_lint.py` 检查审计报告第 0 区块「工作简报」的结构与证据表述。
它只检查**报告怎么写**，不检查漏洞是否真实，也不替代 `scripts/coverage_gate.py`。

## 边界

| 工具 | 负责 | 不负责 |
|---|---|---|
| `scripts/report_lint.py` | 简报五区块结构、状态词、证据定位形式、模糊/绝对化/推测表述、not_run 标记 | 覆盖门禁、漏洞 9 字段、CVE 纪律、漏洞真实性 |
| `scripts/coverage_gate.py` | 覆盖阈值、漏洞字段、证据门禁（既有规则不变） | 报告结构与表述质量 |

两者分别记录、互不替代：report-lint 通过不代表覆盖达标或漏洞真实；coverage_gate 通过也不代表报告可读、状态词正确。

## 用法

```bash
python scripts/report_lint.py --report assets/report-lint-sample.md
python scripts/report_lint.py --report assets/report-lint-sample.md --format json
python scripts/report_lint.py --report assets/report-lint-sample.md --strict
python scripts/report_lint.py --report assets/report-lint-sample.md --status-profile reporting-style --strict
```

退出码：

- 0：通过（无 error；--strict 下还要求无 warning）
- 1：未通过（存在 error；或 --strict 下存在 warning）
- 2：输入错误（报告不存在、不可读、不是 UTF-8 文本）

使用 --format json 时，输入错误也输出可解析 JSON，退出码仍为 2。空报告（0 字节或仅空白）按未通过处理：输出 REPORT_EMPTY（error），退出码 1。

## 五区块与结构规则

简报从「审计工作简报」标题（同义词：工作简报 / 审计简报 / 汇报简报 / audit brief 等）开始，到下一个同级或更高级的非区块标题结束。五个区块：状态/结论、关键发现、验证、未做、待确认（标题同义词见实现）。允许 # 标题与加粗伪标题，状态值可与标题同行。

| code | 级别 | 触发条件 |
|---|---|---|
| BRIEF_HEADING_MISSING | warning | 未找到简报标题（仍按整篇文档检查） |
| SECTION_MISSING | error | 五区块任一缺失 |
| SECTION_EMPTY | error | 区块为空；仅 HTML 注释 / 占位符 / 无数据行的表头视为空 |
| SECTION_DUPLICATE | warning | 同一区块出现多次 |
| SECTION_ORDER | warning | 区块顺序与模板不一致 |
| FINDINGS_TOO_MANY | warning | 关键发现超过 5 条 |
| FINDINGS_TABLE_MISSING | warning | 关键发现无表格且非「无」 |
| FINDINGS_TABLE_COLUMNS | warning | 关键发现表缺少 ID / 位置 / 验证状态 列 |
| FINDINGS_ROW_NO_ID | warning | 关键发现行缺 ID |
| FINDING_STATUS_MISSING | warning | 关键发现行缺验证状态 |
| VERIFICATION_TABLE_MISSING | warning | 验证区块无表格 |
| VERIFICATION_TABLE_COLUMNS | warning | 验证表缺少 检查 / 方法 / 结果 / 范围与证据 列 |

## 状态词规则

默认 --status-profile formal，正式状态词只允许：

- Verified（中文等价：已验证）
- Implemented, Not Verified（中文等价：已实现未验证）
- Designed Only（中文等价：仅设计）

「已完成 / Completed / Done」表示工作完成，不等于已验证。验证状态位置写成「已完成」报 COMPLETED_AS_VERIFIED（error）；状态行写成「已完成」报 STATUS_COMPLETED_NOT_VERIFIED（error）。未定义状态词报 STATUS_WORD_UNDEFINED（error）。状态行缺状态词报 STATUS_MISSING（error），只有状态词没有范围报 STATUS_NO_SCOPE（warning）。

--status-profile reporting-style 兼容 references/reporting-style.md 的既有 10 词表：状态行接受 已完成 / 部分完成 / 未开始 / 进行中 / 失败 / 跳过 / 阻塞 与 已验证 / 未验证 / 失败 / 跳过 / 未确认；验证状态列只接受 已验证 / 未验证 / 失败 / 跳过 / 未确认，仍不接受「已完成」冒充已验证。

### 与 references/reporting-style.md 的词汇冲突（待主智能体决定）

references/reporting-style.md 当前规定 10 个固定状态词（工作组 7 个 + 验证组 5 个），而本次任务要求正式状态词收敛为 3 个。为不越权修改该文件，本工具用 --status-profile 同时支持两档：默认 formal 执行 3 词规则；对沿用旧 10 词表的既有报告，用 --status-profile reporting-style 避免全部报错。后续是否统一词汇表，需要主智能体决定后修改 references/reporting-style.md 与默认档。

## 证据定位规则

关键发现的「位置」应含以下之一：

- path:line（如 usr/sbin/httpd.c:412）
- path:0xoffset（如 usr/sbin/httpd:0x2A30）
- Commit ID（7-40 位十六进制，须同时含字母和数字）
- Evidence ID（如 E-001、[E1]）
- 测试命令 + 结果 / 范围（命令 + 退出码 / 输出 / 范围之一）

| code | 级别 | 触发条件 |
|---|---|---|
| FINDING_NO_LOCATION | error | 关键发现无上述任一证据 |
| FINDING_CMD_NO_RESULT | warning | 只有测试命令，没有结果 / 范围 |
| FINDING_TESTED_NO_EVIDENCE | error | 只有「已测试」表述，没有命令、结果或范围 |
| VERIFY_CMD_NO_RESULT | warning | 验证行有命令但结果为空 |
| VERIFY_TESTED_NO_EVIDENCE | error | 只有「已测试」，没有命令与结果 / 范围 |
| VERIFY_RESULT_MISSING | warning | 验证行结果为空 |
| VERIFY_UNEXECUTED_AS_VERIFIED | error | 方法 / 范围写未执行，结果却写已验证 |
| VERIFY_UNEXECUTED_UNLABELED | warning | 未执行但未显式标 not_run |
| VERIFY_NO_METHOD | warning | 结果为已验证但方法为空 |
| VERIFY_NO_SCOPE | warning | 结果为已验证但范围与证据为空 |
| CONFIDENCE_STATUS_MISMATCH | warning | CONFIRMED 配非已验证，或 HYPOTHESIS 配已验证 |
| NOT_DONE_MARKER_MISSING | warning | 未做条目未显式标 not_run |

未执行项必须在方法 / 范围或未做条目中显式写 not_run；summary.not_run 统计文档中显式 not_run 标记的行数（不含代码块）。

## 语言规则

在去掉代码围栏、行内代码、大于号引用与 HTML 注释后的正文上检查（这些区域不误报）：

| code | 级别 | 触发条件 |
|---|---|---|
| LANG_VAGUE | warning | 可能 / 大概 / 似乎 / 应该是 / 据说 / 基本上 / 一定程度上 / 也许 / 或许 / 恐怕 / 大约 / 差不多 / 不排除 |
| LANG_ABSOLUTE | warning | 全部完成 / 通过 / 验证；100% + 完成 / 通过 / 验证 / 安全；绝对安全 / 零风险 / 无任何漏洞 / 彻底修复 / 万无一失 等 |
| LANG_SPECULATION | warning | 显然 / 毫无疑问 / 必然 / 一定是 / 肯定是 / 可以断定 / 已证明 / 证明了 / 不言而喻 / 众所周知 |
| LANG_OPEN_ENUMERATION | info | 等等 / 之类 / 等 后接标点或行尾 |

只给提示，不判断漏洞真实性；warning 在非 strict 下不影响 passed，strict 下才失败。

## JSON 契约

顶层字段：

```json
{
  "schema_version": "report-lint/1.0",
  "report": "assets/report-lint-sample.md",
  "passed": true,
  "summary": {
    "errors": 0,
    "warnings": 0,
    "infos": 0,
    "total": 0,
    "strict": true,
    "status_profile": "formal",
    "brief_heading_found": true,
    "sections": {"status": "ok", "key_findings": "ok", "verification": "ok", "not_done": "ok", "pending": "ok"},
    "status_words": ["Verified"],
    "not_run": 2,
    "issues_by_code": {}
  },
  "issues": []
}
```

每个 issue：

```json
{
  "code": "FINDING_NO_LOCATION",
  "severity": "error",
  "message": "关键发现缺少可定位证据（...）",
  "location": {"line": 17, "section": "key_findings", "excerpt": "F-001 | 未定位 | ..."},
  "suggestion": "在位置列补源码行号 / 二进制偏移 / 证据 ID 或测试命令与结果"
}
```

- severity 取值：error / warning / info；passed = errors == 0 且（非 strict 或 warnings == 0）。
- issues 按 location.line、code、message 稳定排序，同 code + line + message 去重。
- 输入错误（文件不存在 / 不可读）时同样输出本 schema，passed=false，issues 含 REPORT_NOT_FOUND 或 REPORT_READ_ERROR，退出码 2。

## 与 Phase 5 / Coverage Gate 的接入状态

**Phase 5 未接入**：本轮没有修改 scripts/coverage_gate.py、scripts/selftest.py、README / SKILL / ROADMAP，也没有在任何流水线中调用 report-lint。接入方式（需主智能体决定，涉及改 selftest.py / coverage_gate.py，超出本任务范围）：

1. 在 scripts/selftest.py 新增一组 linter 行为测试（既有第 14 组只核对 --help 与文档命令一致性，不执行 lint）。
2. 在 Phase 5 交付脚本中，报告生成后调用 report_lint.py --report <report> --format json --strict，把 JSON 作为证据挂到 Scheduler / Evidence 的既有写入路径。
3. 若要求阻塞交付，用退出码 1 阻断；若只做提示，解析 JSON 的 summary 记录，不阻断。

注意：不要用 report-lint 的 passed 代替 coverage_gate 的覆盖 / CVE 门禁。

## 未验证项

- 本次只在 Windows + 本机 Python 3.14.3 上实跑；CI 的 Python 3.10 / 3.12 未在本轮验证（本机 selftest.py 存在与本次改动无关、由并行改动 / 环境导致的失败项，详见汇报）。
- 证据定位与模糊词规则是启发式：可能对非模板报告产生漏报 / 误报；语义层面的「推测当事实」无法完全自动识别，只给 warning / info。
- 未做真实审计报告的端到端接入测试（Phase 5 未接入）。
- 未修改 references/reporting-style.md；两档状态词并存的冲突尚未裁决。
