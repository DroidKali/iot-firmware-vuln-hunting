#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""report_lint.py — Phase 5 审计报告「工作简报」结构与证据表述 Linter。

用途
----
检查一份审计报告的工作简报是否写清：做到了哪、发现了什么、验证了什么、
还缺什么、要谁决定，以及结论是否与证据 / 验证状态匹配。

只检查报告的表述与证据完整性，**不检查漏洞真实性**：
  - 结构：状态 / 结论、关键发现、验证、未做、待确认 五个区块是否齐全且非空；
  - 状态词：默认 formal 档只允许 Verified / Implemented, Not Verified /
    Designed Only（中文：已验证 / 已实现未验证 / 仅设计）；
    「已完成」只表示工作完成，不能代替「已验证」；
  - 证据定位：关键发现需含 path:line、path:0xoffset、Commit ID、
    Evidence ID、测试命令+结果/范围之一；
  - 语言：模糊词、绝对化断言、把推测写成事实给出 warning / info；
    代码块、行内代码、行内引用（>）、HTML 注释不参与语言检查，避免误报；
  - 凭据：扫描整份报告（含代码块、表格、HTML 注释）中的明文口令、token、
    API key / 私钥；命中即 error，且 JSON 不回显命中值；
  - 未执行项：必须显式标 not_run，不能被当成已验证。

边界
----
  - 不修改、不调用 coverage_gate.py，也不重复它的 9 字段 / CVE 纪律检查；
    Coverage Gate 查覆盖与漏洞字段，本工具查汇报结构与表达，分别记录。
  - Phase 5 最终交付由 scripts/delivery_gate.py 强制以 --strict 调用本工具；
    本工具自身不判定交付，详见 references/report-lint.md。

用法
----
    python scripts/report_lint.py --report report.md
    python scripts/report_lint.py --report report.md --format json
    python scripts/report_lint.py --report report.md --strict
    python scripts/report_lint.py --report report.md --status-profile reporting-style

退出码
------
  0  通过（无 error；--strict 下还要求无 warning）
  1  未通过（存在 error；或 --strict 下存在 warning）
  2  输入错误（文件不存在 / 不可读 / 不是 UTF-8 文本）

依赖：仅 Python 3.10+ 标准库。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

SCHEMA_VERSION = "report-lint/1.0"
TOOL_NAME = "report-lint"
TOOL_VERSION = "1.0.0"

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_INPUT = 2

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"
SEVERITY_INFO = "info"

SECTION_ORDER = ("status", "key_findings", "verification", "not_done", "pending")

SECTION_LABELS = {
    "status": "状态/结论",
    "key_findings": "关键发现",
    "verification": "验证",
    "not_done": "未做",
    "pending": "待确认",
}

BRIEF_SYNONYMS = (
    "审计工作简报", "工作简报", "审计简报", "汇报简报", "简报",
    "audit brief", "reporting brief", "audit summary brief", "brief",
)

SECTION_SYNONYMS = {
    "status": (
        "状态与结论", "状态和结论", "状态/结论", "状态结论", "状态", "结论",
        "status & conclusion", "status and conclusion", "status", "conclusion",
    ),
    "key_findings": (
        "关键发现", "主要发现", "关键发现摘要", "核心发现",
        "key findings", "key findings summary", "findings",
    ),
    "verification": (
        "验证与证据", "验证结果", "验证", "verification & evidence",
        "verification and evidence", "verification results", "verification",
    ),
    "not_done": (
        "未做事项", "未做", "未完成", "未执行", "not done", "not executed",
        "remaining work",
    ),
    "pending": (
        "待确认事项", "待确认", "待定", "待决策", "open questions",
        "pending decisions", "to be confirmed", "pending",
    ),
}

# 正式档状态词（父任务要求的 3 个正式状态；中文为等价写法）
FORMAL_STATUS_PATTERNS = (
    ("Verified", r"verified"),
    ("已验证", r"已验证"),
    ("Implemented, Not Verified",
     r"implemented\s*[,，]?\s*not\s+verified|implemented\s+not\s+verified|已实现\s*[，,]?\s*未验证"),
    ("Designed Only", r"designed?\s+only|仅设计|只做设计"),
)

# 兼容档（references/reporting-style.md 的既有词汇）
REPORTING_VERIFICATION_PATTERNS = (
    ("已验证", r"已验证"),
    ("未验证", r"未验证"),
    ("失败", r"失败"),
    ("跳过", r"跳过"),
    ("未确认", r"未确认"),
)
REPORTING_WORK_PATTERNS = (
    ("部分完成", r"部分完成"),
    ("已完成", r"已完成"),
    ("未开始", r"未开始"),
    ("进行中", r"进行中"),
    ("阻塞", r"阻塞"),
    ("失败", r"失败"),
    ("跳过", r"跳过"),
    ("部分完成", r"partial(?:ly)?\s+(?:done|complete)"),
    ("已完成", r"completed|complete(?:d)?\s+work|done"),
    ("未开始", r"not\s+started"),
    ("进行中", r"in\s+progress"),
    ("阻塞", r"blocked"),
    ("失败", r"failed"),
    ("跳过", r"skipped"),
)
COMPLETED_PATTERNS = (
    ("已完成", r"已完成"),
    ("Completed", r"completed"),
    ("Done", r"done"),
    ("完成", r"完成"),
)

TABLE_SEP_RE = re.compile(r"^\|?[\s:|\-]+\|?$")
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
PLACEHOLDER_TRIM_RE = re.compile(r"[（）()\[\]【】:：;；,，.。、/|·\-\u2014_\s]+")
COMMIT_RE = re.compile(r"(?<![0-9A-Za-z])([0-9a-fA-F]{7,40})(?![0-9A-Za-z])")
EVIDENCE_RE = re.compile(r"\[E\d+\]|\bE-[A-Za-z0-9][A-Za-z0-9_-]*")
LOC_OFFSET_RE = re.compile(r"(?P<path>[^\s`'\"()\[\]<>，。；、：]+):(?P<off>0x[0-9A-Fa-f]+|\d+)(?![0-9A-Za-z_])")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
DATEISH_RE = re.compile(r"^\d{4}[-/]\d{1,2}[-/]\d{1,2}")
TESTED_RE = re.compile(r"已测试|已测|测试过|tested|test\s+run", re.IGNORECASE)
NOT_RUN_RE = re.compile(r"not[_\- ]?run|未执行|未运行", re.IGNORECASE)
UNEXEC_RE = re.compile(r"未执行|未运行|not[_\- ]?run|未做|not\s+executed", re.IGNORECASE)
RESULT_MARKER_RE = re.compile(
    r"已验证|未验证|未确认|通过|失败|成功|输出|返回|退出码|exit\s*code|结果|范围|证据|\[E\d+\]",
    re.IGNORECASE,
)
COMMAND_RE = re.compile(
    r"(?:^|[\s`（(])"
    r"(?:python[\d.]*|bash|sh|pwsh|powershell|curl|wget|grep|rg|strings|objdump|readelf|"
    r"nm|checksec|binwalk|qemu-system[\w\-]*|docker|make|cmake|pytest|unittest|"
    r"scripts/[A-Za-z0-9_]+\.py|[A-Za-z0-9_]+\.py|\./[^\s`]+)"
    r"(?=$|[\s`）),，。;；])",
    re.IGNORECASE,
)
STATUSISH_RE = re.compile(
    r"完成|验证|设计|实现|进行|阻塞|失败|跳过|开始|通过|verified|implemented|designed|"
    r"done|completed|failed|blocked|progress",
    re.IGNORECASE,
)

CREDENTIAL_PLACEHOLDER_RE = re.compile(r"<(?!!--)[^<>\n]*>")
CREDENTIAL_ASSIGN_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?:password|passwd|pwd|secret|api_?key|access_key|private_key|credential|token)"
    r"\s*(?::=|[:：=])(?!=)",
    re.IGNORECASE,
)
CREDENTIAL_NL_RE = re.compile(
    r"(?:默认)?(?:口令|密码)\s*(?:[:：=]|为|是)?",
    re.IGNORECASE,
)
PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
AWS_ACCESS_KEY_RE = re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])")
GITHUB_CLASSIC_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])ghp_[A-Za-z0-9]{12,}")
GITHUB_PAT_RE = re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{12,}")
JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"
)
BEARER_RE = re.compile(r"\bAuthorization\s*[:：]\s*Bearer\b", re.IGNORECASE)
CREDENTIAL_EXPRESSION_CHAIN_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+"
)
CREDENTIAL_ALGORITHM_RE = re.compile(
    r"^(?:md5(?:-crypt)?|sha(?:1|224|256|384|512)(?:-crypt)?|"
    r"des(?:-crypt)?|ntlm|bcrypt|scrypt|argon2(?:i|d|id)?|"
    r"pbkdf2(?:-hmac-sha(?:1|256|512))?|yescrypt|crypt(?:\(3\))?)$",
    re.IGNORECASE,
)

FINDING_COLUMNS = {
    "id": ("id", "编号", "finding id", "漏洞 id", "漏洞id", "发现id", "fid"),
    "location": ("位置", "位置与证据", "定位", "location", "证据位置", "路径"),
    "type": ("类型", "type", "漏洞类型"),
    "priority": ("优先级", "priority", "等级"),
    "confidence": ("置信度", "confidence"),
    "status": ("验证状态", "验证结果", "状态", "status", "verification status"),
}
VERIFY_COLUMNS = {
    "check": ("检查", "检查项", "检查内容", "check"),
    "method": ("方法", "method", "命令", "method / command"),
    "result": ("结果", "result", "验证状态", "状态", "status"),
    "scope": ("范围与证据", "范围/证据", "证据", "范围", "scope", "scope & evidence", "evidence"),
}


def _compile_all(patterns):
    return tuple(re.compile(p, re.IGNORECASE) for p in patterns)


LANG_RULES = (
    (
        "LANG_VAGUE",
        SEVERITY_WARNING,
        _compile_all([
            "可能", "大概", "似乎", "应该是", "据说", "基本上", "一定程度上",
            "也许", "或许", "恐怕", "大约", "差不多", "不排除",
        ]),
        "模糊表述",
        "改为可验证的事实；无法确定时标为未验证 / 未确认，不要写进结论",
    ),
    (
        "LANG_ABSOLUTE",
        SEVERITY_WARNING,
        _compile_all([
            r"全部(?:完成|通过|验证|修复|覆盖)",
            r"100%\s*(?:完成|通过|验证|安全)",
            r"(?:完成|通过|验证)\D{0,3}100%",
            r"绝对(?:安全|可靠|没问题|无风险)",
            r"零风险", r"无任何(?:漏洞|风险|问题)", r"毫无(?:漏洞|风险|问题)",
            r"彻底(?:修复|解决)", r"完全(?:修复|解决|没有漏洞)", r"万无一失",
            r"百分之百", r"从未(?:出错|失败)",
        ]),
        "绝对化断言",
        "给出范围、条件与证据；不要用全部完成 / 100% / 绝对安全这类无范围断言",
    ),
    (
        "LANG_SPECULATION",
        SEVERITY_WARNING,
        _compile_all([
            "显然", "毫无疑问", "必然", r"一定(?:是|会|能|存在|有)",
            r"肯定(?:是|会|能|存在|有)", "可以断定", "已证明", "证明了",
            "不言而喻", "众所周知",
        ]),
        "把推测写成事实",
        "改为有证据支持的结论，或标为未验证 / 假设",
    ),
    (
        "LANG_OPEN_ENUMERATION",
        SEVERITY_INFO,
        _compile_all([r"(?:等等|之类|等)(?=[，。；、）)]|$)"]),
        "开放式列举",
        "补全清单或改为确定条目，避免下游无法核对",
    ),
)


def _make_issue(code, severity, message, line=0, section=None, excerpt="", suggestion=""):
    return {
        "code": code,
        "severity": severity,
        "message": message,
        "location": {
            "line": int(line),
            "section": section,
            "excerpt": re.sub(r"\s+", " ", excerpt or "").strip()[:160],
        },
        "suggestion": suggestion,
    }


def _strip_md(text):
    t = (text or "").strip()
    t = re.sub(r"^\s*(?:[-*+]\s+|\d+[.)、]\s*)", "", t)
    t = t.replace("**", "").replace("__", "")
    t = t.strip()
    t = t.strip("`*_ ")
    return t


def _norm_heading(text):
    t = _strip_md(text)
    t = re.sub(r"^[\d０-９]+[.、)）]?\s*", "", t)
    t = re.sub(r"\s+", " ", t).strip()
    t = t.strip("`*_ :：")
    return t.lower()


def _norm_cell(text):
    t = _strip_md(text).lower()
    t = re.sub(r"\s+", " ", t).strip()
    t = t.split("（")[0].split("(")[0].strip()
    return t


def _split_heading_value(text):
    parts = re.split(r"[:：]", text, maxsplit=1)
    name = parts[0].strip()
    rest = parts[1].strip() if len(parts) > 1 else ""
    return name, rest


def _heading_matches(norm, syn):
    if norm == syn:
        return True
    if norm.startswith(syn) and len(norm) > len(syn):
        return norm[len(syn)] in " \t（(：:·—-/、，,&"
    return False


def _match_section(text):
    norm = _norm_heading(text)
    if not norm:
        return None
    for key in SECTION_ORDER:
        for syn in sorted(SECTION_SYNONYMS[key], key=len, reverse=True):
            if _heading_matches(norm, syn):
                return key
    return None


def _match_brief(text):
    norm = _norm_heading(text)
    if not norm:
        return None
    for syn in BRIEF_SYNONYMS:
        if _heading_matches(norm, syn):
            return syn
    return None


def _strip_html_comments(lines):
    out = []
    in_comment = False
    for raw in lines:
        res = []
        i = 0
        while i < len(raw):
            if in_comment:
                j = raw.find("-->", i)
                if j < 0:
                    i = len(raw)
                else:
                    in_comment = False
                    i = j + 3
            else:
                j = raw.find("<!--", i)
                if j < 0:
                    res.append(raw[i:])
                    break
                res.append(raw[i:j])
                in_comment = True
                i = j + 4
        out.append("".join(res))
    return out


def _code_mask(lines):
    mask = [False] * len(lines)
    fence = None
    for idx, raw in enumerate(lines):
        m = FENCE_RE.match(raw)
        if fence is None:
            if m:
                marker = m.group(1)
                fence = (marker[0], len(marker))
                mask[idx] = True
        else:
            mask[idx] = True
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1]:
                fence = None
    return mask


def _language_lines(lines):
    commentless = _strip_html_comments(lines)
    out = []
    fence = None
    for raw in commentless:
        m = FENCE_RE.match(raw)
        if fence is not None:
            out.append("")
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1]:
                fence = None
            continue
        if m:
            marker = m.group(1)
            fence = (marker[0], len(marker))
            out.append("")
            continue
        if re.match(r"^\s{0,3}>", raw):
            out.append("")
            continue
        out.append(INLINE_CODE_RE.sub(" ", raw))
    return out


def _headings(lines, code_mask):
    out = []
    for idx, raw in enumerate(lines):
        if code_mask[idx]:
            continue
        m = re.match(r"^(#{1,6})\s+(.+?)\s*#*\s*$", raw)
        if m:
            out.append({
                "index": idx,
                "line": idx + 1,
                "level": len(m.group(1)),
                "text": m.group(2).strip(),
            })
    return out


def _split_cells(line):
    t = line.strip()
    if t.startswith("|"):
        t = t[1:]
    if t.endswith("|"):
        t = t[:-1]
    return [c.strip() for c in t.split("|")]


def _is_table_row(text):
    t = text.strip()
    return t.startswith("|") or t.count("|") >= 3


def _parse_table(content, code_mask):
    rows = []
    for ln, text in content:
        if 0 < ln <= len(code_mask) and code_mask[ln - 1]:
            if rows:
                break
            continue
        t = text.strip()
        if not t:
            if rows:
                break
            continue
        if _is_table_row(t):
            rows.append((ln, t))
        elif rows:
            break
    if len(rows) < 2:
        return None
    header = _split_cells(rows[0][1])
    has_sep = bool(TABLE_SEP_RE.match(rows[1][1].strip()))
    data = rows[2:] if has_sep else rows[1:]
    data = [(ln, _split_cells(t)) for ln, t in data if any(c.strip() for c in _split_cells(t))]
    return {
        "header": header,
        "header_line": rows[0][0],
        "data": data,
    }


def _is_placeholder(text):
    t = text.strip()
    if t.upper() in ("TBD", "TODO", "XXX"):
        return True
    if t in ("待填", "待补充", "待定"):
        return True
    if "<" in t:
        stripped = PLACEHOLDER_TRIM_RE.sub("", re.sub(r"<[^<>]*>", "", t))
        return stripped == ""
    return False


def _filter_meaningful(content):
    raw = [text for _, text in content]
    masked = _strip_html_comments(raw)
    out = []
    for (ln, _), line in zip(content, masked):
        t = line.strip()
        if not t:
            continue
        if TABLE_SEP_RE.match(t):
            continue
        if re.match(r"^[-*_]{3,}$", t):
            continue
        if _is_placeholder(t):
            continue
        out.append((ln, t))
    return out


def _section_state(content, code_mask):
    meaningful = _filter_meaningful(content)
    table = _parse_table(content, code_mask)
    if table:
        for _ln, cells in table["data"]:
            if any(c.strip() for c in cells):
                return "ok"
    for _ln, text in meaningful:
        if _is_table_row(text):
            continue
        return "ok"
    return "empty"


def _only_none(content, code_mask):
    meaningful = [(ln, t) for ln, t in _filter_meaningful(content) if not _is_table_row(t)]
    if not meaningful:
        return False
    text = " ".join(t for _, t in meaningful).strip()
    return bool(re.match(r"^(无|无发现|无关键发现|none|n/a)[。.]?$", text, re.IGNORECASE))


def _match_status(text, patterns):
    t = (text or "").strip()
    for canonical, pat in patterns:
        m = re.match(r"(?:" + pat + r")", t, re.IGNORECASE)
        if not m:
            continue
        rest = t[m.end():]
        if rest and re.match(r"[A-Za-z0-9\u4e00-\u9fff]", rest):
            continue
        return canonical, t[:m.end()]
    return None


def _status_token(text):
    m = re.search(r"[A-Za-z][A-Za-z0-9 ,_&/\-]{0,40}|[\u4e00-\u9fff]{2,12}", text)
    if not m:
        return ""
    word = m.group(0).strip()
    return word.strip(" ,_&/-")


def _classify_result_status(text, profile):
    t = _strip_md(text)
    if not t:
        return "none", ""
    m = re.match(r"not[_\- ]?run\b|未执行|未运行", t, re.IGNORECASE)
    if m:
        return "not_run", m.group(0).strip()
    patterns = FORMAL_STATUS_PATTERNS if profile == "formal" else REPORTING_VERIFICATION_PATTERNS
    hit = _match_status(t, patterns)
    if hit:
        return "allowed", hit[0]
    hit = _match_status(t, COMPLETED_PATTERNS)
    if hit:
        return "completed", hit[0]
    token = _status_token(t) or t[:40]
    return "undefined", token


def _classify_status_line(text, profile):
    t = _strip_md(text)
    if not t:
        return "none", ""
    if profile == "formal":
        hit = _match_status(t, FORMAL_STATUS_PATTERNS)
        if hit:
            return "allowed", hit[0]
        hit = _match_status(t, COMPLETED_PATTERNS)
        if hit:
            return "completed", hit[0]
    else:
        hit = _match_status(t, REPORTING_WORK_PATTERNS)
        if hit:
            return "allowed", hit[0]
        hit = _match_status(t, REPORTING_VERIFICATION_PATTERNS)
        if hit:
            return "allowed", hit[0]
        hit = _match_status(t, COMPLETED_PATTERNS)
        if hit:
            return "allowed", hit[0]
    token = _status_token(t)
    if token and STATUSISH_RE.search(token):
        return "undefined", token
    return "none", ""


def _is_verified_word(word):
    return word in ("Verified", "已验证")


def _locator_hits(text):
    hits = []
    for m in LOC_OFFSET_RE.finditer(text):
        path = m.group("path")
        if "://" in path or path.lower().startswith("http"):
            continue
        if IPV4_RE.match(path) or path.isdigit():
            continue
        if DATEISH_RE.match(path):
            continue
        hits.append("path:" + m.group(0))
    for m in COMMIT_RE.finditer(text):
        token = m.group(1)
        if not re.search(r"[a-fA-F]", token) or not re.search(r"\d", token):
            continue
        hits.append("commit:" + token)
    hits.extend("evidence:" + m.group(0) for m in EVIDENCE_RE.finditer(text))
    return hits


def _has_command(text):
    return bool(COMMAND_RE.search(text or ""))


def _has_result_marker(text):
    return bool(RESULT_MARKER_RE.search(text or ""))


def _map_columns(header, spec):
    mapping = {}
    norm = [_norm_cell(c) for c in header]
    for name, syns in spec.items():
        for idx, cell in enumerate(norm):
            if name in mapping:
                break
            for syn in syns:
                if cell == syn or _heading_matches(cell, syn):
                    mapping[name] = idx
                    break
    return mapping


def _cell(cells, mapping, name):
    idx = mapping.get(name)
    if idx is None or idx >= len(cells):
        return ""
    return cells[idx]


def _check_finding_evidence(lint, text, line, section):
    hits = _locator_hits(text)
    if hits:
        return
    if _has_command(text) and _has_result_marker(text):
        return
    if _has_command(text):
        lint.add(
            "FINDING_CMD_NO_RESULT", SEVERITY_WARNING,
            "关键发现只有测试命令，没有结果 / 范围；不能仅凭命令判定已验证",
            line, section, text, "补退出码、输出摘要或验证范围（命令 + 结果/范围）",
        )
        return
    if TESTED_RE.search(text):
        lint.add(
            "FINDING_TESTED_NO_EVIDENCE", SEVERITY_ERROR,
            "关键发现声称已测试，但没有命令、结果或范围",
            line, section, text, "补测试命令 + 结果/范围，或把状态降为未验证 / 已实现未验证",
        )
        return
    lint.add(
        "FINDING_NO_LOCATION", SEVERITY_ERROR,
        "关键发现缺少可定位证据（path:line、path:0xoffset、Commit ID、Evidence ID、"
        "测试命令+结果/范围之一）",
        line, section, text, "在位置列补源码行号 / 二进制偏移 / 证据 ID 或测试命令与结果",
    )


def _check_result_status(lint, text, line, section, role_label):
    kind, word = _classify_result_status(text, lint.profile)
    if kind == "none":
        return kind, word
    if kind == "not_run":
        return kind, word
    if kind == "allowed":
        lint.status_words.add(word)
        return kind, word
    if kind == "completed":
        lint.add(
            "COMPLETED_AS_VERIFIED", SEVERITY_ERROR,
            role_label + "的验证状态写成「" + word + "」；已完成不等于已验证，请改写为 "
            + lint.allowed_status_hint(),
            line, section, text, "把工作状态改为验证状态",
        )
        return kind, word
    lint.add(
        "STATUS_WORD_UNDEFINED", SEVERITY_ERROR,
        role_label + "出现未定义状态词「" + word + "」；" + lint.allowed_status_hint(),
        line, section, text, "改用 " + lint.allowed_status_hint(),
    )
    return kind, word


def _check_status_section(lint, info):
    meaningful = _filter_meaningful(info["content"])
    if not meaningful:
        return
    line, text = meaningful[0]
    stripped = _strip_md(text)
    stripped = re.sub(
        r"^(?:状态|结论|status|conclusion)\s*[:：]\s*", "", stripped, flags=re.IGNORECASE
    )
    if not stripped:
        lint.add(
            "STATUS_MISSING", SEVERITY_ERROR, "状态/结论区块没有状态词",
            line, "status", text, "首行写 " + lint.allowed_status_hint(),
        )
        return
    kind, word = _classify_status_line(stripped, lint.profile)
    if kind == "allowed":
        lint.status_words.add(word)
        rest = stripped[len(word):].strip(" ：:；;，,。.")
        if not rest:
            lint.add(
                "STATUS_NO_SCOPE", SEVERITY_WARNING,
                "状态行只有状态词，缺少范围与结果",
                line, "status", text, "补「：<范围与结果>」，让读者知道这个状态覆盖什么",
            )
    elif kind == "completed":
        lint.add(
            "STATUS_COMPLETED_NOT_VERIFIED", SEVERITY_ERROR,
            "状态行使用「" + word + "」；「已完成」只表示工作完成，不能代替「已验证」。"
            "验证完成写 已验证，未完成验证写 已实现未验证 / 仅设计",
            line, "status", text, "改用 " + lint.allowed_status_hint(),
        )
    elif kind == "none":
        lint.add(
            "STATUS_MISSING", SEVERITY_ERROR, "状态/结论首行未给出状态词",
            line, "status", text, "首行写 " + lint.allowed_status_hint(),
        )
    else:
        if STATUSISH_RE.search(word):
            lint.add(
                "STATUS_WORD_UNDEFINED", SEVERITY_ERROR,
                "状态行出现未定义状态词「" + word + "」；" + lint.allowed_status_hint(),
                line, "status", text, "改用 " + lint.allowed_status_hint(),
            )
        else:
            lint.add(
                "STATUS_MISSING", SEVERITY_ERROR, "状态/结论首行未给出状态词",
                line, "status", text, "首行写 " + lint.allowed_status_hint(),
            )


def _check_findings(lint, info):
    content = info["content"]
    table = _parse_table(content, lint.code_mask)
    if table is None:
        if _only_none(content, lint.code_mask):
            return
        lint.add(
            "FINDINGS_TABLE_MISSING", SEVERITY_WARNING,
            "关键发现区块没有 Markdown 表格；无法按模板核对位置与验证状态",
            info["sec"]["line"], "key_findings", "", 
            "按模板补 ID / 位置 / 类型 / 优先级 / 置信度 / 验证状态 表；无发现写「无」",
        )
        for ln, text in _filter_meaningful(content):
            if not re.match(r"^(?:[-*+]|\d+[.)、])\s+", text):
                continue
            _check_finding_evidence(lint, text, ln, "key_findings")
        return
    cmap = _map_columns(table["header"], FINDING_COLUMNS)
    missing = [name for name in ("id", "location", "status") if name not in cmap]
    if missing:
        lint.add(
            "FINDINGS_TABLE_COLUMNS", SEVERITY_WARNING,
            "关键发现表缺少列：" + "、".join(missing),
            table["header_line"], "key_findings", " | ".join(table["header"]),
            "补 ID / 位置 / 验证状态 等模板列",
        )
    data = table["data"]
    if not data:
        return
    if len(data) > 5:
        lint.add(
            "FINDINGS_TOO_MANY", SEVERITY_WARNING,
            "关键发现共 " + str(len(data)) + " 条，简报要求最多 5 条",
            data[5][0], "key_findings", "",
            "只保留最需要决策的 5 条，其余放第 4 区块",
        )
    for ln, cells in data:
        fid = _cell(cells, cmap, "id")
        loc = _cell(cells, cmap, "location")
        status_text = _cell(cells, cmap, "status")
        conf = _cell(cells, cmap, "confidence")
        if not fid.strip():
            lint.add(
                "FINDINGS_ROW_NO_ID", SEVERITY_WARNING,
                "关键发现行缺少 ID",
                ln, "key_findings", " | ".join(c for c in cells if c.strip()),
                "补 finding ID（如 F-001）",
            )
        ev = loc.strip()
        if not ev:
            skip = {cmap.get("status"), cmap.get("confidence"), cmap.get("id")}
            ev = " ".join(c for i, c in enumerate(cells) if i not in skip).strip()
        _check_finding_evidence(lint, ev, ln, "key_findings")
        if not status_text.strip():
            lint.add(
                "FINDING_STATUS_MISSING", SEVERITY_WARNING,
                "关键发现行缺少验证状态",
                ln, "key_findings", " | ".join(c for c in cells if c.strip()),
                "补验证状态列（" + lint.allowed_status_hint() + "）",
            )
            continue
        kind, word = _check_result_status(
            lint, status_text, ln, "key_findings", "关键发现的验证状态"
        )
        if kind == "allowed":
            conf_u = conf.upper()
            if "CONFIRMED" in conf_u and not _is_verified_word(word):
                lint.add(
                    "CONFIDENCE_STATUS_MISMATCH", SEVERITY_WARNING,
                    "置信度 CONFIRMED 与验证状态「" + word + "」不一致；CONFIRMED 需要已验证",
                    ln, "key_findings", " | ".join(c for c in cells if c.strip()),
                    "补验证证据并改为 已验证，或把置信度降为 HYPOTHESIS",
                )
            if "HYPOTHESIS" in conf_u and _is_verified_word(word):
                lint.add(
                    "CONFIDENCE_STATUS_MISMATCH", SEVERITY_WARNING,
                    "置信度 HYPOTHESIS 却被标为已验证；假设状态不应写成已验证",
                    ln, "key_findings", " | ".join(c for c in cells if c.strip()),
                    "改为 未验证 / 已实现未验证，或补足证据升级置信度",
                )


def _check_verification(lint, info):
    content = info["content"]
    table = _parse_table(content, lint.code_mask)
    if table is None:
        lint.add(
            "VERIFICATION_TABLE_MISSING", SEVERITY_WARNING,
            "验证区块没有 Markdown 表格，无法核对方法 / 结果 / 范围与证据",
            info["sec"]["line"], "verification", "",
            "按模板补 检查 / 方法 / 结果 / 范围与证据 表",
        )
        for ln, text in _filter_meaningful(content):
            if not re.match(r"^(?:[-*+]|\d+[.)、])\s+", text):
                continue
            if TESTED_RE.search(text) and not _has_command(text):
                lint.add(
                    "VERIFY_TESTED_NO_EVIDENCE", SEVERITY_ERROR,
                    "声称已测试，但没有命令与结果 / 范围",
                    ln, "verification", text,
                    "补测试命令 + 退出码/输出 + 范围，或标 not_run",
                )
        return
    cmap = _map_columns(table["header"], VERIFY_COLUMNS)
    missing = [name for name in ("check", "method", "result", "scope") if name not in cmap]
    if missing:
        lint.add(
            "VERIFICATION_TABLE_COLUMNS", SEVERITY_WARNING,
            "验证表缺少列：" + "、".join(missing),
            table["header_line"], "verification", " | ".join(table["header"]),
            "补 检查 / 方法 / 结果 / 范围与证据 列",
        )
    for ln, cells in table["data"]:
        if not any(c.strip() for c in cells):
            continue
        check = _cell(cells, cmap, "check")
        method = _cell(cells, cmap, "method")
        result = _cell(cells, cmap, "result")
        scope = _cell(cells, cmap, "scope")
        row_excerpt = " | ".join(c for c in cells if c.strip())
        if not result.strip():
            if _has_command(method) or _has_command(scope):
                lint.add(
                    "VERIFY_CMD_NO_RESULT", SEVERITY_WARNING,
                    "验证行有测试命令，但没有结果；只有命令不能判定已验证",
                    ln, "verification", row_excerpt,
                    "补退出码 / 输出摘要与范围",
                )
            elif TESTED_RE.search(check + " " + method + " " + scope):
                lint.add(
                    "VERIFY_TESTED_NO_EVIDENCE", SEVERITY_ERROR,
                    "验证行只有「已测试」表述，没有命令与结果 / 范围",
                    ln, "verification", row_excerpt,
                    "补测试命令 + 结果/范围，或标 not_run",
                )
            else:
                lint.add(
                    "VERIFY_RESULT_MISSING", SEVERITY_WARNING,
                    "验证行缺少结果",
                    ln, "verification", row_excerpt,
                    "结果列写 " + lint.allowed_status_hint(),
                )
            continue
        kind, word = _check_result_status(
            lint, result, ln, "verification", "验证结果列的"
        )
        if kind == "allowed" and _is_verified_word(word):
            if UNEXEC_RE.search(method + " " + scope) and not NOT_RUN_RE.search(result):
                lint.add(
                    "VERIFY_UNEXECUTED_AS_VERIFIED", SEVERITY_ERROR,
                    "方法 / 范围写了未执行，结果却写已验证",
                    ln, "verification", row_excerpt,
                    "未执行项标 not_run，结果写 未验证 / 已实现未验证",
                )
            if not method.strip():
                lint.add(
                    "VERIFY_NO_METHOD", SEVERITY_WARNING,
                    "验证结果为已验证，但方法列为空",
                    ln, "verification", row_excerpt,
                    "补检查方法（命令、脚本或手工步骤）",
                )
            if not scope.strip():
                lint.add(
                    "VERIFY_NO_SCOPE", SEVERITY_WARNING,
                    "验证结果为已验证，但范围与证据列为空",
                    ln, "verification", row_excerpt,
                    "补范围（文件/函数/偏移）与证据（命令输出、日志或 Evidence ID）",
                )
            if TESTED_RE.search(method) and not _has_command(method) and not scope.strip():
                lint.add(
                    "VERIFY_TESTED_NO_EVIDENCE", SEVERITY_ERROR,
                    "只有「已测试」表述，没有测试命令与结果 / 范围",
                    ln, "verification", row_excerpt,
                    "补测试命令 + 结果/范围，或标 not_run",
                )
        elif kind == "allowed":
            if UNEXEC_RE.search(method + " " + scope) and not NOT_RUN_RE.search(row_excerpt):
                lint.add(
                    "VERIFY_UNEXECUTED_UNLABELED", SEVERITY_WARNING,
                    "未执行项未显式标 not_run；下游无法区分「未执行」与「已验证」",
                    ln, "verification", row_excerpt,
                    "在方法或范围列标 not_run，并写未执行原因与下一步",
                )


def _check_not_done(lint, info):
    meaningful = _filter_meaningful(info["content"])
    if not meaningful:
        return
    joined = " ".join(t for _, t in meaningful)
    if re.match(r"^(无|无未做事项|none|n/a)[。.]?$", joined.strip(), re.IGNORECASE):
        return
    missing = []
    for ln, text in meaningful:
        if not re.match(r"^(?:[-*+]|\d+[.)、])\s+", text):
            continue
        if NOT_RUN_RE.search(text):
            continue
        missing.append(ln)
    if missing:
        lint.add(
            "NOT_DONE_MARKER_MISSING", SEVERITY_WARNING,
            "未做区块有 " + str(len(missing)) + " 条未执行事项未显式标 not_run",
            missing[0], "not_done", "",
            "每条未执行事项标 not_run，并写原因与下一步，便于下游区分 未执行 / 已验证",
        )


def _check_language(lint):
    view = _language_lines(lint.lines)
    for idx, line in enumerate(view):
        if not line.strip():
            continue
        for code, severity, patterns, label, suggestion in LANG_RULES:
            found = []
            for pat in patterns:
                for m in pat.finditer(line):
                    word = m.group(0)
                    if word not in found:
                        found.append(word)
            if found:
                lint.add(
                    code, severity, label + "：「" + "、".join(found[:3]) + "」",
                    idx + 1, lint.section_for_line(idx + 1), line.strip(), suggestion,
                )


def _credential_scan_line(line):
    masked = CREDENTIAL_PLACEHOLDER_RE.sub(
        lambda m: "\x00" * len(m.group(0)), line
    )
    return masked.replace("<!--", "\x00" * 4).replace("-->", "\x00" * 3)


def _read_credential_value(line, pos):
    n = len(line)
    while pos < n and line[pos] in " \t":
        pos += 1
    if pos >= n or line[pos] == "\x00":
        return None, False, False
    quote = line[pos]
    if quote in "\"'`":
        i = pos + 1
        buf = []
        while i < n:
            ch = line[i]
            if ch == "\\" and i + 1 < n:
                buf.append(line[i + 1])
                i += 2
                continue
            if ch == quote:
                return "".join(buf), True, False
            buf.append(ch)
            i += 1
        return "".join(buf), True, False
    m = re.search(r"[\s\x00|,;，；。>（(【\[）)\]`]", line[pos:])
    end = pos + m.start() if m else n
    value = line[pos:end]
    rest = line[end:]
    followed_by_call = bool(re.match(r"\s*[(\[]", rest))
    return value, False, followed_by_call


def _is_redacted_credential_value(value):
    v = (value or "").strip().rstrip(".")
    if not v:
        return True
    if "\x00" in v:
        return True
    low = v.lower()
    if low in {
        "redacted", "已脱敏", "指纹", "tbd", "todo", "xxx",
        "none", "null", "nil", "undefined", "n/a",
    }:
        return True
    if CREDENTIAL_ALGORITHM_RE.fullmatch(v):
        return True
    if "…" in v or "..." in v or re.fullmatch(r"\*{3,}", v):
        return True
    if "redacted" in low or "已脱敏" in v or "指纹" in v:
        return True
    if re.fullmatch(r"(?i:sha256)\s*:[0-9a-fA-F]{0,128}(?:…|\.\.\.)?", v):
        return True
    if re.fullmatch(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})", v):
        return True
    if v.startswith("$(") or v.startswith("${") or v.startswith("{{"):
        return True
    return False


def _looks_like_expression_value(value, quoted, followed_by_call):
    if quoted:
        return False
    v = (value or "").strip()
    if not v:
        return True
    if v.startswith("$") or v.startswith("{{"):
        return True
    if "\"" in v or "'" in v:
        return True
    if followed_by_call:
        return True
    if any(ch in v for ch in "()[]{}"):
        return True
    if "::" in v or "->" in v:
        return True
    if CREDENTIAL_EXPRESSION_CHAIN_RE.fullmatch(v):
        return True
    return False


def _is_plaintext_credential_value(value, quoted, followed_by_call, natural=False):
    if value is None:
        return False
    if _is_redacted_credential_value(value):
        return False
    if _looks_like_expression_value(value, quoted, followed_by_call):
        return False
    if natural:
        v = value.strip()
        return len(v) >= 3 and v.isascii()
    if not quoted:
        v = value.strip()
        return bool(v) and v.isascii()
    return bool(value.strip())


def _has_assignment_credential(line):
    for m in CREDENTIAL_ASSIGN_RE.finditer(line):
        value, quoted, followed = _read_credential_value(line, m.end())
        if _is_plaintext_credential_value(value, quoted, followed):
            return True
    return False


def _has_natural_language_credential(line):
    for m in CREDENTIAL_NL_RE.finditer(line):
        value, quoted, followed = _read_credential_value(line, m.end())
        if _is_plaintext_credential_value(value, quoted, followed, natural=True):
            return True
    return False


def _has_bearer_credential(line):
    for m in BEARER_RE.finditer(line):
        value, quoted, followed = _read_credential_value(line, m.end())
        if _is_plaintext_credential_value(value, quoted, followed):
            return True
    return False


def _check_credentials(lint):
    for idx, raw in enumerate(lint.lines):
        if not raw.strip():
            continue
        line = _credential_scan_line(raw)
        labels = []
        if PEM_PRIVATE_KEY_RE.search(line):
            labels.append("PEM 私钥")
        if AWS_ACCESS_KEY_RE.search(line):
            labels.append("AKIA 访问密钥")
        if GITHUB_CLASSIC_TOKEN_RE.search(line) or GITHUB_PAT_RE.search(line):
            labels.append("GitHub token")
        if JWT_RE.search(line):
            labels.append("JWT")
        if _has_bearer_credential(line):
            labels.append("Bearer token")
        if _has_assignment_credential(line):
            labels.append("赋值式凭据")
        if _has_natural_language_credential(line):
            labels.append("自然语言凭据")
        if not labels:
            continue
        lint.add(
            "CREDENTIAL_PLAINTEXT", SEVERITY_ERROR,
            "检测到明文凭据（" + "、".join(labels) + "）；命中值已省略",
            idx + 1, lint.section_for_line(idx + 1), "[已省略凭据]",
            "改为指纹 + 位置索引（见 references/reporting.md 脱敏规范），"
            "完整值仅存 50-secrets.local",
        )


class _Lint:
    def __init__(self, report_path, text, profile="formal", strict=False,
                 report_sha256=None):
        self.report_path = report_path
        self.report_sha256 = report_sha256
        self.profile = profile
        self.strict = strict
        self.text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
        self.lines = self.text.split("\n")
        self.code_mask = _code_mask(self.lines)
        self.issues = []
        self.section_states = {key: "missing" for key in SECTION_ORDER}
        self.section_ranges = []
        self.status_words = set()
        self.not_run = 0
        self.brief_heading_found = False

    def add(self, code, severity, message, line=0, section=None, excerpt="", suggestion=""):
        self.issues.append(_make_issue(code, severity, message, line, section, excerpt, suggestion))

    def allowed_status_hint(self):
        if self.profile == "formal":
            return ("Verified / Implemented, Not Verified / Designed Only"
                    "（中文：已验证 / 已实现未验证 / 仅设计）")
        return "已验证 / 未验证 / 失败 / 跳过 / 未确认"

    def section_for_line(self, line):
        for key, start, end in self.section_ranges:
            if start <= line <= end:
                return key
        return None

    def result(self):
        issues = sorted(
            self.issues,
            key=lambda it: (it["location"]["line"], it["code"], it["message"]),
        )
        deduped = []
        seen = set()
        for issue in issues:
            sig = (issue["code"], issue["location"]["line"], issue["message"])
            if sig in seen:
                continue
            seen.add(sig)
            deduped.append(issue)
        counts = {sev: 0 for sev in (SEVERITY_ERROR, SEVERITY_WARNING, SEVERITY_INFO)}
        by_code = {}
        for issue in deduped:
            counts[issue["severity"]] = counts.get(issue["severity"], 0) + 1
            by_code[issue["code"]] = by_code.get(issue["code"], 0) + 1
        passed = counts[SEVERITY_ERROR] == 0 and (
            not self.strict or counts[SEVERITY_WARNING] == 0
        )
        self.not_run = sum(
            1 for idx, raw in enumerate(self.lines)
            if not self.code_mask[idx] and NOT_RUN_RE.search(raw)
        )
        summary = {
            "errors": counts[SEVERITY_ERROR],
            "warnings": counts[SEVERITY_WARNING],
            "infos": counts[SEVERITY_INFO],
            "total": len(deduped),
            "strict": bool(self.strict),
            "status_profile": self.profile,
            "brief_heading_found": bool(self.brief_heading_found),
            "sections": {key: self.section_states[key] for key in SECTION_ORDER},
            "status_words": sorted(self.status_words),
            "not_run": self.not_run,
            "issues_by_code": {code: by_code[code] for code in sorted(by_code)},
        }
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "tool_version": TOOL_VERSION,
            "report": self.report_path,
            "report_sha256": self.report_sha256,
            "passed": bool(passed),
            "summary": summary,
            "issues": deduped,
        }


def _find_brief(headings):
    for h in headings:
        if _match_brief(h["text"]):
            return h
    return None


def _brief_end(lines, headings, brief):
    for h in headings:
        if h["index"] <= brief["index"]:
            continue
        if h["level"] <= brief["level"] and _match_section(h["text"]) is None:
            return h["index"]
    return len(lines)


BOLD_HEADING_RE = re.compile(
    r"^\s{0,3}(?:[-*+]\s+)?\*\*\s*([^*\n]{1,40}?)\s*\*\*\s*(?:[:：]\s*(.*))?$"
)


def _collect_sections(lines, code_mask, start, end):
    sections = []
    for idx in range(start, end):
        if code_mask[idx]:
            continue
        raw = lines[idx]
        m = re.match(r"^(#{1,6})\s+(.+?)\s*#*\s*$", raw)
        if m:
            text = m.group(2).strip()
            name, rest = _split_heading_value(text)
            key = _match_section(name)
            if key:
                sections.append({
                    "key": key, "index": idx, "line": idx + 1,
                    "heading": raw.strip(),
                    "inline_rest": rest if key == "status" else "",
                })
            continue
        mb = BOLD_HEADING_RE.match(raw)
        if mb:
            name = mb.group(1).strip()
            rest = (mb.group(2) or "").strip()
            key = _match_section(name)
            if key:
                sections.append({
                    "key": key, "index": idx, "line": idx + 1,
                    "heading": raw.strip(),
                    "inline_rest": rest if key == "status" else "",
                })
    return sections


def _section_contents(lint, sections, block_end):
    contents = {}
    for pos, sec in enumerate(sections):
        end = sections[pos + 1]["index"] if pos + 1 < len(sections) else block_end
        content = [(idx + 1, lint.lines[idx]) for idx in range(sec["index"] + 1, end)]
        if sec["inline_rest"]:
            content.insert(0, (sec["line"], sec["inline_rest"]))
        if sec["key"] in contents:
            continue
        contents[sec["key"]] = {"sec": sec, "content": content}
    for pos, sec in enumerate(sections):
        end = sections[pos + 1]["line"] - 1 if pos + 1 < len(sections) else block_end
        lint.section_ranges.append((sec["key"], sec["line"], max(sec["line"], end)))
    return contents


def lint_report(report_path, text, profile="formal", strict=False,
                report_sha256=None):
    lint = _Lint(report_path, text, profile, strict, report_sha256)
    if not lint.text.strip():
        lint.add(
            "REPORT_EMPTY", SEVERITY_ERROR,
            "报告为空文件，缺少工作简报与全部区块",
            0, None, "", "按 assets/report-template.md 补全五个区块",
        )
        return lint.result()

    headings = _headings(lint.lines, lint.code_mask)
    brief = _find_brief(headings)
    if brief:
        lint.brief_heading_found = True
        start = brief["index"] + 1
        block_end = _brief_end(lint.lines, headings, brief)
    else:
        start = 0
        block_end = len(lint.lines)
        lint.add(
            "BRIEF_HEADING_MISSING", SEVERITY_WARNING,
            "未找到「审计工作简报」标题；已按整篇文档检测五个区块",
            0, None, "", "按模板补「## 0. 审计工作简报」",
        )

    sections = _collect_sections(lint.lines, lint.code_mask, start, block_end)
    contents = _section_contents(lint, sections, block_end)

    for key in SECTION_ORDER:
        occurrences = [s for s in sections if s["key"] == key]
        label = SECTION_LABELS[key]
        if not occurrences:
            lint.add(
                "SECTION_MISSING", SEVERITY_ERROR,
                "缺少「" + label + "」区块", 0, key, "",
                "按 assets/report-template.md 补「" + label + "」标题与内容",
            )
            continue
        if len(occurrences) > 1:
            lint.add(
                "SECTION_DUPLICATE", SEVERITY_WARNING,
                "「" + label + "」区块出现了 " + str(len(occurrences)) + " 次",
                occurrences[1]["line"], key, "",
                "只保留一个「" + label + "」区块",
            )
        content = contents[key]["content"]
        if _section_state(content, lint.code_mask) == "empty":
            lint.section_states[key] = "empty"
            lint.add(
                "SECTION_EMPTY", SEVERITY_ERROR,
                "「" + label + "」区块为空；无内容应写「无」并说明原因",
                occurrences[0]["line"], key, "",
                "补内容，或写「无」并给出原因",
            )
        else:
            lint.section_states[key] = "ok"

    seen_order = []
    max_order = -1
    for sec in sections:
        order = SECTION_ORDER.index(sec["key"])
        if order < max_order:
            lint.add(
                "SECTION_ORDER", SEVERITY_WARNING,
                "「" + SECTION_LABELS[sec["key"]] + "」区块顺序与模板不一致",
                sec["line"], sec["key"], "",
                "按 状态 / 关键发现 / 验证 / 未做 / 待确认 顺序排列",
            )
        if sec["key"] not in seen_order:
            seen_order.append(sec["key"])
        max_order = max(max_order, order)

    if lint.section_states["status"] == "ok":
        _check_status_section(lint, contents["status"])
    if lint.section_states["key_findings"] == "ok":
        _check_findings(lint, contents["key_findings"])
    if lint.section_states["verification"] == "ok":
        _check_verification(lint, contents["verification"])
    if lint.section_states["not_done"] == "ok":
        _check_not_done(lint, contents["not_done"])

    _check_language(lint)
    _check_credentials(lint)
    return lint.result()


def _input_error_result(report_path, code, message, profile, strict):
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "report": report_path,
        "report_sha256": None,
        "passed": False,
        "summary": {
            "errors": 1,
            "warnings": 0,
            "infos": 0,
            "total": 1,
            "strict": bool(strict),
            "status_profile": profile,
            "brief_heading_found": False,
            "sections": {key: "missing" for key in SECTION_ORDER},
            "status_words": [],
            "not_run": 0,
            "issues_by_code": {code: 1},
        },
        "issues": [_make_issue(
            code, SEVERITY_ERROR, message, 0, None, "",
            "检查 --report 路径是否为存在的 UTF-8 文本报告",
        )],
    }


def _read_report(report_path):
    if not os.path.isfile(report_path):
        return None, None, ("REPORT_NOT_FOUND", "报告文件不存在: " + report_path)
    try:
        with open(report_path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        return None, None, ("REPORT_READ_ERROR", "读取报告失败: " + str(exc))
    digest = hashlib.sha256(raw).hexdigest()
    try:
        return raw.decode("utf-8"), digest, None
    except UnicodeDecodeError as exc:
        return None, digest, ("REPORT_READ_ERROR", "报告不是有效的 UTF-8 文本: " + str(exc))


def render_text(result):
    summary = result["summary"]
    lines = []
    lines.append(TOOL_NAME + " " + result["schema_version"])
    lines.append("report: " + str(result["report"]))
    lines.append(
        "profile: " + summary["status_profile"]
        + " | strict: " + ("yes" if summary["strict"] else "no")
        + " | brief_heading: " + ("found" if summary["brief_heading_found"] else "missing")
    )
    if result["issues"]:
        lines.append("")
    for issue in result["issues"]:
        loc = issue["location"]
        section = (" [" + loc["section"] + "]") if loc["section"] else ""
        lines.append("[{0}] {1} line {2}{3}: {4}".format(
            issue["severity"].upper(), issue["code"], loc["line"], section, issue["message"]))
        if issue["suggestion"]:
            lines.append("        fix: " + issue["suggestion"])
    lines.append("")
    lines.append("sections: " + " ".join(
        key + "=" + summary["sections"][key] for key in SECTION_ORDER))
    lines.append("issues: errors={0} warnings={1} infos={2} not_run={3}".format(
        summary["errors"], summary["warnings"], summary["infos"], summary["not_run"]))
    lines.append("RESULT: " + ("PASS" if result["passed"] else "FAIL")
                 + (" (strict)" if summary["strict"] else ""))
    return "\n".join(lines)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="report_lint.py",
        description="审计报告工作简报结构与证据表述 Linter（不检查漏洞真实性）。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "边界：只查汇报结构与表述，不替代 scripts/coverage_gate.py；"
            "Phase 5 最终交付由 scripts/delivery_gate.py 强制以 --strict 调用。\n"
            "退出码：0 通过 / 1 未通过 / 2 输入错误。"
        ),
    )
    parser.add_argument(
        "--report", required=True, metavar="PATH",
        help="要检查的报告路径（UTF-8 文本）",
    )
    parser.add_argument(
        "--format", choices=("text", "json"), default="text", metavar="FORMAT",
        help="输出格式：text（默认）或 json",
    )
    parser.add_argument(
        "--strict", action="store_true",
        help="严格模式：warning 也按失败处理",
    )
    parser.add_argument(
        "--status-profile", choices=("formal", "reporting-style"), default="formal",
        metavar="PROFILE",
        help="状态词档：formal（默认，3 个正式状态词）或 reporting-style（兼容既有 10 词表）",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    text, report_sha256, error = _read_report(args.report)
    if error:
        code, message = error
        if args.format == "json":
            result = _input_error_result(
                args.report, code, message, args.status_profile, args.strict)
            result["report_sha256"] = report_sha256
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print("[error] " + message, file=sys.stderr)
        return EXIT_INPUT
    result = lint_report(args.report, text, args.status_profile, args.strict,
                         report_sha256=report_sha256)
    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(render_text(result))
    return EXIT_OK if result["passed"] else EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
