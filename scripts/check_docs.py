#!/usr/bin/env python3
"""文档结构与链接检查。

检查范围：
- 仓库内全部 Markdown 文档（跳过以 . 开头的目录和文件）；
- 指向仓库外的目录 symlink / junction 也报 LINK_ESCAPE（即使没有 Markdown 链接引用它）；
- 本地 Markdown 相对链接是否存在，真实路径是否仍在仓库内（symlink/junction 逃逸；
  dangling symlink 按目标不存在处理，报 LINK_MISSING）；
- 文档提到的 references/*.md 是否存在；
- 代码围栏是否成对；
- SKILL 是否保留关键不变量关键词。

不检查外部 URL 可达性（不联网）。输出 doc-check/1.0 JSON。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

SCHEMA = "doc-check/1.0"
TOOL = "check_docs"
VERSION = "1.0"

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
REF_RE = re.compile(r"references/[A-Za-z0-9._-]+\.md")
FENCE_RE = re.compile(r"^\s*```")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")

REQUIRED = (
    "architecture.md", "phase-workflow.md", "coverage-gate.md",
    "blackboard.md", "scheduler.md", "firmware-ingestion.md",
    "static-analysis.md", "dynamic-analysis.md", "evidence-contracts.md",
    "benchmark.md", "development-guide.md", "troubleshooting.md",
)

INVARIANTS = (
    "CONFIRMED", "HYPOTHESIS", "Coverage", "Evidence",
    "Scheduler", "Hint", "Phase 0", "Phase 5",
)


def _issue(code: str, path: str, message: str) -> dict:
    return {"code": code, "path": path, "message": message}


def _within(path: str, root: str) -> bool:
    """path 是否等于 root 或位于 root 之下（两者都应是规范化的绝对路径）。"""
    try:
        return os.path.commonpath((os.path.normcase(path), os.path.normcase(root))) == os.path.normcase(root)
    except ValueError:
        return False


def _docs(root: str) -> list:
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for name in filenames:
            if name.startswith(".") or not name.lower().endswith(".md"):
                continue
            rel = os.path.relpath(os.path.join(dirpath, name), root)
            out.append(rel.replace(os.sep, "/"))
    return sorted(out)


def _escaped_dirs(root: str, root_real: str) -> list:
    """返回真实路径越出仓库的目录（含指向仓库外的 symlink / junction）。"""
    out = []
    for dirpath, dirnames, _ in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        keep = []
        for name in dirnames:
            path = os.path.join(dirpath, name)
            if _within(os.path.realpath(path), root_real):
                keep.append(name)
            else:
                rel = os.path.relpath(path, root).replace(os.sep, "/")
                out.append(rel)
        dirnames[:] = keep
    return out


def _strip_target(raw: str) -> str:
    target = raw.strip()
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1].strip()
    # 去掉 title： [x](path "title")
    if " " in target and not target.startswith("#"):
        target = target.split()[0]
    if "#" in target:
        target = target.split("#", 1)[0]
    return target


def check(root: str) -> dict:
    issues = []
    checked = []
    root_abs = os.path.abspath(root)
    root_real = os.path.realpath(root_abs)
    docs = _docs(root_abs)
    for rel in _escaped_dirs(root_abs, root_real):
        issues.append(_issue("LINK_ESCAPE", rel, "目录真实路径越出仓库: " + rel))
    if "README.md" not in docs:
        issues.append(_issue("DOC_MISSING", "README.md", "README.md 不存在"))
    if "SKILL.md" not in docs:
        issues.append(_issue("DOC_MISSING", "SKILL.md", "SKILL.md 不存在"))
    for name in REQUIRED:
        rel = "references/" + name
        if not os.path.isfile(os.path.join(root_abs, rel)):
            issues.append(_issue("REF_MISSING", rel, "必需 Reference 不存在"))

    for name in docs:
        path = os.path.join(root_abs, name)
        if not _within(os.path.realpath(path), root_real):
            issues.append(_issue("LINK_ESCAPE", name, "文档真实路径越出仓库: " + name))
            continue
        try:
            text = open(path, encoding="utf-8").read()
        except OSError as exc:
            issues.append(_issue("READ_ERROR", name, str(exc)))
            continue
        checked.append(name)

        fences = [ln for ln in text.splitlines() if FENCE_RE.match(ln)]
        if len(fences) % 2:
            issues.append(_issue("FENCE_UNBALANCED", name, "代码围栏数量为奇数"))

        for ref in REF_RE.findall(text):
            if not os.path.isfile(os.path.join(root_abs, ref)):
                issues.append(_issue("REF_MISSING", name, "引用不存在的文件: " + ref))

        for raw in LINK_RE.findall(text):
            target = _strip_target(raw)
            if not target or target.startswith("#"):
                continue
            if SCHEME_RE.match(target) or target.startswith("//"):
                continue
            target = target.replace("/", os.sep)
            if os.path.isabs(target):
                issues.append(_issue("LINK_ABSOLUTE", name, "链接不得用绝对路径: " + raw))
                continue
            base = os.path.dirname(name)
            # 不能先 normpath：POSIX 上 `symlink/..` 会先解析 symlink，再向上一级；
            # 词法折叠 `..` 会把越界目标错当成仓库内路径（A-05）。
            joined = os.path.join(root_abs, base, target)
            if not os.path.exists(joined):
                issues.append(_issue("LINK_MISSING", name, "链接目标不存在: " + raw))
                continue
            if not _within(os.path.realpath(joined), root_real):
                issues.append(_issue("LINK_ESCAPE", name, "链接真实路径越出仓库: " + raw))

    skill = os.path.join(root_abs, "SKILL.md")
    if os.path.isfile(skill):
        text = open(skill, encoding="utf-8").read()
        for word in INVARIANTS:
            if word not in text:
                issues.append(_issue("INVARIANT_MISSING", "SKILL.md", "缺少关键不变量: " + word))

    return {
        "schema": SCHEMA,
        "tool": TOOL,
        "tool_version": VERSION,
        "root": root_abs,
        "ok": not issues,
        "files_checked": checked,
        "required_refs": list(REQUIRED),
        "counts": {"files": len(checked), "issues": len(issues)},
        "issues": issues,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="检查仓库 Markdown 的链接、路径边界、引用与围栏")
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        print("[check_docs] root 不存在: " + root, file=sys.stderr)
        return 2
    result = check(root)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8", newline="\n") as f:
            json.dump(result, f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
    if not args.quiet:
        status = "PASS" if result["ok"] else "FAIL"
        print("[check_docs] %s files=%d issues=%d" % (status, result["counts"]["files"], result["counts"]["issues"]))
        for item in result["issues"]:
            print("  [%s] %s: %s" % (item["code"], item["path"], item["message"]))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
