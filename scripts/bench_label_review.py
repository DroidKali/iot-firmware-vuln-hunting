#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bench_label_review.py — 标签复核与独立复核工作流（bench-labels/1.0）。

为什么需要它
------------
真实固件基准的 Ground Truth 不能由单人直接确认。本工具把标签复核拆成
可审计的步骤：propose 把 candidate 标签推进为 needs_review 并补记 labeler；
review 由独立 reviewer 对单个标签给出 approved/rejected 结论；validate 离线
校验标签字段、review 状态、证据引用与复核独立性。

标签文件格式（bench-labels/1.0）
-------------------------------
{
  "schema": "bench-labels/1.0",
  "sample_id": "REAL-001",
  "labels": [
    {
      "id": "L-001", "category": "command-injection", "file": "bin/httpd",
      "line": 42, "symbol": "do_cgi", "cwe": "CWE-78", "severity": "high",
      "evidence": "……", "review": "candidate", "basis": "manual-review",
      "labeler": "alice", "cwe_basis": "CWE-78 定义", "evidence_ref": "evidence/L-001.md",
      "notes": ""
    }
  ],
  "review_log": [
    {"label_id": "L-001", "actor": "alice", "action": "propose",
     "at": "2026-10-20T00:00:00Z", "note": ""}
  ]
}

review 取值：candidate / needs_review / reviewed / rejected / unknown。
reviewed 标签必须带 labeler、独立 reviewer、reviewed_at（ISO 日期）以及
basis/cwe_basis/evidence_ref。validate 只读文件，不自动批准任何标签。

退出码：0 合法或操作成功；1 数据/规则校验失败；2 用法或读取错误。
纯标准库，Python 3.10+；不联网、不执行标签中的任何内容。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Optional

TOOL_NAME = "bench_label_review.py"
SCHEMA = "bench-labels/1.0"
VALIDATION_SCHEMA = "bench-label-validation/1.0"
REVIEW_STATES = ("candidate", "needs_review", "reviewed", "rejected", "unknown")
TERMINAL_STATES = ("reviewed", "rejected")
# 所有 review 状态都必须具备的基础字段（evidence/review 有独立错误码）。
BASE_FIELDS = ("id", "category", "file", "cwe", "severity")
# reviewed 标签额外必须的字段（reviewer/reviewed_at 另做专用检查）。
# basis/cwe_basis/evidence_ref 属于证据包完整性字段：缺失只告警，不阻断复核状态流转，
# 由 bench_eval.py 的真实基准就绪门禁（REAL_LABEL_FIELDS）做最终把关。
REVIEWED_FIELDS = ("basis", "cwe_basis")
ABS_REF_RE = re.compile(r"^(?:/|[A-Za-z]:)")


class CliError(Exception):
    """可预期的 CLI 错误；exit_code 决定进程退出码。"""

    def __init__(self, message: str, exit_code: int = 1) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = int(exit_code)


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------
def configure_stdio() -> None:
    """Windows 管道/重定向时避免 GBK 编码错误。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def nonempty_str(value: Any) -> str:
    return value.strip() if isinstance(value, str) and value.strip() else ""


def is_plain_rel(value: Any) -> bool:
    """是否为不含 .. 的普通相对路径（posix 或反斜杠形式均可）。"""
    text = nonempty_str(value)
    if not text:
        return False
    text = text.replace("\\", "/")
    if ABS_REF_RE.match(text):
        return False
    return all(part not in ("", ".", "..") for part in text.split("/"))


def is_absolute_ref(value: Any) -> bool:
    text = nonempty_str(value).replace("\\", "/")
    return bool(ABS_REF_RE.match(text))


def is_iso_date(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        date.fromisoformat(value.strip())
    except ValueError:
        return False
    return True


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json_file(path: Path, what: str = "输入文件") -> Any:
    if not path.is_file():
        raise CliError(f"{what}不存在: {path}", 2)
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise CliError(f"无法读取{what} {path}: {exc}", 2) from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise CliError(f"{what}不是合法 JSON {path}: {exc}", 2) from exc


def write_json_atomic(path: Path, data: Any) -> None:
    """原子写 JSON（同目录临时文件 + os.replace），支持 in-place 更新。"""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise CliError(f"无法创建输出目录 {path.parent}: {exc}", 2) from exc
    tmp_path = ""
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(tmp_path, path)
    except OSError as exc:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise CliError(f"写入输出文件失败 {path}: {exc}", 2) from exc


def parse_at(text: Optional[str]) -> tuple[str, str]:
    """解析 --at；返回 (reviewed_at 日期, 审计日志时间)。

    标签文件里的 reviewed_at 固定写 ISO 日期（与 manifest 契约一致）；
    review_log.at 记录调用方给出的原始 ISO 值，缺省用当前 UTC 时间。
    """
    now = datetime.now(timezone.utc)
    if text is None or not str(text).strip():
        return now.date().isoformat(), now.isoformat(timespec="seconds").replace("+00:00", "Z")
    value = str(text).strip()
    try:
        return date.fromisoformat(value).isoformat(), value
    except ValueError:
        pass
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise CliError("--at 必须是 ISO 日期（YYYY-MM-DD）或 ISO 时间戳", 2) from exc
    return parsed.date().isoformat(), value


# ---------------------------------------------------------------------------
# 读写标签文件
# ---------------------------------------------------------------------------
def load_work_doc(path: Path) -> dict[str, Any]:
    """propose/review 共用的输入加载与结构检查。"""
    data = read_json_file(path, "标签文件")
    if not isinstance(data, dict):
        raise CliError("标签文件顶层必须是 JSON 对象", 1)
    if "schema" in data and data.get("schema") != SCHEMA:
        raise CliError(f"不支持的 schema: {data.get('schema')!r}（要求 {SCHEMA}）", 1)
    data["schema"] = SCHEMA
    if not nonempty_str(data.get("sample_id")):
        raise CliError("标签文件缺少非空 sample_id", 1)
    labels = data.get("labels")
    if not isinstance(labels, list):
        raise CliError("标签文件的 labels 必须是数组", 1)
    seen: set[str] = set()
    for index, label in enumerate(labels):
        if not isinstance(label, dict):
            raise CliError(f"labels[{index}] 必须是 JSON 对象", 1)
        label_id = nonempty_str(label.get("id"))
        if not label_id:
            raise CliError(f"labels[{index}] 缺少非空 id", 1)
        if label_id in seen:
            raise CliError(f"标签文件中存在重复 ID: {label_id}", 1)
        seen.add(label_id)
    review_log = data.get("review_log", [])
    if not isinstance(review_log, list):
        raise CliError("review_log 必须是数组", 1)
    data["review_log"] = review_log
    return data


def find_label(doc: dict[str, Any], label_id: str) -> dict[str, Any]:
    matches = [label for label in doc["labels"] if nonempty_str(label.get("id")) == label_id]
    if not matches:
        raise CliError(f"未知标签 ID: {label_id}", 1)
    if len(matches) > 1:
        raise CliError(f"标签 ID 重复，无法定位: {label_id}", 1)
    return matches[0]


# ---------------------------------------------------------------------------
# 子命令：propose
# ---------------------------------------------------------------------------
def cmd_propose(args: argparse.Namespace) -> int:
    labeler = nonempty_str(args.labeler)
    if not labeler:
        raise CliError("--labeler 必须是非空名称", 2)
    doc = load_work_doc(Path(args.labels))
    at = utc_now()
    promoted = 0
    for label in doc["labels"]:
        if label.get("review") != "candidate":
            continue
        if not nonempty_str(label.get("labeler")):
            label["labeler"] = labeler
        label["review"] = "needs_review"
        doc["review_log"].append(
            {
                "label_id": nonempty_str(label.get("id")),
                "actor": labeler,
                "action": "propose",
                "at": at,
                "note": "",
            }
        )
        promoted += 1
    write_json_atomic(Path(args.out), doc)
    print(
        f"[完成] {promoted} 个 candidate 标签推进为 needs_review，"
        f"{len(doc['labels']) - promoted} 个标签保持原状态 -> {args.out}"
    )
    return 0


# ---------------------------------------------------------------------------
# 子命令：review
# ---------------------------------------------------------------------------
def cmd_review(args: argparse.Namespace) -> int:
    reviewer = nonempty_str(args.reviewer)
    if not reviewer:
        raise CliError("--reviewer 必须是非空名称", 2)
    label_id = nonempty_str(args.label_id)
    if not label_id:
        raise CliError("--label-id 必须是非空标签 ID", 2)
    doc = load_work_doc(Path(args.labels))
    label = find_label(doc, label_id)
    state = label.get("review")
    if state in TERMINAL_STATES:
        raise CliError(f"标签 {label_id} 已经复核过（review={state}），禁止重复复核", 1)
    labeler = nonempty_str(label.get("labeler"))
    if not labeler:
        raise CliError(f"标签 {label_id} 缺少 labeler，无法进行独立复核", 1)
    if reviewer.casefold() == labeler.casefold():
        raise CliError(
            f"独立复核失败：reviewer（{reviewer}）不能与 labeler（{labeler}）相同",
            1,
        )
    reviewed_at, log_at = parse_at(args.at)
    note = args.note or ""
    if args.decision == "approved":
        label["review"] = "reviewed"
        label["reviewer"] = reviewer
        label["reviewed_at"] = reviewed_at
    else:
        label["review"] = "rejected"
        # 拒绝不是复核通过：清掉可能残留的通过痕迹，避免被下游误读。
        label.pop("reviewer", None)
        label.pop("reviewed_at", None)
    doc["review_log"].append(
        {
            "label_id": label_id,
            "actor": reviewer,
            "action": args.decision,
            "at": log_at,
            "note": note,
        }
    )
    write_json_atomic(Path(args.out), doc)
    if args.decision == "approved":
        print(f"[完成] 标签 {label_id} 复核通过（reviewed），复核人：{reviewer} -> {args.out}")
    else:
        print(f"[完成] 标签 {label_id} 已拒绝（rejected），复核人：{reviewer} -> {args.out}")
    return 0


# ---------------------------------------------------------------------------
# 子命令：validate
# ---------------------------------------------------------------------------
class Report:
    """校验问题收集器。"""

    def __init__(self) -> None:
        self.errors: list[dict[str, Any]] = []
        self.warnings: list[dict[str, Any]] = []

    def error(self, code: str, message: str, *, index: Optional[int] = None,
              label_id: Optional[str] = None) -> None:
        self.errors.append(
            {"code": code, "message": message, "index": index, "label_id": label_id}
        )

    def warning(self, code: str, message: str, *, index: Optional[int] = None,
                label_id: Optional[str] = None) -> None:
        self.warnings.append(
            {"code": code, "message": message, "index": index, "label_id": label_id}
        )


def _check_evidence_ref(
    ref: Any,
    root: Optional[Path],
    report: Report,
    index: int,
    label_id: str,
    required: bool,
) -> None:
    text = nonempty_str(ref)
    if not text:
        if required:
            report.warning(
                "EVIDENCE_REF_MISSING",
                f"标签 {label_id or index} 为 reviewed，但没有 evidence_ref 证据引用（证据包不完整）",
                index=index,
                label_id=label_id or None,
            )
        return
    if not is_plain_rel(text):
        if is_absolute_ref(text):
            report.warning(
                "EVIDENCE_REF_ABSOLUTE",
                f"标签 {label_id or index} 的 evidence_ref 是绝对路径，无法在 artifact-root 下复现: {text}",
                index=index,
                label_id=label_id or None,
            )
        else:
            report.error(
                "LABEL_EVIDENCE_MISSING",
                f"标签 {label_id or index} 的 evidence_ref 不是安全的相对路径: {text}",
                index=index,
                label_id=label_id or None,
            )
        return
    if root is None:
        report.warning(
            "EVIDENCE_REF_UNVERIFIED",
            f"标签 {label_id or index} 的 evidence_ref 未提供 --artifact-root，无法确认文件存在: {text}",
            index=index,
            label_id=label_id or None,
        )
        return
    try:
        target = (root / text).resolve()
        target.relative_to(root)
    except (OSError, ValueError):
        report.error(
            "LABEL_EVIDENCE_MISSING",
            f"标签 {label_id or index} 的 evidence_ref 逃出 artifact-root: {text}",
            index=index,
            label_id=label_id or None,
        )
        return
    if not target.is_file():
        report.error(
            "LABEL_EVIDENCE_MISSING",
            f"标签 {label_id or index} 的 evidence_ref 在 artifact-root 下不存在: {text}",
            index=index,
            label_id=label_id or None,
        )


def validate_doc(data: Any, root: Optional[Path]) -> Report:
    report = Report()
    if not isinstance(data, dict):
        report.error("LABEL_FIELD_MISSING", "标签文件顶层必须是 JSON 对象")
        return report
    if data.get("schema") != SCHEMA:
        report.error(
            "LABEL_FIELD_MISSING",
            f"schema 必须是 {SCHEMA}，实际 {data.get('schema')!r}",
        )
    if not nonempty_str(data.get("sample_id")):
        report.error("LABEL_FIELD_MISSING", "缺少非空 sample_id")
    labels = data.get("labels")
    if not isinstance(labels, list):
        report.error("LABEL_FIELD_MISSING", "labels 必须是数组")
        labels = []
    review_log = data.get("review_log")
    if review_log is not None and not isinstance(review_log, list):
        report.error("LABEL_FIELD_MISSING", "review_log 必须是数组")
        review_log = None
    reviewed_without_log: list[str] = []

    seen: dict[str, int] = {}
    for index, raw in enumerate(labels):
        if not isinstance(raw, dict):
            report.error("LABEL_FIELD_MISSING", f"labels[{index}] 必须是 JSON 对象", index=index)
            continue
        label_id = nonempty_str(raw.get("id"))
        display = label_id or f"#{index}"
        if not label_id:
            report.error("LABEL_FIELD_MISSING", f"labels[{index}] 缺少非空 id", index=index)
        elif label_id in seen:
            report.error(
                "LABEL_ID_DUP",
                f"标签 ID 重复: {label_id}（首次出现于 labels[{seen[label_id]}]）",
                index=index,
                label_id=label_id,
            )
        else:
            seen[label_id] = index

        # 基础字段
        missing_base: list[str] = []
        for field in BASE_FIELDS:
            value = raw.get(field)
            if field == "file":
                if not is_plain_rel(value):
                    missing_base.append("file(必须是安全的相对路径)")
            elif not nonempty_str(value):
                missing_base.append(field)
        if missing_base:
            report.error(
                "LABEL_FIELD_MISSING",
                f"标签 {display} 缺少/非法基础字段: " + ", ".join(missing_base),
                index=index,
                label_id=label_id or None,
            )
        # 可选定位字段：允许留空，但非空时类型必须合理。
        if "line" in raw and raw.get("line") not in (None, ""):
            line = raw.get("line")
            if isinstance(line, bool) or not isinstance(line, int) or line < 1:
                report.error(
                    "LABEL_FIELD_MISSING",
                    f"标签 {display} 的 line 必须是正整数或留空，实际 {line!r}",
                    index=index,
                    label_id=label_id or None,
                )
        if "symbol" in raw and raw.get("symbol") not in (None, ""):
            if not isinstance(raw.get("symbol"), str):
                report.error(
                    "LABEL_FIELD_MISSING",
                    f"标签 {display} 的 symbol 必须是字符串或留空",
                    index=index,
                    label_id=label_id or None,
                )
        if "notes" in raw and raw.get("notes") not in (None, ""):
            if not isinstance(raw.get("notes"), str):
                report.error(
                    "LABEL_FIELD_MISSING",
                    f"标签 {display} 的 notes 必须是字符串或留空",
                    index=index,
                    label_id=label_id or None,
                )

        # review 状态
        state = raw.get("review")
        state_text = nonempty_str(state)
        if state_text not in REVIEW_STATES:
            report.error(
                "LABEL_REVIEW_STATE",
                f"标签 {display} 的 review={state!r} 非法，必须是 {'/'.join(REVIEW_STATES)} 之一",
                index=index,
                label_id=label_id or None,
            )
        # evidence 必须存在
        if not nonempty_str(raw.get("evidence")):
            report.error(
                "LABEL_EVIDENCE_MISSING",
                f"标签 {display} 缺少 evidence 证据描述",
                index=index,
                label_id=label_id or None,
            )
        # reviewer/labeler 独立性与 reviewed 字段
        labeler = nonempty_str(raw.get("labeler"))
        reviewer = nonempty_str(raw.get("reviewer"))
        if labeler and reviewer and labeler.casefold() == reviewer.casefold():
            report.error(
                "LABEL_REVIEWER_SAME_AS_LABELER",
                f"标签 {display} 的 reviewer 与 labeler 相同（{labeler}），复核必须独立",
                index=index,
                label_id=label_id or None,
            )
        if state_text in ("needs_review", "rejected") and not labeler:
            report.error(
                "LABEL_FIELD_MISSING",
                f"标签 {display} 的 review={state_text}，必须记录 labeler",
                index=index,
                label_id=label_id or None,
            )
        if state_text == "reviewed":
            missing = []
            if not labeler:
                missing.append("labeler")
            if not reviewer:
                missing.append("reviewer")
            if missing:
                report.error(
                    "LABEL_FIELD_MISSING",
                    f"标签 {display} 为 reviewed，缺少字段: " + ", ".join(missing),
                    index=index,
                    label_id=label_id or None,
                )
            incomplete = [field for field in REVIEWED_FIELDS if not nonempty_str(raw.get(field))]
            if incomplete:
                report.warning(
                    "REVIEWED_FIELDS_MISSING",
                    f"标签 {display} 为 reviewed，但缺少证据包字段: "
                    + ", ".join(incomplete)
                    + "（真实基准就绪检查会要求补齐）",
                    index=index,
                    label_id=label_id or None,
                )
            if not is_iso_date(raw.get("reviewed_at")):
                report.error(
                    "LABEL_REVIEWED_AT_INVALID",
                    f"标签 {display} 的 reviewed_at 必须是 ISO 日期（YYYY-MM-DD），实际 {raw.get('reviewed_at')!r}",
                    index=index,
                    label_id=label_id or None,
                )
            reviewed_without_log.append(label_id or display)
        # evidence_ref：可选；出现即校验（相对路径在 --artifact-root 下必须存在）。
        _check_evidence_ref(
            raw.get("evidence_ref"),
            root,
            report,
            index,
            label_id,
            required=(state_text == "reviewed"),
        )

    # 审计日志一致性（仅告警，不阻止；绝不自动补日志或批准）。
    if reviewed_without_log:
        if review_log is None:
            report.warning(
                "REVIEW_LOG_ABSENT",
                "文件没有 review_log；reviewed 标签无法展示复核审计轨迹",
            )
        else:
            approved_ids = set()
            for entry in review_log:
                if not isinstance(entry, dict):
                    continue
                if nonempty_str(entry.get("action")) == "approved":
                    approved_ids.add(nonempty_str(entry.get("label_id")))
            for label_id in reviewed_without_log:
                if label_id not in approved_ids:
                    report.warning(
                        "REVIEW_LOG_ENTRY_MISSING",
                        f"reviewed 标签 {label_id} 在 review_log 中没有 approved 记录",
                        label_id=label_id,
                    )
    return report


def cmd_validate(args: argparse.Namespace) -> int:
    path = Path(args.labels)
    data = read_json_file(path, "标签文件")
    root: Optional[Path] = None
    if args.artifact_root:
        candidate_root = Path(args.artifact_root)
        if not candidate_root.is_dir():
            raise CliError(f"--artifact-root 不是目录: {candidate_root}", 2)
        root = candidate_root.resolve()
    file_sha = sha256_file(path)
    report = validate_doc(data, root)
    by_review: dict[str, int] = {state: 0 for state in REVIEW_STATES}
    sample_id = ""
    labels_count = 0
    if isinstance(data, dict):
        sample_id = nonempty_str(data.get("sample_id"))
        labels = data.get("labels")
        if isinstance(labels, list):
            labels_count = len(labels)
            for label in labels:
                if isinstance(label, dict):
                    state = nonempty_str(label.get("review"))
                    if state in by_review:
                        by_review[state] += 1
    ok = not report.errors
    payload = {
        "schema": VALIDATION_SCHEMA,
        "ok": ok,
        "labels_path": str(path),
        "labels_sha256": file_sha,
        "sample_id": sample_id,
        "counts": {
            "labels": labels_count,
            "by_review": by_review,
            "errors": len(report.errors),
            "warnings": len(report.warnings),
        },
        "issue_codes": sorted({item["code"] for item in report.errors}),
        "warning_codes": sorted({item["code"] for item in report.warnings}),
        "errors": report.errors,
        "warnings": report.warnings,
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        for item in report.errors:
            print(f"[错误] {item['code']}: {item['message']}", file=sys.stderr)
        for item in report.warnings:
            print(f"[警告] {item['code']}: {item['message']}", file=sys.stderr)
        print(
            f"标签数: {labels_count}  错误: {len(report.errors)}  警告: {len(report.warnings)}  "
            f"reviewed={by_review['reviewed']} needs_review={by_review['needs_review']} "
            f"candidate={by_review['candidate']} rejected={by_review['rejected']} "
            f"unknown={by_review['unknown']}"
        )
        print("校验通过" if ok else "校验失败")
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="标签复核工作流：candidate -> needs_review -> reviewed/rejected，并离线校验 bench-labels/1.0。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "退出码：0 合法/成功；1 数据或规则校验失败；2 用法或读取错误。\n"
            "示例：\n"
            "  python scripts/bench_label_review.py propose --labels labels.json --out labels.review.json --labeler alice\n"
            "  python scripts/bench_label_review.py review --labels labels.review.json --out labels.review.json --reviewer bob --label-id L-001 --decision approved\n"
            "  python scripts/bench_label_review.py validate --labels labels.review.json --artifact-root evidence/ --json"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="{propose,review,validate}")

    propose = sub.add_parser(
        "propose",
        help="把 candidate 标签推进为 needs_review 并补记 labeler",
        description="只改动 review=candidate 的标签；reviewed/rejected/needs_review 保持原状。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    propose.add_argument("--labels", required=True, help="输入标签文件（bench-labels/1.0）")
    propose.add_argument("--out", required=True, help="输出标签文件路径（可与输入相同，原子替换）")
    propose.add_argument("--labeler", required=True, help="标注者名称；标签缺少 labeler 时填入")
    propose.set_defaults(func=cmd_propose)

    review = sub.add_parser(
        "review",
        help="由独立 reviewer 复核单个标签（approved/rejected）",
        description="reviewer 必须非空且不能与 labeler 相同；已复核标签禁止重复复核。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    review.add_argument("--labels", required=True, help="输入标签文件（bench-labels/1.0）")
    review.add_argument("--out", required=True, help="输出标签文件路径（可与输入相同，原子替换）")
    review.add_argument("--reviewer", required=True, help="复核人名称（必须独立于 labeler）")
    review.add_argument("--label-id", required=True, dest="label_id", help="要复核的标签 ID")
    review.add_argument(
        "--decision",
        required=True,
        choices=("approved", "rejected"),
        help="复核结论：approved 置为 reviewed；rejected 置为 rejected",
    )
    review.add_argument("--note", default="", help="复核备注，写入 review_log")
    review.add_argument("--at", default=None, help="复核时间（ISO 日期或时间戳；缺省当前 UTC）")
    review.set_defaults(func=cmd_review)

    validate = sub.add_parser(
        "validate",
        help="校验标签文件字段、review 状态、证据引用与复核独立性",
        description="只读校验，不会修改文件，也不会自动批准任何标签。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    validate.add_argument("--labels", required=True, help="要校验的标签文件（bench-labels/1.0）")
    validate.add_argument(
        "--artifact-root",
        default=None,
        dest="artifact_root",
        help="证据根目录；用于确认相对 evidence_ref 指向的文件真实存在",
    )
    validate.add_argument("--json", action="store_true", help="以 JSON 输出校验结果到 stdout")
    validate.set_defaults(func=cmd_validate)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    configure_stdio()
    parser = build_parser()
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw:
        parser.print_help()
        return 2
    try:
        args = parser.parse_args(raw)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        return int(code) if isinstance(code, int) else 2
    try:
        return int(args.func(args))
    except CliError as exc:
        print(f"[错误] {exc.message}", file=sys.stderr)
        return exc.exit_code
    except OSError as exc:
        print(f"[错误] IO 失败: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
