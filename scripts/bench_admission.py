#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""真实固件基准 Admission 层（计划 §6 / §12 M2）。

对 Ingest 生成的 staging 样本执行 A–F 六道门禁，输出可审计的 bench-admission/1.0：

A Source integrity      provenance 来源/commit/path、original hash/size、inventory 与磁盘一致
B License & acquisition license/authorization/usage_restrictions/distribution 齐全
C Firmware identity     vendor/model/hardware/firmware_version/filesystem/arch/endianness
D Unpack & inventory    unpack 工具/结果/rootfs/key_files
E Ground truth          标签字段/证据/独立复核；负样本 negative_evidence
F Split isolation       partition 与 kind 匹配

本工具只读样本目录，不联网、不执行、不解包；输出由调用方指定 --out。
退出码：0 admitted；1 blocked / not_evaluable；2 用法或读取错误；3 staging（证据未完成）。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Sequence

TOOL_NAME = "bench_admission.py"
TOOL_VERSION = "1.0.0"

SCHEMA_SAMPLE = "bench-sample/1.0"
SCHEMA_PROVENANCE = "bench-provenance/1.0"
SCHEMA_INVENTORY = "bench-inventory/1.0"
SCHEMA_LABELS = "bench-labels/1.0"
SCHEMA_ADMISSION = "bench-admission/1.0"

EXIT_ADMITTED = 0
EXIT_NOT_ADMITTED = 1
EXIT_USAGE = 2
EXIT_STAGING = 3

ARCHES = ("mips", "arm", "x86_64")
REAL_ENDIANNESS = ("little", "big")
KINDS = ("vuln", "safe", "hard-negative")
NEGATIVE_KINDS = ("safe", "hard-negative")
PARTITIONS = ("real-dev", "real-holdout", "real-negative")
SPLIT_OF_PARTITION = {
    "real-dev": "dev",
    "real-holdout": "holdout",
    "real-negative": "holdout",
}
REVIEW_STATES = ("candidate", "needs_review", "reviewed", "rejected", "unknown")
PLACEHOLDER_VALUES = {"", "pending", "unknown", "tbd", "none", "n/a", "na", "-"}
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SAMPLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ISO_DATE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}"
    r"(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?$"
)
HTTP_RE = re.compile(r"^https?://[^\s]+$", re.IGNORECASE)
COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
CWE_RE = re.compile(r"^CWE-\d+$", re.IGNORECASE)

IDENTITY_FIELDS = (
    "vendor",
    "model",
    "hardware",
    "firmware_version",
    "filesystem",
)
LABEL_REQUIRED_TEXT_FIELDS = (
    "id",
    "category",
    "file",
    "cwe",
    "severity",
    "evidence",
    "basis",
    "labeler",
    "cwe_basis",
    "evidence_ref",
)


class UsageError(Exception):
    """用法或读取错误 -> 退出码 2。"""


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass


def text(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, (int, float)):
        return str(value)
    return ""


def is_placeholder(value: Any) -> bool:
    return text(value).lower() in PLACEHOLDER_VALUES


def is_sha256(value: Any) -> bool:
    return bool(SHA256_RE.match(text(value)))


def is_http_url(value: Any) -> bool:
    return bool(HTTP_RE.match(text(value)))


def is_iso_date(value: Any) -> bool:
    return bool(ISO_DATE_RE.match(text(value)))


def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def real_path(path: Path) -> Path:
    try:
        return Path(os.path.realpath(str(path)))
    except OSError:
        return path


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_rel(value: Any) -> Optional[str]:
    """与 ingest 保持一致的容器内相对路径校验。"""
    raw = text(value)
    if not raw:
        return None
    normalized = raw.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("//"):
        return None
    if re.match(r"^[A-Za-z]:", normalized):
        return None
    parts: list[str] = []
    for part in normalized.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in part):
            return None
        if ":" in part:
            return None
        parts.append(part)
    if not parts:
        return None
    return "/".join(parts)


def load_json(path: Path, what: str) -> Any:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise UsageError(f"无法读取{what}: {path} ({exc})") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise UsageError(f"{what} 不是合法 JSON: {path} ({exc})") from exc


def _try_load_json(path: Path) -> tuple[Any, str]:
    """用于门禁输入：失败返回 (None, 错误描述)，由门禁给出 blocked 判定。"""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"{path.name} 读取失败: {exc}"
    try:
        return json.loads(raw), ""
    except json.JSONDecodeError as exc:
        return None, f"{path.name} 不是合法 JSON: {exc}"


# ---------------------------------------------------------------------------
# Gate 基础设施
# ---------------------------------------------------------------------------

_LEVEL_RANK = {"pass": 0, "pending": 1, "not_evaluable": 2, "fail": 3}


class Gate:
    def __init__(self, gate_id: str, name: str, title: str) -> None:
        self.id = gate_id
        self.name = name
        self.title = title
        self.checks: list[dict] = []
        self.codes: list[str] = []
        self._level = "pass"

    def _record(self, code: str, ok: bool, detail: str, level: str,
                count_code: bool = True) -> None:
        self.checks.append(
            {"code": code, "ok": bool(ok), "level": level if not ok else "pass",
             "detail": detail}
        )
        if ok:
            return
        if count_code and code not in self.codes:
            self.codes.append(code)
        if _LEVEL_RANK[level] > _LEVEL_RANK[self._level]:
            self._level = level

    def ok(self, code: str, detail: str = "") -> None:
        self._record(code, True, detail, "pass")

    def fail(self, code: str, detail: str = "") -> None:
        self._record(code, False, detail, "fail")

    def pending(self, code: str, detail: str = "") -> None:
        self._record(code, False, detail, "pending")

    def not_evaluable(self, code: str, detail: str = "") -> None:
        self._record(code, False, detail, "not_evaluable")

    def warn(self, code: str, detail: str = "") -> None:
        """记录一条不阻断门禁的告警检查（不会进入 codes）。"""
        self.checks.append({"code": code, "ok": False, "level": "warning", "detail": detail})

    @property
    def status(self) -> str:
        return self._level

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "title": self.title,
            "status": self.status,
            "checks": self.checks,
            "codes": list(self.codes),
        }


# ---------------------------------------------------------------------------
# 评估上下文
# ---------------------------------------------------------------------------


class Context:
    def __init__(self, sample_dir: Path, public_repo: bool, reviewer: str) -> None:
        self.sample_dir = sample_dir
        self.root = real_path(sample_dir)
        self.public_repo = public_repo
        self.reviewer = reviewer
        self.warnings: list[dict] = []
        self.sample: dict = {}
        self.sample_id = ""
        self.sample_sha256 = ""
        self.provenance: Optional[dict] = None
        self.provenance_error = ""
        self.inventory: Optional[dict] = None
        self.inventory_error = ""
        self.labels: list = []
        self.labels_error = ""
        self.labels_source = ""
        self.inventory_entries: list[dict] = []
        self.inventory_paths: set = set()
        self.declared_paths: set = set()
        self.materials_copied = False

    def warn(self, code: str, message: str) -> None:
        self.warnings.append({"code": code, "message": message})

    def resolve_in_sample(self, rel: str) -> Optional[Path]:
        normalized = safe_rel(rel)
        if normalized is None:
            return None
        candidate = self.root / Path(*normalized.split("/"))
        resolved = real_path(candidate)
        if not _is_within(resolved, self.root):
            return None
        return resolved


def load_context(sample_dir: Path, public_repo: bool, reviewer: str) -> Context:
    if not sample_dir.exists() or not sample_dir.is_dir():
        raise UsageError(f"sample-dir 不存在或不是目录: {sample_dir}")
    ctx = Context(sample_dir, public_repo, reviewer)

    sample_path = ctx.root / "sample.json"
    if not sample_path.is_file():
        raise UsageError(f"sample.json 缺失: {sample_path}")
    try:
        raw_bytes = sample_path.read_bytes()
        ctx.sample_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        sample = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UsageError(f"无法读取或解析 sample.json: {sample_path} ({exc})") from exc
    if not isinstance(sample, dict):
        raise UsageError("sample.json 顶层必须是 JSON 对象")
    ctx.sample = sample
    ctx.sample_id = text(sample.get("id"))
    if not ctx.sample_id:
        raise UsageError("sample.json 缺少非空 id")
    if not SAMPLE_ID_RE.match(ctx.sample_id):
        raise UsageError(f"sample.json id 非法: {ctx.sample_id!r}")

    ctx.provenance, ctx.provenance_error = _try_load_json(ctx.root / "provenance.json")
    if ctx.provenance is not None and not isinstance(ctx.provenance, dict):
        ctx.provenance = None
        ctx.provenance_error = "provenance.json 顶层不是对象"
    copied = False
    if isinstance(ctx.provenance, dict) and ctx.provenance.get("copy_materials") is True:
        copied = True

    inventory_path = ctx.root / "inventory" / "files.json"
    ctx.inventory, ctx.inventory_error = _try_load_json(inventory_path)
    if ctx.inventory is not None and not isinstance(ctx.inventory, dict):
        ctx.inventory = None
        ctx.inventory_error = "inventory/files.json 顶层不是对象"
    files = []
    if isinstance(ctx.inventory, dict) and isinstance(ctx.inventory.get("files"), list):
        raw_files = ctx.inventory.get("files")
    elif isinstance(ctx.sample.get("files"), list):
        raw_files = ctx.sample.get("files")
    else:
        raw_files = []
    for item in raw_files:
        if isinstance(item, dict) and safe_rel(item.get("path")):
            files.append(item)
            ctx.inventory_paths.add(safe_rel(item.get("path")))
            ctx.inventory_entries.append(item)
    for item in ctx.sample.get("files") if isinstance(ctx.sample.get("files"), list) else []:
        if isinstance(item, dict):
            normalized = safe_rel(item.get("path"))
            if normalized:
                ctx.declared_paths.add(normalized)
    # 样本锚点也属于“已声明文件”。
    normalized_anchor = safe_rel(ctx.sample.get("path"))
    if normalized_anchor:
        ctx.declared_paths.add(normalized_anchor)

    # 标签：优先 labels/labels.json；否则退回 sample.labels。
    labels_path = ctx.root / "labels" / "labels.json"
    labels_doc = None
    if labels_path.is_file():
        labels_doc, error = _try_load_json(labels_path)
        if error:
            ctx.labels_error = error
        elif not isinstance(labels_doc, dict):
            ctx.labels_error = "labels/labels.json 顶层不是对象"
        else:
            ctx.labels_source = str(labels_path)
    if labels_doc is None and not ctx.labels_error:
        sample_labels = ctx.sample.get("labels")
        if isinstance(sample_labels, list):
            ctx.labels = sample_labels
            ctx.labels_source = "sample.json:labels"
    elif isinstance(labels_doc, dict):
        if text(labels_doc.get("schema")) and text(labels_doc.get("schema")) != SCHEMA_LABELS:
            ctx.labels_error = (
                f"labels schema 不受支持: {text(labels_doc.get('schema'))!r}"
            )
        else:
            raw_labels = labels_doc.get("labels")
            if not isinstance(raw_labels, list):
                ctx.labels_error = "labels/labels.json 的 labels 字段不是数组"
            else:
                ctx.labels = raw_labels
                doc_sample_id = text(labels_doc.get("sample_id"))
                if doc_sample_id and doc_sample_id != ctx.sample_id:
                    ctx.labels_error = (
                        f"labels sample_id 不一致: {doc_sample_id!r} != {ctx.sample_id!r}"
                    )
    sample_labels = ctx.sample.get("labels")
    if (
        isinstance(sample_labels, list)
        and ctx.labels
        and sample_labels != ctx.labels
    ):
        ctx.warn("LABELS_SOURCE_MISMATCH", "labels/labels.json 与 sample.json:labels 不一致，以 labels 文件为准")

    ctx.materials_copied = copied
    if not copied:
        ctx.warn(
            "MATERIALS_NOT_COPIED",
            "provenance.copy_materials 不是 true：样本目录不含固件材料，A/D 门禁无法完成现场校验",
        )
    return ctx


# ---------------------------------------------------------------------------
# Gate A：来源完整性
# ---------------------------------------------------------------------------


def gate_a(ctx: Context) -> Gate:
    gate = Gate("A", "Source integrity", "来源完整性")
    provenance = ctx.provenance
    if provenance is None:
        gate.fail("PROVENANCE_MISSING", ctx.provenance_error or "provenance.json 缺失")
        return gate
    if text(provenance.get("schema")) != SCHEMA_PROVENANCE:
        gate.fail(
            "PROVENANCE_SCHEMA_INVALID",
            f"schema={text(provenance.get('schema'))!r}，期望 {SCHEMA_PROVENANCE}",
        )
    else:
        gate.ok("PROVENANCE_SCHEMA_OK", SCHEMA_PROVENANCE)
    if text(provenance.get("sample_id")) != ctx.sample_id:
        gate.fail(
            "PROVENANCE_SAMPLE_ID_MISMATCH",
            f"provenance.sample_id={text(provenance.get('sample_id'))!r} != {ctx.sample_id!r}",
        )
    else:
        gate.ok("PROVENANCE_SAMPLE_ID_OK", ctx.sample_id)

    source = provenance.get("source")
    if not isinstance(source, dict):
        source = {}
        gate.fail("SOURCE_BLOCK_MISSING", "provenance.source 缺失或不是对象")
    repo_url = text(source.get("repo_url"))
    if not repo_url:
        gate.fail("SOURCE_REPO_URL_MISSING", "provenance.source.repo_url 为空")
    elif not is_http_url(repo_url):
        gate.fail("SOURCE_REPO_URL_INVALID", f"不是 http(s) URL: {repo_url!r}")
    else:
        gate.ok("SOURCE_REPO_URL_OK", repo_url)
    commit = text(source.get("commit"))
    if not commit:
        gate.fail("SOURCE_COMMIT_MISSING", "provenance.source.commit 为空（Gate A 要求固定 commit）")
    elif not COMMIT_RE.match(commit):
        gate.fail("SOURCE_COMMIT_INVALID", f"commit 不是 7-64 位 hex: {commit!r}")
    else:
        gate.ok("SOURCE_COMMIT_OK", commit)
    source_path = text(source.get("path"))
    if not source_path:
        gate.fail("SOURCE_PATH_MISSING", "provenance.source.path 为空")
    elif source_path not in (".", "/") and safe_rel(source_path) is None:
        gate.fail("SOURCE_PATH_INVALID", f"来源路径非法: {source_path!r}")
    else:
        gate.ok("SOURCE_PATH_OK", source_path)

    original = provenance.get("original")
    if not isinstance(original, dict):
        gate.fail("ORIGINAL_MISSING", "provenance.original 缺失或不是对象")
    else:
        original_sha = text(original.get("sha256"))
        original_size = original.get("size")
        original_name = text(original.get("filename"))
        if not is_sha256(original_sha):
            gate.fail("ORIGINAL_SHA256_INVALID", f"original.sha256 非法: {original_sha!r}")
        else:
            gate.ok("ORIGINAL_SHA256_OK", original_sha)
        if (
            not isinstance(original_size, int)
            or isinstance(original_size, bool)
            or original_size <= 0
        ):
            gate.fail("ORIGINAL_SIZE_INVALID", f"original.size 非法: {original_size!r}")
        else:
            gate.ok("ORIGINAL_SIZE_OK", str(original_size))
        if not original_name or is_placeholder(original_name):
            gate.fail("ORIGINAL_FILENAME_MISSING", "original.filename 为空")
        else:
            gate.ok("ORIGINAL_FILENAME_OK", original_name)
        if original.get("verified") is not True:
            gate.warn(
                "ORIGINAL_NOT_VERIFIED",
                "provenance.original.verified 不是 true：原始固件未在材料中现场校验（A 门禁不阻断，由后续人工复核）",
            )

    anchor_rel = safe_rel(ctx.sample.get("path"))
    anchor_sha = text(ctx.sample.get("sha256"))
    anchor_size = ctx.sample.get("size")
    if anchor_rel is None:
        gate.fail("ANCHOR_PATH_INVALID", f"sample.path 非法: {ctx.sample.get('path')!r}")
    else:
        gate.ok("ANCHOR_PATH_OK", anchor_rel)
    if not is_sha256(anchor_sha):
        gate.fail("ANCHOR_SHA256_INVALID", f"sample.sha256 非法: {anchor_sha!r}")
    else:
        gate.ok("ANCHOR_SHA256_OK", anchor_sha)
    if (
        not isinstance(anchor_size, int)
        or isinstance(anchor_size, bool)
        or anchor_size <= 0
    ):
        gate.fail("ANCHOR_SIZE_INVALID", f"sample.size 非法: {anchor_size!r}")
    else:
        gate.ok("ANCHOR_SIZE_OK", str(anchor_size))
    if ctx.materials_copied and anchor_rel is not None:
        anchor_abs = ctx.resolve_in_sample(anchor_rel)
        if anchor_abs is None:
            gate.fail("ANCHOR_PATH_ESCAPE", f"sample.path 逃出 sample-dir: {anchor_rel!r}")
        elif not anchor_abs.is_file():
            gate.fail("ANCHOR_FILE_MISSING", f"锚点文件不存在: {anchor_rel}")
        else:
            try:
                actual_sha = sha256_file(anchor_abs)
                actual_size = anchor_abs.stat().st_size
            except OSError as exc:
                gate.fail("ANCHOR_READ_FAILED", f"锚点文件读取失败: {anchor_rel} ({exc})")
            else:
                if actual_sha != anchor_sha:
                    gate.fail(
                        "ANCHOR_HASH_MISMATCH",
                        f"锚点 hash 不符: 声明 {anchor_sha} / 实际 {actual_sha}",
                    )
                else:
                    gate.ok("ANCHOR_HASH_OK", actual_sha)
                if actual_size != anchor_size:
                    gate.fail(
                        "ANCHOR_SIZE_MISMATCH",
                        f"锚点 size 不符: 声明 {anchor_size} / 实际 {actual_size}",
                    )
                else:
                    gate.ok("ANCHOR_FILE_SIZE_OK", str(actual_size))

    # inventory 存在性与现场校验
    if not ctx.materials_copied:
        gate.not_evaluable(
            "MATERIALS_NOT_COPIED",
            "provenance.copy_materials 不是 true，无法校验 inventory 与磁盘",
        )
        if isinstance(ctx.inventory, dict) and ctx.inventory_entries:
            gate.warn("INVENTORY_PRESENT_WITHOUT_COPY", "未复制材料但 inventory 非空，仍逐项校验")
    elif not isinstance(ctx.inventory, dict):
        gate.fail("INVENTORY_MISSING", ctx.inventory_error or "inventory/files.json 缺失")
    elif not ctx.inventory_entries:
        gate.fail("INVENTORY_EMPTY", "copy_materials=true 但 inventory 为空")
    if isinstance(ctx.inventory, dict):
        files = ctx.inventory.get("files")
        if not isinstance(files, list):
            gate.fail("INVENTORY_LIST_INVALID", "inventory.files 不是数组")
        else:
            seen: set = set()
            duplicates: list = []
            for index, entry in enumerate(files):
                if not isinstance(entry, dict):
                    gate.fail("INVENTORY_ENTRY_INVALID", f"第 {index + 1} 项不是对象")
                    continue
                normalized = safe_rel(entry.get("path"))
                if normalized is None:
                    gate.fail(
                        "INVENTORY_ENTRY_INVALID",
                        f"第 {index + 1} 项 path 非法: {entry.get('path')!r}",
                    )
                    continue
                if normalized in seen:
                    duplicates.append(normalized)
                seen.add(normalized)
                sha = text(entry.get("sha256"))
                size = entry.get("size")
                if not is_sha256(sha):
                    gate.fail("INVENTORY_ENTRY_INVALID", f"{normalized} 的 sha256 非法")
                    continue
                if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                    gate.fail("INVENTORY_ENTRY_INVALID", f"{normalized} 的 size 非法")
                    continue
                if not ctx.materials_copied:
                    continue
                target = ctx.resolve_in_sample(normalized)
                if target is None:
                    gate.fail("INVENTORY_PATH_ESCAPE", f"{normalized} 逃出 sample-dir")
                    continue
                if not target.is_file():
                    gate.fail("INVENTORY_FILE_MISSING", f"{normalized} 在磁盘不存在")
                    continue
                try:
                    actual_sha = sha256_file(target)
                    actual_size = target.stat().st_size
                except OSError as exc:
                    gate.fail("INVENTORY_READ_FAILED", f"{normalized} 读取失败: {exc}")
                    continue
                if actual_sha != sha:
                    gate.fail(
                        "INVENTORY_HASH_MISMATCH",
                        f"{normalized}: 声明 {sha} / 实际 {actual_sha}",
                    )
                else:
                    gate.ok("INVENTORY_HASH_OK", normalized)
                if actual_size != size:
                    gate.fail(
                        "INVENTORY_SIZE_MISMATCH",
                        f"{normalized}: 声明 {size} / 实际 {actual_size}",
                    )
                else:
                    gate.ok("INVENTORY_SIZE_OK", normalized)
            if duplicates:
                gate.fail(
                    "INVENTORY_DUPLICATE",
                    "inventory 存在重复 path: " + ", ".join(duplicates),
                )

    # sample.files 与 inventory 一致性（不一致会破坏 bench_eval 的 files[] 契约）
    if ctx.declared_paths and ctx.inventory_paths:
        only_declared = sorted(ctx.declared_paths - ctx.inventory_paths)
        only_inventory = sorted(ctx.inventory_paths - ctx.declared_paths)
        if only_declared or only_inventory:
            gate.warn(
                "SAMPLE_FILES_INVENTORY_MISMATCH",
                "sample.files 与 inventory/files.json 路径集合不一致: "
                f"仅 sample.files={only_declared[:5]} 仅 inventory={only_inventory[:5]}",
            )
    if ctx.sample.get("schema") and text(ctx.sample.get("schema")) != SCHEMA_SAMPLE:
        gate.warn(
            "SAMPLE_SCHEMA_UNKNOWN",
            f"sample.schema={text(ctx.sample.get('schema'))!r}（ingest 期望 {SCHEMA_SAMPLE}）",
        )
    return gate


# ---------------------------------------------------------------------------
# Gate B：许可与获取
# ---------------------------------------------------------------------------


def gate_b(ctx: Context) -> Gate:
    gate = Gate("B", "License and acquisition", "许可与获取")
    sample = ctx.sample
    checks = (
        ("license", "LICENSE_MISSING", "sample.license"),
        ("authorization", "AUTHORIZATION_MISSING", "sample.authorization"),
        ("usage_restrictions", "USAGE_RESTRICTIONS_MISSING", "sample.usage_restrictions"),
    )
    for field, code, label in checks:
        value = text(sample.get(field))
        if not value or is_placeholder(value):
            gate.fail(code, f"{label} 为空或占位值")
        else:
            gate.ok(code.replace("_MISSING", "_OK"), value)
    acquired_at = text(sample.get("acquired_at"))
    if not acquired_at or is_placeholder(acquired_at):
        gate.fail("ACQUIRED_AT_MISSING", "sample.acquired_at 为空")
    elif not is_iso_date(acquired_at):
        gate.fail("ACQUIRED_AT_INVALID", f"acquired_at 不是 ISO 日期: {acquired_at!r}")
    else:
        gate.ok("ACQUIRED_AT_OK", acquired_at)

    distribution = sample.get("distribution")
    if not isinstance(distribution, dict) or not distribution:
        gate.fail("DISTRIBUTION_MISSING", "sample.distribution 缺失或不是对象")
        allowed = None
    else:
        gate.ok("DISTRIBUTION_PRESENT", "distribution 对象存在")
        allowed = distribution.get("allowed")
        if not isinstance(allowed, bool):
            gate.fail("DISTRIBUTION_ALLOWED_INVALID", f"distribution.allowed 不是布尔值: {allowed!r}")
        else:
            gate.ok("DISTRIBUTION_ALLOWED_OK", str(allowed))
        terms = text(distribution.get("terms"))
        if not terms or is_placeholder(terms):
            gate.fail("DISTRIBUTION_TERMS_MISSING", "distribution.terms 为空")
        else:
            gate.ok("DISTRIBUTION_TERMS_OK", terms)
    if allowed is False:
        if ctx.public_repo:
            gate.fail(
                "BLOCKED_BY_LICENSE",
                "public_repo 且 distribution.allowed=false：许可不允许公开仓库分发该固件",
            )
        else:
            ctx.warn(
                "LICENSE_RESTRICTED",
                "distribution.allowed=false：样本仅可留在本地受控 staging/评测环境",
            )

    provenance = ctx.provenance
    if isinstance(provenance, dict):
        for sample_field, provenance_field in (
            ("license", "license"),
            ("authorization", "authorization"),
            ("usage_restrictions", "usage_restrictions"),
            ("acquired_at", "acquired_at"),
        ):
            left = text(sample.get(sample_field))
            right = text(provenance.get(provenance_field))
            if left and right and left != right:
                ctx.warn(
                    "SAMPLE_PROVENANCE_MISMATCH",
                    f"sample.{sample_field} 与 provenance.{provenance_field} 不一致",
                )
    return gate


# ---------------------------------------------------------------------------
# Gate C：固件身份
# ---------------------------------------------------------------------------


def gate_c(ctx: Context) -> Gate:
    gate = Gate("C", "Firmware identity", "固件身份")
    sample = ctx.sample
    missing = [
        field for field in IDENTITY_FIELDS if is_placeholder(sample.get(field))
    ]
    if missing:
        gate.fail(
            "FIRMWARE_IDENTITY_MISSING",
            "缺少或为占位值的身份字段: " + ", ".join(missing),
        )
    else:
        gate.ok("FIRMWARE_IDENTITY_OK", ", ".join(IDENTITY_FIELDS))
    arch = text(sample.get("arch"))
    if arch not in ARCHES:
        gate.fail("ARCH_INVALID", f"arch={arch!r} 不在允许集合 {ARCHES}")
    else:
        gate.ok("ARCH_OK", arch)
    endianness = text(sample.get("endianness"))
    if endianness not in REAL_ENDIANNESS:
        gate.fail(
            "ENDIANNESS_INVALID",
            f"endianness={endianness!r} 不在允许集合 {REAL_ENDIANNESS}",
        )
    else:
        gate.ok("ENDIANNESS_OK", endianness)
    kind = text(sample.get("kind"))
    if kind not in KINDS:
        gate.fail("KIND_INVALID", f"kind={kind!r} 不在允许集合 {KINDS}")
    else:
        gate.ok("KIND_OK", kind)
    return gate


# ---------------------------------------------------------------------------
# Gate D：解包与清单
# ---------------------------------------------------------------------------


def gate_d(ctx: Context) -> Gate:
    gate = Gate("D", "Unpack and inventory", "解包与清单")
    unpack = ctx.sample.get("unpack")
    if not isinstance(unpack, dict) or not unpack:
        gate.fail("UNPACK_MISSING", "sample.unpack 缺失或不是对象")
        return gate
    field_codes = {
        "method": "UNPACK_METHOD_MISSING",
        "tool": "UNPACK_TOOL_MISSING",
        "tool_version": "UNPACK_TOOL_VERSION_MISSING",
        "result": "UNPACK_RESULT_MISSING",
    }
    missing = [
        field for field in field_codes if is_placeholder(unpack.get(field))
    ]
    if missing:
        gate.fail(
            "UNPACK_FIELD_MISSING",
            "unpack 缺少字段: " + ", ".join(field_codes[name] for name in missing),
        )
        return gate
    for field in ("method", "tool", "tool_version", "result"):
        gate.ok("UNPACK_" + field.upper() + "_OK", text(unpack.get(field)))

    result = text(unpack.get("result"))
    if result != "success":
        gate.not_evaluable(
            "UNPACK_RESULT_NOT_SUCCESS",
            f"unpack.result={result!r}，只有 result=success 才可评估",
        )
        return gate

    rootfs_rel = safe_rel(unpack.get("rootfs"))
    if rootfs_rel is None:
        gate.fail("UNPACK_ROOTFS_INVALID", f"unpack.rootfs 非法: {unpack.get('rootfs')!r}")
    else:
        gate.ok("UNPACK_ROOTFS_PATH_OK", rootfs_rel)
        if ctx.materials_copied:
            rootfs_abs = ctx.resolve_in_sample(rootfs_rel)
            if rootfs_abs is None:
                gate.fail("UNPACK_ROOTFS_ESCAPE", f"rootfs 逃出 sample-dir: {rootfs_rel!r}")
            elif not rootfs_abs.exists():
                gate.fail("UNPACK_ROOTFS_MISSING", f"rootfs 不存在: {rootfs_rel}")
            elif not rootfs_abs.is_dir():
                gate.fail("UNPACK_ROOTFS_NOT_DIR", f"rootfs 不是目录: {rootfs_rel}")
            else:
                gate.ok("UNPACK_ROOTFS_OK", rootfs_rel)
        else:
            gate.not_evaluable(
                "UNPACK_UNVERIFIABLE",
                "材料未复制，无法校验 rootfs 与 key_files 是否落盘",
            )

    key_files = unpack.get("key_files")
    if not isinstance(key_files, list) or not key_files:
        gate.fail("UNPACK_KEY_FILES_MISSING", "unpack.key_files 必须是非空数组")
        return gate
    declared_paths = ctx.inventory_paths | ctx.declared_paths
    anchor_rel = safe_rel(ctx.sample.get("path"))
    declared_non_anchor = any(path != anchor_rel for path in declared_paths)
    invalid_paths: list = []
    unknown_paths: list = []
    missing_paths: list = []
    for item in key_files:
        normalized = safe_rel(item)
        if normalized is None:
            invalid_paths.append(str(item))
            continue
        if declared_paths and normalized not in declared_paths:
            # 未复制材料且 files[] 只有锚点占位时，无法核对 key_files，交由 not_evaluable；
            # 若调用方已声明 files[] 条目，则不一致仍是真实阻断。
            if ctx.materials_copied or declared_non_anchor:
                unknown_paths.append(normalized)
        if not ctx.materials_copied:
            continue
        target = ctx.resolve_in_sample(normalized)
        if target is None:
            gate.fail("UNPACK_KEY_FILE_ESCAPE", f"key_file 逃出 sample-dir: {normalized}")
            continue
        if not target.is_file():
            missing_paths.append(normalized)
    if invalid_paths:
        gate.fail(
            "UNPACK_KEY_FILE_INVALID",
            "key_files 含非法相对路径: " + ", ".join(invalid_paths[:10]),
        )
    else:
        gate.ok("UNPACK_KEY_FILES_PATH_OK", f"{len(key_files)} 个路径")
    if unknown_paths:
        gate.fail(
            "UNPACK_KEY_FILE_UNKNOWN",
            "key_files 不在 files[] 声明: " + ", ".join(unknown_paths[:10]),
        )
    elif declared_paths:
        gate.ok("UNPACK_KEY_FILES_DECLARED_OK", f"{len(key_files)} 个路径均在 files[]")
    if ctx.materials_copied:
        if missing_paths:
            gate.fail(
                "UNPACK_KEY_FILE_MISSING",
                "key_files 在磁盘不存在: " + ", ".join(missing_paths[:10]),
            )
        elif not invalid_paths and not unknown_paths:
            gate.ok("UNPACK_KEY_FILES_EXIST_OK", f"{len(key_files)} 个路径均存在")
    return gate


# ---------------------------------------------------------------------------
# Gate E：Ground truth
# ---------------------------------------------------------------------------


def _check_evidence_line(ctx: Context, label: dict, file_rel: str, line_no: int,
                         evidence: str) -> Optional[str]:
    """若文件可读，返回证据不匹配的描述；无法检查返回 None。"""
    if not ctx.materials_copied:
        return None
    target = ctx.resolve_in_sample(file_rel)
    if target is None or not target.is_file():
        return None
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    if line_no > len(lines):
        return f"line={line_no} 超过文件行数 {len(lines)}"
    if evidence and evidence not in lines[line_no - 1]:
        return f"evidence 未出现在第 {line_no} 行: {evidence!r}"
    return None


def _label_problems(
    ctx: Context, label: Any, index: int, known_ids: dict
) -> tuple[list[tuple[str, str]], list[tuple[str, str]], bool]:
    """返回 (blocking, pending, is_reviewed_clean)。"""
    blocking: list[tuple[str, str]] = []
    pending: list[tuple[str, str]] = []
    if not isinstance(label, dict):
        blocking.append(("LABELS_INVALID", f"第 {index + 1} 条 label 不是对象"))
        return blocking, pending, False
    label_id = text(label.get("id"))
    if not label_id:
        pending.append(("LABEL_FIELD_MISSING", f"第 {index + 1} 条 label 缺少 id"))
    elif label_id in known_ids:
        blocking.append(
            ("LABEL_DUPLICATE", f"label id 重复: {label_id!r}（与第 {known_ids[label_id] + 1} 条重复）")
        )
    else:
        known_ids[label_id] = index
    for field in LABEL_REQUIRED_TEXT_FIELDS:
        if field == "file":
            raw = text(label.get("file"))
            normalized = safe_rel(raw)
            if normalized is None:
                pending.append(
                    ("LABEL_FILE_INVALID", f"label {label_id or index + 1} 的 file 非法: {raw!r}")
                )
            else:
                if ctx.declared_paths and normalized not in ctx.declared_paths:
                    pending.append(
                        ("LABEL_FILE_NOT_IN_FILES", f"label {label_id} 的 file 未在 files[] 声明: {normalized}")
                    )
                if ctx.materials_copied:
                    target = ctx.resolve_in_sample(normalized)
                    if target is None or not target.is_file():
                        pending.append(
                            ("LABEL_FILE_MISSING", f"label {label_id} 的 file 在磁盘不存在: {normalized}")
                        )
            continue
        value = text(label.get(field))
        if not value or is_placeholder(value):
            pending.append(
                ("LABEL_FIELD_MISSING", f"label {label_id or index + 1} 缺少字段 {field}")
            )
        elif field == "cwe" and not CWE_RE.match(value):
            pending.append(("LABEL_CWE_INVALID", f"label {label_id} 的 cwe 非法: {value!r}"))
    line_no = label.get("line")
    if not isinstance(line_no, int) or isinstance(line_no, bool) or line_no <= 0:
        pending.append(("LABEL_LINE_INVALID", f"label {label_id} 的 line 不是正整数"))
        line_ok = False
    else:
        line_ok = True
    symbol = text(label.get("symbol"))
    if not symbol or is_placeholder(symbol):
        pending.append(("LABEL_SYMBOL_MISSING", f"label {label_id} 缺少 symbol"))
    review = text(label.get("review"))
    if not review:
        pending.append(("LABEL_REVIEW_MISSING", f"label {label_id} 缺少 review 状态"))
    elif review not in REVIEW_STATES:
        pending.append(("LABEL_REVIEW_INVALID", f"label {label_id} 的 review 状态非法: {review!r}"))
    if review == "reviewed":
        reviewer = text(label.get("reviewer"))
        reviewed_at = text(label.get("reviewed_at"))
        labeler = text(label.get("labeler"))
        if not reviewer:
            pending.append(("LABEL_REVIEWER_MISSING", f"label {label_id} 缺少 reviewer"))
        if not reviewed_at:
            pending.append(("LABEL_REVIEWED_AT_MISSING", f"label {label_id} 缺少 reviewed_at"))
        elif not is_iso_date(reviewed_at):
            pending.append(("LABEL_REVIEWED_AT_INVALID", f"label {label_id} 的 reviewed_at 非法"))
        if reviewer and labeler and reviewer == labeler:
            blocking.append(
                ("LABEL_REVIEW_NOT_INDEPENDENT", f"label {label_id} 的 reviewer 与 labeler 相同: {reviewer!r}")
            )
        file_rel = safe_rel(label.get("file"))
        evidence = text(label.get("evidence"))
        if file_rel and line_ok and evidence:
            problem = _check_evidence_line(ctx, label, file_rel, line_no, evidence)
            if problem:
                pending.append(("LABEL_EVIDENCE_MISMATCH", f"label {label_id}: {problem}"))
    reviewed_clean = review == "reviewed" and not blocking and not pending
    return blocking, pending, reviewed_clean


def _negative_evidence_check(ctx: Context) -> tuple[list[tuple[str, str]], str]:
    """返回 (pending 问题, ok 描述)。"""
    sample = ctx.sample
    problems: list[tuple[str, str]] = []
    evidence = text(sample.get("negative_evidence"))
    reviewer = text(sample.get("negative_evidence_reviewer"))
    reviewed_at = text(sample.get("negative_evidence_reviewed_at"))
    if not evidence or is_placeholder(evidence):
        problems.append(("NEGATIVE_EVIDENCE_MISSING", "负样本缺少 negative_evidence"))
    if not reviewer:
        problems.append(("NEGATIVE_EVIDENCE_REVIEWER_MISSING", "负样本缺少 negative_evidence_reviewer"))
    if not reviewed_at:
        problems.append(("NEGATIVE_EVIDENCE_REVIEWED_AT_MISSING", "负样本缺少 negative_evidence_reviewed_at"))
    elif not is_iso_date(reviewed_at):
        problems.append(("NEGATIVE_EVIDENCE_REVIEWED_AT_INVALID", "negative_evidence_reviewed_at 不是 ISO 日期"))
    if not problems:
        labeler = text(sample.get("negative_evidence_labeler"))
        if labeler and reviewer and labeler == reviewer:
            problems.append(
                ("NEGATIVE_EVIDENCE_NOT_INDEPENDENT", "negative_evidence_reviewer 与 negative_evidence_labeler 相同")
            )
    return problems, f"reviewer={reviewer} reviewed_at={reviewed_at}"


def gate_e(ctx: Context) -> Gate:
    gate = Gate("E", "Ground truth", "Ground truth / 标签")
    kind = text(ctx.sample.get("kind"))
    if ctx.labels_error:
        gate.fail("LABELS_INVALID", ctx.labels_error)
        return gate
    if not isinstance(ctx.labels, list):
        gate.fail("LABELS_INVALID", "labels 不是数组")
        return gate

    if kind == "vuln":
        if not ctx.labels:
            gate.pending("VULN_LABEL_UNREVIEWED", "vuln 样本没有任何标签")
    elif kind in NEGATIVE_KINDS:
        if ctx.labels:
            ctx.warn(
                "NEGATIVE_SAMPLE_HAS_LABELS",
                f"{kind} 样本带有 {len(ctx.labels)} 条标签（允许，但负样本主证据是 negative_evidence）",
            )
        problems, detail = _negative_evidence_check(ctx)
        if problems:
            for code, message in problems:
                gate.pending(code, message)
        else:
            gate.ok("NEGATIVE_EVIDENCE_OK", detail)
    else:
        gate.pending("LABEL_KIND_UNKNOWN", f"kind={kind!r} 无法判定标签要求")

    known_ids: dict = {}
    reviewed_clean = 0
    total_labels = len(ctx.labels)
    for index, label in enumerate(ctx.labels):
        blocking, pending, is_clean = _label_problems(ctx, label, index, known_ids)
        for code, detail in blocking:
            gate.fail(code, detail)
        for code, detail in pending:
            gate.pending(code, detail)
        if is_clean:
            reviewed_clean += 1
    if total_labels:
        if kind == "vuln" and reviewed_clean == 0:
            gate.pending(
                "VULN_LABEL_UNREVIEWED",
                f"vuln 样本 {total_labels} 条标签中没有任何一条通过独立复核且字段完整",
            )
        if kind == "vuln" and reviewed_clean > 0 and not gate.codes:
            gate.ok("VULN_LABEL_REVIEWED_OK", f"{reviewed_clean}/{total_labels} 条 reviewed 标签完整")
    if total_labels and not gate.codes:
        gate.ok("LABELS_OK", f"{total_labels} 条标签校验通过")
    return gate


# ---------------------------------------------------------------------------
# Gate F：分区隔离
# ---------------------------------------------------------------------------


def gate_f(ctx: Context) -> Gate:
    gate = Gate("F", "Split isolation", "分区隔离")
    sample = ctx.sample
    partition = text(sample.get("partition"))
    kind = text(sample.get("kind"))
    if not partition:
        gate.fail("PARTITION_MISSING", "sample.partition 为空")
    elif partition not in PARTITIONS:
        gate.fail("PARTITION_INVALID", f"partition={partition!r} 不在 {PARTITIONS}")
    else:
        gate.ok("PARTITION_OK", partition)
    if not kind:
        gate.fail("KIND_MISSING", "sample.kind 为空")
    elif kind not in KINDS:
        gate.fail("KIND_INVALID", f"kind={kind!r} 不在 {KINDS}")
    else:
        gate.ok("KIND_F_OK", kind)
    if partition == "real-negative" and kind not in NEGATIVE_KINDS:
        gate.fail(
            "PARTITION_KIND_MISMATCH",
            f"real-negative 分区只允许 {NEGATIVE_KINDS}，实际 kind={kind!r}",
        )
    elif partition in PARTITIONS and kind in KINDS:
        gate.ok("PARTITION_KIND_OK", f"{partition}/{kind}")
    family = text(sample.get("family"))
    if not family or is_placeholder(family):
        gate.warn("FAMILY_MISSING", "sample.family 为空：跨样本 family 冲突需由调用方/manifest 检查")
    else:
        gate.ok("FAMILY_OK", family)
    split = text(sample.get("split"))
    expected_split = SPLIT_OF_PARTITION.get(partition, "")
    if split and expected_split and split != expected_split:
        gate.warn(
            "SPLIT_PARTITION_MISMATCH",
            f"sample.split={split!r} 与 partition={partition!r} 期望 {expected_split!r} 不一致",
        )
    return gate


# ---------------------------------------------------------------------------
# 汇总与 CLI
# ---------------------------------------------------------------------------


def aggregate_status(gates: list[Gate]) -> str:
    levels = [gate.status for gate in gates]
    if "fail" in levels:
        return "blocked"
    if "not_evaluable" in levels:
        return "not_evaluable"
    if "pending" in levels:
        return "staging"
    return "admitted"


def evaluate(args: argparse.Namespace) -> int:
    sample_dir = Path(args.sample_dir).expanduser()
    ctx = load_context(sample_dir, bool(args.public_repo), text(args.reviewer))
    if not ctx.reviewer:
        ctx.warn("ADMISSION_REVIEWER_MISSING", "未提供 --reviewer：admission 记录没有复核人")

    previous_sha = None
    previous_path = ctx.root / "admission.json"
    if previous_path.is_file():
        previous_doc, _error = _try_load_json(previous_path)
        if isinstance(previous_doc, dict):
            previous_sha = text(previous_doc.get("sample_sha256"))
            if previous_sha and previous_sha != ctx.sample_sha256:
                ctx.warn(
                    "SAMPLE_JSON_CHANGED_SINCE_INGEST",
                    "sample.json 自上次 admission 后发生变化，请确认变更来源可审计",
                )

    gates = [
        gate_a(ctx),
        gate_b(ctx),
        gate_c(ctx),
        gate_d(ctx),
        gate_e(ctx),
        gate_f(ctx),
    ]
    status = aggregate_status(gates)
    blocking_codes: list[str] = []
    for gate in gates:
        for code in gate.codes:
            if code not in blocking_codes:
                blocking_codes.append(code)
    evaluated_at = utc_now()
    document = {
        "schema": SCHEMA_ADMISSION,
        "sample_id": ctx.sample_id,
        "sample_sha256": ctx.sample_sha256,
        "status": status,
        "evaluated_at": evaluated_at,
        "reviewer": ctx.reviewer,
        "public_repo": bool(ctx.public_repo),
        "gates": [gate.to_dict() for gate in gates],
        "blocking_codes": blocking_codes,
        "warnings": list(ctx.warnings),
        "tool_versions": {
            "tool": TOOL_NAME,
            "tool_version": TOOL_VERSION,
            "python": platform.python_version(),
        },
    }
    out_path = Path(args.out).expanduser()
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = out_path.with_name(out_path.name + ".tmp")
        tmp.write_text(
            json.dumps(document, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        os.replace(tmp, out_path)
    except OSError as exc:
        raise UsageError(f"无法写入 --out 文件: {out_path} ({exc})") from exc

    if not args.quiet:
        print(f"[{TOOL_NAME}] sample={ctx.sample_id} status={status} sample_sha256={ctx.sample_sha256}")
        for gate in gates:
            print(f"[{TOOL_NAME}]   {gate.id} {gate.title}: {gate.status}"
                  + (f" codes={','.join(gate.codes)}" if gate.codes else ""))
        if blocking_codes:
            print(f"[{TOOL_NAME}] blocking_codes={','.join(blocking_codes)}")
        if ctx.warnings:
            print(f"[{TOOL_NAME}] warnings={len(ctx.warnings)}（详见 {out_path}）")
        print(f"[{TOOL_NAME}] 输出: {out_path}")
    if status == "admitted":
        return EXIT_ADMITTED
    if status == "staging":
        return EXIT_STAGING
    return EXIT_NOT_ADMITTED


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "Admission 层：对 Ingest 生成的 staging 样本执行 A-F 六道门禁，输出 bench-admission/1.0。"
            "只读样本目录，不联网、不执行、不解包。"
        ),
        epilog=(
            "退出码: 0 admitted; 1 blocked/not_evaluable; 2 用法或读取错误; 3 staging（证据未完成）。\n"
            "示例: python scripts/bench_admission.py evaluate --sample-dir staging/RF-0001 "
            "--out staging/RF-0001/admission.json --reviewer reviewer-a"
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    evaluate_parser = subparsers.add_parser(
        "evaluate", help="评估一个 sample-dir 并写出 admission.json"
    )
    evaluate_parser.add_argument(
        "--sample-dir", required=True, help="包含 sample.json/provenance.json 的样本目录"
    )
    evaluate_parser.add_argument(
        "--out", required=True, help="admission 输出 JSON 路径（通常为 sample-dir/admission.json）"
    )
    evaluate_parser.add_argument(
        "--public-repo",
        action="store_true",
        help="样本将进入公开仓库：distribution.allowed=false 直接 blocked_by_license",
    )
    evaluate_parser.add_argument(
        "--reviewer", default="", help="执行本次 admission 的复核人"
    )
    evaluate_parser.add_argument("--quiet", action="store_true", help="不输出摘要")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return evaluate(args)
    except UsageError as exc:
        print(f"[{TOOL_NAME}] 用法错误: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except BrokenPipeError:
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
