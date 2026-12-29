#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""真实固件基准 Ingest 层（计划 §4 / §6 / §12 M2）。

设计边界（硬约束，禁止绕过）：
- 只读取本地候选清单 source-candidates/1.0 与 metadata，不下载、不联网、不解包、不执行任何材料；
- 只把候选材料按字节复制到 staging 样本目录（--copy-materials 时才复制），并计算 SHA256/size；
- 为后续 Admission 层准备可审计的样本骨架：sample.json、provenance.json、
  inventory/files.json、labels/labels.json、admission.json（初始 status=staging）；
- 不伪造来源、hash、许可、授权或复核记录；所有字段均来自调用者提供的本地文件。

安全拒绝：
- 路径遍历（..）、绝对路径、盘符路径、反斜杠混淆；
- 材料源越出 material-root（含 symlink/junction 逃逸）、材料树内出现 symlink/junction；
- 重复 candidate ID、已存在且非 ingest 产物的非空 sample-dir（除非 --force）、hash/size 不符。

退出码：0 成功；2 用法或读取错误；3 已存在冲突 / 完整性冲突。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Sequence

TOOL_NAME = "bench_firmware_ingest.py"
TOOL_VERSION = "1.0.0"

# 候选清单 schema：兼容任务约定的 source-candidates/1.0 与 adapter 实际使用的
# bench-source-candidates/1.0（结构与字段虽有差异，本工具都接受）。
SCHEMA_CANDIDATES = "bench-source-candidates/1.0"
SCHEMA_CANDIDATES_LEGACY = "source-candidates/1.0"
SUPPORTED_CANDIDATE_SCHEMAS = (SCHEMA_CANDIDATES, SCHEMA_CANDIDATES_LEGACY)
SCHEMA_SAMPLE = "bench-sample/1.0"
SCHEMA_PROVENANCE = "bench-provenance/1.0"
SCHEMA_INVENTORY = "bench-inventory/1.0"
SCHEMA_LABELS = "bench-labels/1.0"
SCHEMA_ADMISSION = "bench-admission/1.0"
SCHEMA_MARKER = "bench-ingest-inprogress/1.0"
MARKER_NAME = ".ingest-inprogress"

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_CONFLICT = 3

ARCHES = ("mips", "arm", "x86_64")
KINDS = ("vuln", "safe", "hard-negative")
PARTITIONS = ("real-dev", "real-holdout", "real-negative")
SPLIT_OF_PARTITION = {
    "real-dev": "dev",
    "real-holdout": "holdout",
    "real-negative": "holdout",
}
PLACEHOLDER_VALUES = {"", "pending", "unknown", "tbd", "none", "n/a", "na", "-"}
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SAMPLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ISO_DATE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}"
    r"(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?$"
)
HTTP_RE = re.compile(r"^https?://[^\s]+$", re.IGNORECASE)

# 角色归一化：adapter 使用 kind（firmware/rootfs/binary/...），任务描述使用 role。
FIRMWARE_ROLES = {
    "firmware",
    "fw",
    "image",
    "original",
    "firmware-image",
    "firmware-archive",
    "package",
    "vendor-firmware",
    "firmware-download",
}
ROOTFS_ROLES = {
    "rootfs",
    "root-fs",
    "filesystem",
    "filesystem-image",
    "extracted",
    "extracted-rootfs",
    "squashfs",
    "unsquashfs",
    "rootfs-image",
}
ROLE_ALIASES = {
    "firmware": "firmware",
    "fw": "firmware",
    "image": "firmware",
    "original": "firmware",
    "firmware-image": "firmware",
    "firmware_archive": "firmware",
    "firmware-archive": "firmware",
    "package": "firmware",
    "vendor-firmware": "firmware",
    "firmware-download": "firmware",
    "rootfs": "rootfs",
    "root-fs": "rootfs",
    "filesystem": "rootfs",
    "filesystem-image": "rootfs",
    "extracted": "rootfs",
    "extracted-rootfs": "rootfs",
    "squashfs": "rootfs",
    "unsquashfs": "rootfs",
    "rootfs-image": "rootfs",
    "binary": "binary",
    "bin": "binary",
    "poc": "poc",
    "exp": "exp",
    "exploit": "exp",
    "emulation-config": "emulation-config",
    "emulation_config": "emulation-config",
    "emulation": "emulation-config",
    "documentation": "documentation",
    "docs": "documentation",
    "doc": "documentation",
    "unknown": "unknown",
    "config": "config",
    "script": "script",
    "analysis": "analysis",
    "evidence": "evidence",
}
RESERVED_FILES = {"sample.json", "provenance.json", "admission.json", MARKER_NAME}
RESERVED_DIRS = {"inventory", "labels"}
METADATA_TEXT_FIELDS = (
    "vendor",
    "model",
    "hardware",
    "firmware_version",
    "filesystem",
    "arch",
    "endianness",
    "kind",
    "partition",
    "family",
    "license",
    "authorization",
    "usage_restrictions",
    "acquired_at",
    "source_url",
    "source_commit",
    "source_path",
    "notes",
    "negative_evidence",
    "negative_evidence_reviewer",
    "negative_evidence_reviewed_at",
)


class UsageError(Exception):
    """用法或读取错误 -> 退出码 2。"""


class ConflictError(Exception):
    """已存在冲突 / 完整性冲突 -> 退出码 3。"""


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------


def _configure_stdio() -> None:
    """在 Windows 控制台也尽量以 UTF-8 输出中文。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass


def text(value: Any) -> str:
    """把标量转成去空白字符串；容器一律返回空串。"""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, (int, float)):
        return str(value)
    return ""


def pick(mapping: Any, *keys: str) -> str:
    """按顺序取第一个非空字符串字段。"""
    if not isinstance(mapping, dict):
        return ""
    for key in keys:
        if key in mapping:
            value = text(mapping.get(key))
            if value:
                return value
    return ""


def as_dict(value: Any) -> dict:
    return dict(value) if isinstance(value, dict) else {}


def as_list(value: Any) -> list:
    return list(value) if isinstance(value, list) else []


def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def real_path(path: Path) -> Path:
    """解析真实路径（跟随 symlink/junction），用于容器边界判断。"""
    try:
        return Path(os.path.realpath(str(path)))
    except OSError:
        return path


def _is_junction(path: Path) -> bool:
    checker = getattr(os.path, "isjunction", None)
    if checker is None:
        return False
    try:
        return bool(checker(str(path)))
    except (OSError, ValueError):
        return False


def _is_link(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except OSError:
        return False
    return _is_junction(path)


def _hash_file(path: Path) -> tuple[str, int]:
    """返回 (sha256, size)；读取失败按冲突（3）处理。"""
    digest = hashlib.sha256()
    size = 0
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
                size += len(chunk)
    except OSError as exc:
        raise ConflictError(f"读取文件失败: {path} ({exc})") from exc
    return digest.hexdigest(), size


def load_json_file(path: Path, what: str) -> Any:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise UsageError(f"无法读取{what}: {path} ({exc})") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise UsageError(f"{what} 不是合法 JSON: {path} ({exc})") from exc


def write_json_file(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    data = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    try:
        tmp.write_text(data, encoding="utf-8", newline="\n")
        os.replace(tmp, path)
    except OSError as exc:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise ConflictError(f"写入文件失败: {path} ({exc})") from exc


# ---------------------------------------------------------------------------
# 路径安全
# ---------------------------------------------------------------------------


def safe_rel(value: Any) -> Optional[str]:
    """校验并归一化“容器内相对 POSIX 路径”；非法返回 None。

    拒绝：空、绝对路径（/ 或盘符）、UNC、任何 .. 段、反斜杠混淆、
    控制字符、段内冒号（Windows ADS/盘符残留）。
    """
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


def join_rel(base: str, rel: str) -> str:
    if not base:
        return rel
    if not rel:
        return base
    return base + "/" + rel


def _validate_dest(dest: Any, label: str) -> str:
    normalized = safe_rel(dest)
    if normalized is None:
        raise UsageError(f"{label} 的 dest 非法（必须是 sample-dir 内相对路径）: {dest!r}")
    head = normalized.split("/")[0]
    if normalized in RESERVED_FILES or head in RESERVED_DIRS:
        raise UsageError(f"{label} 的 dest 与 ingest 生成文件冲突: {normalized}")
    return normalized


def _unique_dest(dest: str, used: set) -> str:
    if dest not in used:
        return dest
    stem, dot, ext = dest.rpartition("/")[2].rpartition(".")
    directory = dest[: len(dest) - len(dest.rpartition("/")[2])] if "/" in dest else ""
    if dot:
        base_name = stem
        suffix = "." + ext
    else:
        base_name = dest.rpartition("/")[2]
        suffix = ""
    index = 2
    while True:
        candidate_name = f"{base_name}-{index}{suffix}"
        candidate = f"{directory}{candidate_name}" if directory else candidate_name
        if candidate not in used:
            return candidate
        index += 1


def _basename(value: str, fallback: str = "firmware.bin") -> str:
    normalized = safe_rel(value)
    if normalized:
        return normalized.split("/")[-1]
    cleaned = re.sub(r"[^A-Za-z0-9._ -]+", "_", text(value))
    cleaned = cleaned.strip().strip(".").strip()
    return cleaned or fallback


def _resolve_material(material_root: Path, raw: Any, label: str) -> tuple[Path, str]:
    """把材料相对路径解析为 material-root 内的真实文件/目录，并做逃逸检查。"""
    normalized = safe_rel(raw)
    if normalized is None:
        raise UsageError(
            f"{label} 路径非法（必须是 material-root 内相对 POSIX 路径，"
            f"禁止绝对路径/盘符/..）: {raw!r}"
        )
    candidate = material_root / Path(*normalized.split("/"))
    if not _is_within(real_path(candidate), material_root):
        raise UsageError(f"{label} 逃出 material-root（symlink/junction 或路径遍历）: {raw!r}")
    if _is_link(candidate):
        raise UsageError(f"{label} 是 symlink/junction，拒绝读取或复制: {raw!r}")
    if not candidate.exists():
        raise ConflictError(f"{label} 材料不存在: {raw!r}（material-root={material_root}）")
    if candidate.is_dir():
        if _is_link(candidate):
            raise UsageError(f"{label} 是 symlink/junction 目录，拒绝读取: {raw!r}")
    elif not candidate.is_file():
        raise UsageError(f"{label} 不是普通文件或目录: {raw!r}")
    return candidate, normalized


def _collect_tree(src_dir: Path, material_root: Path, label: str) -> list[tuple[Path, str]]:
    """递归收集目录内普通文件；发现任何 symlink/junction 直接拒绝。"""
    collected: list[tuple[Path, str]] = []
    stack: list[tuple[Path, str]] = [(src_dir, "")]
    seen: set = set()
    while stack:
        current, prefix = stack.pop()
        current_real = real_path(current)
        if str(current_real) in seen:
            raise UsageError(f"{label} 目录存在循环链接: {current}")
        seen.add(str(current_real))
        if not _is_within(current_real, material_root):
            raise UsageError(f"{label} 目录逃出 material-root: {current}")
        try:
            entries = sorted(os.scandir(current), key=lambda item: item.name)
        except OSError as exc:
            raise ConflictError(f"读取目录失败: {current} ({exc})") from exc
        for entry in entries:
            entry_path = Path(entry.path)
            rel = join_rel(prefix, entry.name)
            if _is_link(entry_path):
                raise UsageError(f"{label} 内含 symlink/junction，拒绝复制: {rel}")
            if entry.is_dir(follow_symlinks=False):
                stack.append((entry_path, rel))
            elif entry.is_file(follow_symlinks=False):
                collected.append((entry_path, rel))
            else:
                raise UsageError(f"{label} 内含无法识别的文件类型: {rel}")
    collected.sort(key=lambda item: item[1])
    return collected


def _normalize_role(raw: Any) -> str:
    value = text(raw).lower().replace("_", "-")
    if not value:
        return "unknown"
    if value in ROLE_ALIASES:
        return ROLE_ALIASES[value]
    slug = re.sub(r"[^a-z0-9-]+", "-", value).strip("-")
    return slug or "unknown"


# ---------------------------------------------------------------------------
# 候选清单
# ---------------------------------------------------------------------------


def _relay_messages(items: Any, bucket: list) -> None:
    for item in as_list(items):
        if isinstance(item, dict):
            code = text(item.get("code"))
            message = text(item.get("message")) or text(item.get("detail"))
            path = text(item.get("path"))
            if code or message or path:
                bucket.append({"code": code, "message": message, "path": path})
        elif text(item):
            bucket.append({"code": "", "message": text(item), "path": ""})


def load_candidates_document(path: Path) -> dict:
    data = load_json_file(path, "source-candidates 文件")
    doc: dict = {
        "candidates": [],
        "adapter": "",
        "adapter_version": "",
        "source": {},
        "warnings": [],
        "errors": [],
    }
    if isinstance(data, list):
        raw_candidates = data
    elif isinstance(data, dict):
        schema = text(data.get("schema"))
        if schema and schema not in SUPPORTED_CANDIDATE_SCHEMAS:
            raise UsageError(
                "不支持的候选文件 schema: {0!r}（支持: {1}）".format(
                    schema, ", ".join(SUPPORTED_CANDIDATE_SCHEMAS)
                )
            )
        doc["adapter"] = pick(data, "adapter", "adapter_name")
        doc["adapter_version"] = pick(data, "adapter_version", "version")
        doc["source"] = as_dict(data.get("source"))
        _relay_messages(data.get("warnings"), doc["warnings"])
        _relay_messages(data.get("errors"), doc["errors"])
        if "candidates" in data:
            raw_candidates = data.get("candidates")
            if not isinstance(raw_candidates, list):
                raise UsageError("候选文件 candidates 字段必须是数组")
        elif (
            pick(data, "candidate_id", "id")
            or "materials" in data
            or "source_path" in data
        ):
            raw_candidates = [data]
        else:
            raise UsageError("候选文件缺少 candidates 数组，也不像单个 candidate 对象")
    else:
        raise UsageError("候选文件顶层必须是对象或数组")

    normalized: list[dict] = []
    seen_ids: dict = {}
    for index, raw in enumerate(raw_candidates):
        if not isinstance(raw, dict):
            raise UsageError(f"第 {index + 1} 个 candidate 不是对象")
        candidate = normalize_candidate(raw, index, doc)
        cid = candidate["candidate_id"]
        if cid in seen_ids:
            raise UsageError(
                f"候选文件存在重复 candidate ID: {cid!r}（第 {seen_ids[cid] + 1} 与 "
                f"第 {index + 1} 个）"
            )
        seen_ids[cid] = index
        normalized.append(candidate)
    if not normalized:
        raise UsageError("候选文件不含任何 candidate")
    doc["candidates"] = normalized
    return doc


def normalize_candidate(raw: dict, index: int, doc: dict) -> dict:
    candidate_id = pick(raw, "candidate_id", "id")
    if not candidate_id:
        raise UsageError(f"第 {index + 1} 个 candidate 缺少 candidate_id/id")
    materials = raw.get("materials")
    if materials is None:
        materials = []
    if not isinstance(materials, list):
        raise UsageError(f"candidate {candidate_id!r} 的 materials 必须是数组")
    source_block = as_dict(raw.get("source"))
    nested_metadata = as_dict(raw.get("metadata"))
    labels = raw.get("labels")
    if labels is None:
        labels = []
    if not isinstance(labels, list):
        labels = []
    notes = raw.get("notes")
    if isinstance(notes, str):
        notes = [notes]
    if not isinstance(notes, list):
        notes = []
    return {
        "candidate_id": candidate_id,
        "source_path": pick(raw, "source_path", "path", "candidate_path"),
        "title": pick(raw, "title", "name"),
        "materials": materials,
        "source": source_block,
        "metadata": nested_metadata,
        "labels": labels,
        "notes": [text(item) for item in notes if text(item)],
        "adapter": pick(raw, "adapter", "adapter_name") or doc.get("adapter", ""),
        "adapter_version": pick(raw, "adapter_version")
        or doc.get("adapter_version", ""),
        "firmware_present": raw.get("firmware_present"),
        "reproduction_case_only": raw.get("reproduction_case_only"),
        "candidate_type": pick(raw, "candidate_type", "candidate_kind"),
        "dataset_kind": pick(raw, "dataset_kind"),
        "real_metrics_eligible": raw.get("real_metrics_eligible"),
        "flat": raw,
    }


def select_candidate(doc: dict, requested_id: Optional[str]) -> dict:
    candidates = doc["candidates"]
    if requested_id:
        for candidate in candidates:
            if candidate["candidate_id"] == requested_id:
                return candidate
        available = ", ".join(item["candidate_id"] for item in candidates[:20])
        raise UsageError(
            f"--candidate-id 未在候选文件中找到: {requested_id!r}（可选: {available}）"
        )
    if len(candidates) == 1:
        return candidates[0]
    available = ", ".join(item["candidate_id"] for item in candidates[:20])
    raise UsageError(
        f"候选文件含 {len(candidates)} 个 candidate，必须用 --candidate-id 选择（可选: {available}）"
    )


# ---------------------------------------------------------------------------
# 材料处理
# ---------------------------------------------------------------------------


def normalize_materials(
    candidate: dict, material_root: Path, warnings: list
) -> list[dict]:
    materials: list[dict] = []
    seen_sources: dict = {}
    for index, raw in enumerate(candidate["materials"]):
        label = f"candidate {candidate['candidate_id']!r} 第 {index + 1} 个材料"
        dest_raw = ""
        declared_sha = ""
        declared_size: Optional[int] = None
        if isinstance(raw, str):
            rel_raw = raw
            role_raw = "unknown"
        elif isinstance(raw, dict):
            rel_raw = pick(
                raw, "path", "rel_path", "relative_path", "local_path", "file", "material"
            )
            role_raw = pick(raw, "role", "kind", "material_type", "type")
            declared_sha = pick(raw, "sha256", "hash", "digest")
            dest_raw = pick(raw, "dest", "dest_path", "sample_path", "target_path")
            if raw.get("size") is not None:
                try:
                    declared_size = int(raw.get("size"))
                except (TypeError, ValueError):
                    raise UsageError(f"{label} 的 size 不是整数: {raw.get('size')!r}")
                if declared_size < 0:
                    raise UsageError(f"{label} 的 size 不能为负: {declared_size}")
        else:
            raise UsageError(f"{label} 既不是字符串也不是对象")
        if not rel_raw:
            raise UsageError(f"{label} 缺少 path")
        if declared_sha:
            if not SHA256_RE.match(declared_sha):
                raise UsageError(f"{label} 声明的 sha256 格式非法: {declared_sha!r}")
            declared_sha = declared_sha.lower()
        src, norm_rel = _resolve_material(material_root, rel_raw, label)
        if norm_rel in seen_sources:
            warnings.append(
                {
                    "code": "DUPLICATE_MATERIAL_SOURCE",
                    "message": f"{label} 与第 {seen_sources[norm_rel] + 1} 个材料指向同一路径，已跳过",
                    "path": norm_rel,
                }
            )
            continue
        seen_sources[norm_rel] = index
        role = _normalize_role(role_raw)
        if src.is_file():
            actual_sha, actual_size = _hash_file(src)
            if declared_sha and declared_sha != actual_sha:
                raise ConflictError(
                    f"{label} 声明的 sha256 与磁盘不符: 声明 {declared_sha} / 实际 {actual_sha}（{norm_rel}）"
                )
            if declared_size is not None and declared_size != actual_size:
                raise ConflictError(
                    f"{label} 声明的 size 与磁盘不符: 声明 {declared_size} / 实际 {actual_size}（{norm_rel}）"
                )
            materials.append(
                {
                    "source_rel": norm_rel,
                    "src": src,
                    "is_dir": False,
                    "role": role,
                    "dest": "",
                    "declared_sha256": declared_sha or "",
                    "declared_size": declared_size,
                    "actual_sha256": actual_sha,
                    "actual_size": actual_size,
                    "files": [
                        {
                            "source_rel": norm_rel,
                            "tree_rel": "",
                            "src": src,
                            "sha256": actual_sha,
                            "size": actual_size,
                        }
                    ],
                }
            )
        else:
            if declared_sha or declared_size is not None:
                raise UsageError(f"{label} 是目录，不能声明 sha256/size: {norm_rel}")
            tree = _collect_tree(src, material_root, label)
            if not tree:
                raise ConflictError(f"{label} 目录为空，无法作为材料: {norm_rel}")
            files = []
            for file_path, tree_rel in tree:
                file_sha, file_size = _hash_file(file_path)
                files.append(
                    {
                        "source_rel": join_rel(norm_rel, tree_rel),
                        "tree_rel": tree_rel,
                        "src": file_path,
                        "sha256": file_sha,
                        "size": file_size,
                    }
                )
            materials.append(
                {
                    "source_rel": norm_rel,
                    "src": src,
                    "is_dir": True,
                    "role": role,
                    "dest": "",
                    "declared_sha256": "",
                    "declared_size": None,
                    "actual_sha256": "",
                    "actual_size": None,
                    "files": files,
                }
            )
    if not materials:
        warnings.append(
            {
                "code": "NO_MATERIALS",
                "message": "candidate 未提供任何本地材料，样本将无法被 Admission 评估",
                "path": "",
            }
        )
    else:
        for material in materials:
            if material["is_dir"] and material["role"] not in ROOTFS_ROLES:
                warnings.append(
                    {
                        "code": "DIRECTORY_MATERIAL_NON_ROOTFS",
                        "message": "目录材料角色不是 rootfs，仍按目录复制到 materials/<role>/ 下",
                        "path": material["source_rel"],
                    }
                )
    return materials


def plan_destinations(materials: list[dict], warnings: list) -> None:
    used: set = set()
    for material in materials:
        role = material["role"]
        base_name = material["src"].name
        if not base_name:
            raise UsageError(f"材料缺少文件名: {material['source_rel']}")
        if material["dest"]:
            dest = _validate_dest(material["dest"], f"材料 {material['source_rel']!r}")
            if dest in used:
                raise ConflictError(f"显式 dest 冲突: {dest!r}")
        elif role in FIRMWARE_ROLES:
            dest = join_rel("firmware", base_name)
        elif role in ROOTFS_ROLES:
            dest = join_rel("extracted", base_name)
        else:
            dest = join_rel(join_rel("materials", role), base_name)
        if not material["dest"]:
            unique = _unique_dest(dest, used)
            if unique != dest:
                warnings.append(
                    {
                        "code": "DEST_COLLISION_RENAMED",
                        "message": f"目标路径冲突，已改名为 {unique}",
                        "path": dest,
                    }
                )
            dest = unique
        material["dest"] = dest
        used.add(dest)


def build_path_mapping(materials: list[dict]) -> dict:
    """材料源路径 -> sample-dir 内相对路径；同时登记 dest 自身。"""
    mapping: dict = {}

    def register(source: str, dest: str) -> None:
        if source and dest:
            mapping.setdefault(source, dest)

    for material in materials:
        register(material["source_rel"], material["dest"])
        for file_info in material["files"]:
            file_dest = join_rel(material["dest"], file_info["tree_rel"])
            register(file_info["source_rel"], file_dest)
            register(file_dest, file_dest)
    return mapping


def map_sample_path(value: Any, mapping: dict) -> str:
    """把 metadata/标签里的路径映射到 sample-dir 空间；非法路径原样返回交给 Admission 判定。"""
    normalized = safe_rel(value)
    if normalized is None:
        return text(value)
    if normalized in mapping:
        return mapping[normalized]
    return normalized


EVIDENCE_REF_LINE_RE = re.compile(r"^(?P<path>.*?)(?::(?P<line>\d+(?:-\d+)?))$")


def map_evidence_ref(value: Any, mapping: dict) -> str:
    """映射 evidence_ref；保留 `路径:行号` 形式的行号后缀。"""
    raw = text(value).strip()
    if not raw:
        return ""
    match = EVIDENCE_REF_LINE_RE.match(raw)
    if match:
        return map_sample_path(match.group("path"), mapping) + ":" + match.group("line")
    return map_sample_path(raw, mapping)


def map_label_paths(labels: list[dict], mapping: dict) -> None:
    """把标签中的 file / evidence_ref 从材料源路径改写为 sample-dir 内相对路径。

    Admission Gate E 与 manifest 组装都要求 labels[].file 出现在 sample.files[] 内，
    因此必须与 unpack.rootfs / key_files 一样经过 build_path_mapping 映射。
    """
    for label in labels:
        if not isinstance(label, dict):
            continue
        file_value = text(label.get("file"))
        if file_value:
            label["file"] = map_sample_path(file_value, mapping)
        evidence_ref = text(label.get("evidence_ref"))
        if evidence_ref:
            label["evidence_ref"] = map_evidence_ref(evidence_ref, mapping)


# ---------------------------------------------------------------------------
# metadata / labels
# ---------------------------------------------------------------------------


def load_metadata(path: Path) -> dict:
    data = load_json_file(path, "metadata 文件")
    if not isinstance(data, dict):
        raise UsageError("metadata 顶层必须是 JSON 对象")
    return data


def metadata_value(
    meta: dict, candidate: dict, key: str, *aliases: str
) -> tuple[str, str]:
    """按 metadata > candidate.metadata > candidate 扁平字段的优先级取值。"""
    candidates = (
        ("metadata", meta),
        ("candidate.metadata", candidate.get("metadata") or {}),
        ("candidate", candidate.get("flat") or {}),
    )
    names = (key,) + aliases
    for origin, source in candidates:
        if not isinstance(source, dict):
            continue
        for name in names:
            if name in source:
                value = text(source.get(name))
                if value:
                    return value, origin
    return "", ""


def validate_metadata_original(meta: dict) -> dict:
    raw = meta.get("original")
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise UsageError("metadata.original 必须是对象")
    sha256 = text(raw.get("sha256"))
    if sha256 and not SHA256_RE.match(sha256):
        raise UsageError(f"metadata.original.sha256 格式非法: {sha256!r}")
    size: Optional[int] = None
    if raw.get("size") is not None:
        try:
            size = int(raw.get("size"))
        except (TypeError, ValueError):
            raise UsageError(f"metadata.original.size 不是整数: {raw.get('size')!r}")
        if size <= 0:
            raise UsageError(f"metadata.original.size 必须为正整数: {size}")
    filename = text(raw.get("filename"))
    return {
        "sha256": sha256.lower(),
        "size": size,
        "filename": filename,
        "verified": bool(raw.get("verified")) if isinstance(raw.get("verified"), bool) else None,
    }


def validate_metadata_distribution(meta: dict) -> dict:
    raw = meta.get("distribution")
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise UsageError("metadata.distribution 必须是对象")
    return dict(raw)


def validate_metadata_unpack(meta: dict) -> dict:
    raw = meta.get("unpack")
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise UsageError("metadata.unpack 必须是对象")
    return dict(raw)


def load_labels(
    args: argparse.Namespace,
    meta: dict,
    sample_id: str,
) -> list[dict]:
    document: Any = None
    source = ""
    if args.labels:
        document = load_json_file(Path(args.labels), "labels 文件")
        source = str(args.labels)
    elif "labels" in meta:
        document = meta.get("labels")
        source = "metadata.labels"
    if document is None:
        return []
    if isinstance(document, list):
        labels = document
    elif isinstance(document, dict):
        schema = text(document.get("schema"))
        if schema and schema != SCHEMA_LABELS:
            raise UsageError(
                f"不支持的 labels schema: {schema!r}（支持: {SCHEMA_LABELS}）"
            )
        doc_sample_id = text(document.get("sample_id"))
        if doc_sample_id and doc_sample_id != sample_id:
            raise UsageError(
                f"labels 文件 sample_id 与样本 ID 不一致: {doc_sample_id!r} != {sample_id!r}"
            )
        labels = document.get("labels")
        if not isinstance(labels, list):
            raise UsageError(f"labels 文件的 labels 字段必须是数组（{source}）")
    else:
        raise UsageError(f"labels 必须是数组或 bench-labels/1.0 对象（{source}）")
    result: list[dict] = []
    for index, item in enumerate(labels):
        if not isinstance(item, dict):
            raise UsageError(f"第 {index + 1} 条 label 不是对象（{source}）")
        copied = dict(item)
        label_sample_id = text(copied.get("sample_id"))
        if label_sample_id and label_sample_id != sample_id:
            raise UsageError(
                f"第 {index + 1} 条 label 的 sample_id 与样本 ID 不一致: "
                f"{label_sample_id!r} != {sample_id!r}"
            )
        result.append(copied)
    return result


# ---------------------------------------------------------------------------
# sample-dir 生命周期
# ---------------------------------------------------------------------------


def _previous_ingest_sample_id(target: Path) -> Optional[str]:
    """返回 ingest 产物的 sample_id；None 表示不是 ingest 产物目录。"""
    for name in ("sample.json", "provenance.json", "admission.json", MARKER_NAME):
        path = target / name
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        schema = text(data.get("schema"))
        if schema in (
            SCHEMA_SAMPLE,
            SCHEMA_PROVENANCE,
            SCHEMA_ADMISSION,
            SCHEMA_MARKER,
        ):
            return text(data.get("id")) or text(data.get("sample_id")) or ""
    return None


def _clear_directory(target: Path) -> None:
    for child in list(target.iterdir()):
        if _is_link(child):
            try:
                child.unlink()
            except OSError as exc:
                raise ConflictError(f"清理旧产物失败（链接）: {child} ({exc})") from exc
        elif child.is_dir():
            try:
                shutil.rmtree(child)
            except OSError as exc:
                raise ConflictError(f"清理旧产物失败: {child} ({exc})") from exc
        else:
            try:
                child.unlink()
            except OSError as exc:
                raise ConflictError(f"清理旧产物失败: {child} ({exc})") from exc


def prepare_sample_dir(
    sample_dir: Path,
    material_root: Path,
    sample_id: str,
    force: bool,
) -> tuple[Path, bool]:
    """创建/校验 sample-dir；返回 (真实目录, 是否原本已存在)。"""
    resolved = real_path(sample_dir)
    if resolved.parent == resolved:
        raise UsageError(f"拒绝把文件系统根目录作为 sample-dir: {sample_dir}")
    if resolved == real_path(Path.cwd()):
        raise UsageError(f"拒绝把当前工作目录作为 sample-dir: {sample_dir}")
    root_real = real_path(material_root)
    if _is_within(resolved, root_real) or _is_within(root_real, resolved):
        raise UsageError(
            "sample-dir 与 material-root 不能互相包含: "
            f"{sample_dir} / {material_root}"
        )
    if (resolved / ".git").exists():
        raise UsageError(f"sample-dir 疑似 git 仓库根目录，拒绝写入: {sample_dir}")

    existed = resolved.exists()
    if existed and not resolved.is_dir():
        raise UsageError(f"sample-dir 已存在但不是目录: {sample_dir}")
    try:
        resolved.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ConflictError(f"无法创建 sample-dir: {sample_dir} ({exc})") from exc

    existing = list(resolved.iterdir())
    if existing:
        if not force:
            raise ConflictError(
                f"sample-dir 已存在且非空: {sample_dir}（确认要覆盖 ingest 产物请加 --force）"
            )
        previous_id = _previous_ingest_sample_id(resolved)
        if previous_id is None:
            raise ConflictError(
                f"拒绝 --force 覆盖非 ingest 产物目录: {sample_dir}"
                "（缺少 sample.json/provenance.json 等 ingest 标记）"
            )
        if previous_id and previous_id != sample_id:
            raise ConflictError(
                f"--force 覆盖的旧样本 ID 不同: 已有 {previous_id!r} / 本次 {sample_id!r}"
            )
        _clear_directory(resolved)
    marker = {
        "schema": SCHEMA_MARKER,
        "sample_id": sample_id,
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "started_at": utc_now(),
    }
    write_json_file(resolved / MARKER_NAME, marker)
    return resolved, existed


def rollback_sample_dir(
    sample_dir: Path, existed_before: bool, quiet: bool = False
) -> None:
    try:
        if existed_before:
            if sample_dir.exists():
                _clear_directory(sample_dir)
        else:
            if sample_dir.exists():
                shutil.rmtree(sample_dir)
    except (OSError, ConflictError) as exc:
        if not quiet:
            print(
                f"[{TOOL_NAME}] 警告: 回滚 sample-dir 失败，请手动清理: {sample_dir} ({exc})",
                file=sys.stderr,
            )


# ---------------------------------------------------------------------------
# 复制与校验
# ---------------------------------------------------------------------------


def copy_materials(
    sample_dir: Path, materials: list[dict]
) -> list[dict]:
    """复制材料并返回 inventory 条目（path/sha256/size，均相对 sample-dir）。"""
    inventory: list[dict] = []
    for material in materials:
        for file_info in material["files"]:
            if material["is_dir"]:
                rel_dest = join_rel(material["dest"], file_info["tree_rel"])
            else:
                rel_dest = material["dest"]
            absolute = sample_dir / Path(*rel_dest.split("/"))
            absolute.parent.mkdir(parents=True, exist_ok=True)
            if absolute.exists():
                raise ConflictError(f"目标文件已存在，拒绝覆盖: {rel_dest}")
            try:
                shutil.copyfile(file_info["src"], absolute)
            except OSError as exc:
                raise ConflictError(
                    f"复制材料失败: {file_info['src']} -> {absolute} ({exc})"
                ) from exc
            copied_sha, copied_size = _hash_file(absolute)
            if copied_sha != file_info["sha256"] or copied_size != file_info["size"]:
                raise ConflictError(
                    f"复制后校验失败（源/目标不一致）: {rel_dest}"
                )
            inventory.append(
                {"path": rel_dest, "sha256": copied_sha, "size": copied_size}
            )
    return inventory


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------


def _first_file_material(materials: list[dict], roles: set) -> Optional[dict]:
    for material in materials:
        if material["is_dir"]:
            continue
        if material["role"] in roles:
            return material
    return None


def _firmware_material(materials: list[dict]) -> Optional[dict]:
    return _first_file_material(materials, FIRMWARE_ROLES)


def _first_any_file_material(materials: list[dict]) -> Optional[dict]:
    for material in materials:
        if not material["is_dir"]:
            return material
    return None


def _first_copied_file_anchor(materials: list[dict]) -> Optional[tuple[str, str, int]]:
    """返回材料树中第一个会落盘的普通文件，用作样本锚点。

    metadata.original 可以只登记未随仓库分发的原始固件；此时样本身份锚点
    必须来自实际复制的 rootfs/evidence 文件，不能指向不存在的 firmware/。
    """
    for material in materials:
        for file_info in material["files"]:
            if material["is_dir"]:
                rel_dest = join_rel(material["dest"], file_info["tree_rel"])
            else:
                rel_dest = material["dest"]
            return rel_dest, file_info["sha256"], file_info["size"]
    return None


def build_original(
    meta_original: dict,
    materials: list[dict],
    warnings: list,
) -> tuple[dict, Optional[dict], str, str, int]:
    """确定原始固件身份：返回 (original 字段, 锚点材料, 锚点相对路径, sha256, size)。"""
    firmware = _firmware_material(materials)
    metadata_sha = meta_original.get("sha256") or ""
    metadata_size = meta_original.get("size")
    metadata_filename = meta_original.get("filename") or ""
    if firmware is not None:
        actual_sha = firmware["actual_sha256"]
        actual_size = firmware["actual_size"]
        if metadata_sha and metadata_sha != actual_sha:
            raise ConflictError(
                "metadata.original.sha256 与 firmware 材料实际 hash 不符: "
                f"{metadata_sha} != {actual_sha}（{firmware['source_rel']}）"
            )
        if metadata_size is not None and metadata_size != actual_size:
            raise ConflictError(
                "metadata.original.size 与 firmware 材料实际大小不符: "
                f"{metadata_size} != {actual_size}（{firmware['source_rel']}）"
            )
        original = {
            "sha256": actual_sha,
            "size": actual_size,
            "filename": metadata_filename or firmware["src"].name,
            "verified": True,
            "verified_against": firmware["source_rel"],
        }
        return original, firmware, firmware["dest"], actual_sha, actual_size

    if meta_original:
        missing = [
            name
            for name, value in (
                ("sha256", metadata_sha),
                ("size", metadata_size),
                ("filename", metadata_filename),
            )
            if not value
        ]
        if missing:
            raise UsageError(
                "metadata.original 缺少字段: "
                + ", ".join(missing)
                + "（没有 firmware 材料可用于现场推导）"
            )
        original = {
            "sha256": metadata_sha,
            "size": int(metadata_size),
            "filename": metadata_filename,
            "verified": False,
            "verified_against": "",
        }
        planned = join_rel("firmware", _basename(metadata_filename))
        warnings.append(
            {
                "code": "ORIGINAL_NOT_VERIFIED",
                "message": "原始固件未包含在候选材料中，仅记录 metadata 声明值，无法现场校验",
                "path": metadata_filename,
            }
        )
        anchor = _first_copied_file_anchor(materials)
        if anchor is not None:
            anchor_path, anchor_sha, anchor_size = anchor
            return original, None, anchor_path, anchor_sha, anchor_size
        return original, None, planned, metadata_sha, int(metadata_size)

    anchor = _first_any_file_material(materials)
    if anchor is None:
        raise UsageError(
            "无法确定样本身份锚点：既没有 firmware 材料，也没有完整的 metadata.original"
        )
    warnings.append(
        {
            "code": "ORIGINAL_DERIVED_FROM_MATERIAL",
            "message": "缺少 metadata.original 与 firmware 材料，退化使用第一个文件材料作为锚点",
            "path": anchor["source_rel"],
        }
    )
    original = {
        "sha256": anchor["actual_sha256"],
        "size": anchor["actual_size"],
        "filename": anchor["src"].name,
        "verified": True,
        "verified_against": anchor["source_rel"],
    }
    return original, anchor, anchor["dest"], anchor["actual_sha256"], anchor["actual_size"]


def build_unpack(meta_unpack: dict, mapping: dict, warnings: list) -> dict:
    if not meta_unpack:
        return {}
    unpack: dict = {
        "method": text(meta_unpack.get("method")),
        "tool": text(meta_unpack.get("tool")),
        "tool_version": text(meta_unpack.get("tool_version")),
        "result": text(meta_unpack.get("result")),
        "rootfs": "",
        "key_files": [],
    }
    rootfs_raw = meta_unpack.get("rootfs")
    if rootfs_raw:
        unpack["rootfs"] = map_sample_path(rootfs_raw, mapping)
    key_files_raw = meta_unpack.get("key_files")
    if isinstance(key_files_raw, str):
        warnings.append(
            {
                "code": "UNPACK_KEY_FILES_NOT_ARRAY",
                "message": "metadata.unpack.key_files 不是数组，已忽略",
                "path": key_files_raw,
            }
        )
    elif isinstance(key_files_raw, list):
        mapped: list[str] = []
        for item in key_files_raw:
            mapped_path = map_sample_path(item, mapping)
            if mapped_path and mapped_path not in mapped:
                mapped.append(mapped_path)
        unpack["key_files"] = mapped
    return unpack


def build_provenance(
    *,
    sample_id: str,
    candidate: dict,
    source: dict,
    original: dict,
    meta: dict,
    distribution: dict,
    materials: list[dict],
    copy_enabled: bool,
    ingested_at: str,
    adapter: str,
    adapter_version: str,
    warnings: list,
) -> dict:
    material_records = []
    for material in materials:
        record = {
            "source_path": material["source_rel"],
            "role": material["role"],
            "kind": "directory" if material["is_dir"] else "file",
            "dest_path": material["dest"],
            "copied": bool(copy_enabled),
            "sha256": material["actual_sha256"] or "",
            "size": material["actual_size"],
            "declared_sha256": material["declared_sha256"],
            "declared_size": material["declared_size"],
        }
        if material["is_dir"]:
            record["files"] = [
                {
                    "source_path": file_info["source_rel"],
                    "dest_path": join_rel(material["dest"], file_info["tree_rel"]),
                    "sha256": file_info["sha256"],
                    "size": file_info["size"],
                }
                for file_info in material["files"]
            ]
        material_records.append(record)
    return {
        "schema": SCHEMA_PROVENANCE,
        "sample_id": sample_id,
        "candidate_id": candidate["candidate_id"],
        "source": {
            "repo_url": text(source.get("repo_url")),
            "commit": text(source.get("commit")),
            "path": text(source.get("path")),
        },
        "adapter": adapter,
        "adapter_version": adapter_version,
        "original": original,
        "authorization": text(meta.get("authorization")),
        "license": text(meta.get("license")),
        "usage_restrictions": text(meta.get("usage_restrictions")),
        "distribution": distribution,
        "acquired_at": text(meta.get("acquired_at")),
        "ingested_at": ingested_at,
        "copy_materials": bool(copy_enabled),
        "family": text(meta.get("family")),
        "candidate_tags": [text(item) for item in candidate["labels"] if text(item)],
        "candidate_notes": candidate["notes"],
        "materials": material_records,
        "tool_versions": {
            "tool": TOOL_NAME,
            "tool_version": TOOL_VERSION,
            "python": platform.python_version(),
            "adapter": adapter,
            "adapter_version": adapter_version,
        },
        "warnings": warnings,
    }


def build_sample(
    *,
    sample_id: str,
    meta: dict,
    candidate: dict,
    values: dict,
    inventory: list[dict],
    labels: list[dict],
    original: dict,
    unpack: dict,
    distribution: dict,
    anchor_path: str,
    anchor_sha: str,
    anchor_size: int,
) -> dict:
    partition = values.get("partition", "")
    kind = values.get("kind", "")
    notes = values.get("notes", "")
    if not notes:
        notes = f"由 {TOOL_NAME} 从 candidate {candidate['candidate_id']} ingest"
    return {
        "schema": SCHEMA_SAMPLE,
        "id": sample_id,
        "path": anchor_path,
        "sha256": anchor_sha,
        "size": anchor_size,
        "files": inventory,
        "arch": values.get("arch", ""),
        "kind": kind,
        "source": values.get("source_url", ""),
        "license": values.get("license", ""),
        "labels": labels,
        "notes": notes,
        "split": SPLIT_OF_PARTITION.get(partition, ""),
        "vendor": values.get("vendor", ""),
        "model": values.get("model", ""),
        "hardware": values.get("hardware", ""),
        "firmware_version": values.get("firmware_version", ""),
        "filesystem": values.get("filesystem", ""),
        "distribution": distribution,
        "unpack": unpack,
        "curation": as_dict(meta.get("curation")),
        "partition": partition,
        "endianness": values.get("endianness", ""),
        "usage_restrictions": values.get("usage_restrictions", ""),
        "original": original,
        "negative_evidence": values.get("negative_evidence", ""),
        "negative_evidence_reviewer": values.get(
            "negative_evidence_reviewer", ""
        ),
        "negative_evidence_reviewed_at": values.get(
            "negative_evidence_reviewed_at", ""
        ),
        "acquired_at": values.get("acquired_at", ""),
        "authorization": values.get("authorization", ""),
        "family": values.get("family", ""),
        "candidate_id": candidate["candidate_id"],
        "provenance": "provenance.json",
    }


def _resolve_source_values(
    meta: dict, candidate: dict, file_source: dict, warnings: list
) -> dict:
    """合并 adapter 来源与 metadata 来源；冲突只告警，不伪造。"""
    candidate_source = candidate.get("source") or {}
    flat = candidate.get("flat") or {}

    def first(*values: Any) -> str:
        for value in values:
            normalized = text(value)
            if normalized:
                return normalized
        return ""

    adapter_repo = first(
        pick(candidate_source, "repo_url", "url", "repository", "repo"),
        pick(flat, "repo_url", "source_url", "repository", "repo"),
        pick(file_source, "repo_url", "url", "repository", "repo"),
    )
    adapter_commit = first(
        pick(candidate_source, "commit", "revision", "sha", "git_commit"),
        pick(flat, "commit", "source_commit", "revision", "git_commit"),
        pick(file_source, "commit", "revision", "sha", "git_commit"),
    )
    adapter_path = first(
        candidate.get("source_path", ""),
        pick(candidate_source, "path", "source_path", "relative_path"),
        pick(flat, "source_path", "repo_path", "relative_path"),
    )
    meta_repo = first(
        meta.get("source_url"),
        meta.get("repo_url"),
        meta.get("repository"),
        meta.get("repository_url"),
    )
    meta_commit = first(
        meta.get("source_commit"),
        meta.get("commit"),
        meta.get("git_commit"),
        meta.get("revision"),
    )
    meta_path = first(meta.get("source_path"), meta.get("repo_path"))
    repo_url = adapter_repo or meta_repo
    commit = adapter_commit or meta_commit
    path = adapter_path or meta_path
    if adapter_repo and meta_repo and adapter_repo != meta_repo:
        warnings.append(
            {
                "code": "SOURCE_METADATA_MISMATCH",
                "message": f"adapter 来源 {adapter_repo} 与 metadata 来源 {meta_repo} 不一致，provenance 记录 adapter 值",
                "path": "",
            }
        )
    if adapter_commit and meta_commit and adapter_commit != meta_commit:
        warnings.append(
            {
                "code": "SOURCE_COMMIT_MISMATCH",
                "message": f"adapter commit {adapter_commit} 与 metadata commit {meta_commit} 不一致",
                "path": "",
            }
        )
    return {
        "repo_url": repo_url,
        "commit": commit,
        "path": path,
        "adapter_repo": adapter_repo,
        "meta_repo": meta_repo,
    }


def _collect_values(meta: dict, candidate: dict, mapped) -> dict:
    values: dict = {}
    field_aliases = {
        "vendor": ("vendor", "manufacturer", "brand"),
        "model": ("model", "device", "product", "device_model"),
        "hardware": ("hardware", "hardware_rev", "hardware_version", "hw"),
        "firmware_version": ("firmware_version", "fw_version", "version"),
        "filesystem": ("filesystem", "fs", "fs_type"),
        "arch": ("arch", "architecture"),
        "endianness": ("endianness", "endian"),
        "kind": ("kind", "sample_kind"),
        "partition": ("partition", "split_partition"),
        "family": ("family", "firmware_family", "product_family"),
        "license": ("license", "firmware_license"),
        "authorization": (
            "authorization",
            "authorization_note",
            "authorisation",
            "auth",
        ),
        "usage_restrictions": (
            "usage_restrictions",
            "usage_restriction",
            "usage",
            "restrictions",
        ),
        "acquired_at": ("acquired_at", "acquisition_date", "acquired"),
        "source_url": ("source_url", "repo_url", "repository", "repository_url"),
        "source_commit": ("source_commit", "commit", "git_commit", "revision"),
        "source_path": ("source_path", "repo_path"),
        "notes": ("notes",),
        "negative_evidence": ("negative_evidence", "negative_evidence_note"),
        "negative_evidence_reviewer": (
            "negative_evidence_reviewer",
            "negative_reviewer",
        ),
        "negative_evidence_reviewed_at": (
            "negative_evidence_reviewed_at",
            "negative_reviewed_at",
        ),
    }
    for key, aliases in field_aliases.items():
        value, _origin = metadata_value(meta, candidate, key, *aliases)
        values[key] = mapped(value) if key in ("notes",) else value
    return values


def run_ingest(args: argparse.Namespace) -> int:
    warnings: list[dict] = []
    candidates_path = Path(args.candidates).expanduser()
    if not candidates_path.is_file():
        raise UsageError(f"候选文件不存在或不是文件: {args.candidates}")
    metadata_path = Path(args.metadata).expanduser()
    if not metadata_path.is_file():
        raise UsageError(f"metadata 文件不存在或不是文件: {args.metadata}")
    material_root_raw = Path(args.material_root).expanduser()
    if not material_root_raw.is_dir():
        raise UsageError(f"material-root 不是已存在目录: {args.material_root}")
    material_root = real_path(material_root_raw)

    metadata = load_metadata(metadata_path)
    doc = load_candidates_document(candidates_path)
    for item in doc.get("errors", []):
        warnings.append(
            {
                "code": "ADAPTER_" + (item.get("code") or "ERROR"),
                "message": item.get("message", ""),
                "path": item.get("path", ""),
            }
        )
    for item in doc.get("warnings", []):
        warnings.append(
            {
                "code": "ADAPTER_" + (item.get("code") or "WARNING"),
                "message": item.get("message", ""),
                "path": item.get("path", ""),
            }
        )
    candidate = select_candidate(doc, args.candidate_id)
    sample_id = text(metadata.get("id")) or candidate["candidate_id"]
    if not SAMPLE_ID_RE.match(sample_id):
        raise UsageError(
            f"样本 ID 非法: {sample_id!r}（必须匹配 {SAMPLE_ID_RE.pattern}）"
        )

    source = _resolve_source_values(meta=metadata, candidate=candidate, file_source=doc["source"], warnings=warnings)
    adapter = candidate.get("adapter") or doc.get("adapter") or "manual"
    adapter_version = candidate.get("adapter_version") or doc.get("adapter_version") or "unknown"

    materials = normalize_materials(candidate, material_root, warnings)
    plan_destinations(materials, warnings)
    mapping = build_path_mapping(materials)

    meta_original = validate_metadata_original(metadata)
    distribution = validate_metadata_distribution(metadata)
    meta_unpack = validate_metadata_unpack(metadata)
    original, _anchor_material, anchor_path, anchor_sha, anchor_size = build_original(
        meta_original, materials, warnings
    )
    unpack = build_unpack(meta_unpack, mapping, warnings)
    labels = load_labels(args, metadata, sample_id)
    map_label_paths(labels, mapping)  # 标签路径必须映射到 sample-dir 空间，否则 Gate E 拒绝

    values = _collect_values(metadata, candidate, lambda value: map_sample_path(value, mapping))
    candidate_type = text(candidate.get("candidate_type"))
    dataset_kind = text(candidate.get("dataset_kind"))
    if candidate_type == "synthetic" or dataset_kind == "synthetic":
        if values.get("partition") in PARTITIONS:
            raise UsageError(
                "合成来源（candidate_type=%r, dataset_kind=%r）不得写入真实分区 %r；"
                "IoTPwnBench 等合成样本只能用于 synthetic 回归"
                % (candidate_type, dataset_kind, values.get("partition"))
            )
    # metadata 来源优先；adapter 来源作为回填。
    values["source_url"] = text(metadata.get("source_url")) or source["repo_url"]
    values["acquired_at"] = values.get("acquired_at") or text(metadata.get("acquired_at"))
    if not values.get("source_url"):
        warnings.append(
            {
                "code": "SAMPLE_SOURCE_MISSING",
                "message": "样本 source 为空，bench_eval 真实契约将拒绝该样本",
                "path": "",
            }
        )
    elif not HTTP_RE.match(values["source_url"]):
        warnings.append(
            {
                "code": "SAMPLE_SOURCE_INVALID",
                "message": f"样本 source 不是 http(s) URL: {values['source_url']!r}",
                "path": "",
            }
        )
    arch = values.get("arch", "")
    if arch and arch not in ARCHES:
        warnings.append(
            {
                "code": "ARCH_INVALID",
                "message": f"arch 不在 Admission 允许集合: {arch!r}",
                "path": "",
            }
        )
    kind = values.get("kind", "")
    if kind and kind not in KINDS:
        warnings.append(
            {"code": "KIND_INVALID", "message": f"kind 非法: {kind!r}", "path": ""}
        )
    partition = values.get("partition", "")
    if partition and partition not in PARTITIONS:
        warnings.append(
            {
                "code": "PARTITION_INVALID",
                "message": f"partition 非法: {partition!r}",
                "path": "",
            }
        )
    for required_field in ("vendor", "model", "hardware", "firmware_version", "filesystem"):
        if not values.get(required_field):
            warnings.append(
                {
                    "code": "IDENTITY_FIELD_MISSING",
                    "message": f"metadata 缺少固件身份字段: {required_field}",
                    "path": "",
                }
            )
    if not values.get("authorization"):
        warnings.append(
            {
                "code": "AUTHORIZATION_MISSING",
                "message": "metadata 缺少 authorization，Admission Gate B 将阻断",
                "path": "",
            }
        )

    sample_dir = Path(args.sample_dir).expanduser()
    if sample_dir.name and sample_dir.name != sample_id:
        warnings.append(
            {
                "code": "SAMPLE_DIR_NAME_MISMATCH",
                "message": (
                    f"sample-dir 目录名 {sample_dir.name!r} 与 sample.id {sample_id!r} 不一致；"
                    "manifest 组装约定目录名=<sample.id>"
                ),
                "path": "",
            }
        )
    copy_enabled = bool(args.copy_materials) and bool(materials)
    sample_dir, existed_before = prepare_sample_dir(
        sample_dir, material_root, sample_id, bool(args.force)
    )
    try:
        if copy_enabled:
            inventory = copy_materials(sample_dir, materials)
        else:
            inventory = []
            if materials:
                warnings.append(
                    {
                        "code": "MATERIALS_NOT_COPIED",
                        "message": "未指定 --copy-materials，样本目录不含固件材料，Admission 将判为不可评估",
                        "path": "",
                    }
                )
        ingested_at = utc_now()
        provenance = build_provenance(
            sample_id=sample_id,
            candidate=candidate,
            source=source,
            original=original,
            meta=metadata,
            distribution=distribution,
            materials=materials,
            copy_enabled=copy_enabled,
            ingested_at=ingested_at,
            adapter=adapter,
            adapter_version=adapter_version,
            warnings=warnings,
        )
        sample = build_sample(
            sample_id=sample_id,
            meta=metadata,
            candidate=candidate,
            values=values,
            inventory=inventory,
            labels=labels,
            original=original,
            unpack=unpack,
            distribution=distribution,
            anchor_path=anchor_path,
            anchor_sha=anchor_sha,
            anchor_size=anchor_size,
        )
        inventory_doc = {
            "schema": SCHEMA_INVENTORY,
            "sample_id": sample_id,
            "generated_at": ingested_at,
            "copy_materials": copy_enabled,
            "files": inventory,
        }
        labels_doc = {
            "schema": SCHEMA_LABELS,
            "sample_id": sample_id,
            "labels": labels,
        }
        write_json_file(sample_dir / "inventory" / "files.json", inventory_doc)
        write_json_file(sample_dir / "labels" / "labels.json", labels_doc)
        sample_sha = _write_json_and_hash(sample_dir / "sample.json", sample)
        write_json_file(sample_dir / "provenance.json", provenance)
        admission = {
            "schema": SCHEMA_ADMISSION,
            "sample_id": sample_id,
            "sample_sha256": sample_sha,
            "status": "staging",
            "evaluated_at": None,
            "reviewer": None,
            "public_repo": False,
            "gates": [],
            "blocking_codes": [],
            "warnings": [
                f"{item.get('code', '')}: {item.get('message', '')}".strip(": ")
                for item in warnings
            ],
            "notes": "ingest 完成，尚未执行 Admission evaluate",
        }
        write_json_file(sample_dir / "admission.json", admission)
        try:
            (sample_dir / MARKER_NAME).unlink()
        except OSError:
            pass
    except BaseException:
        rollback_sample_dir(sample_dir, existed_before)
        raise

    if not args.quiet:
        print(f"[{TOOL_NAME}] ingest 完成: sample={sample_id} candidate={candidate['candidate_id']}")
        print(f"[{TOOL_NAME}] sample-dir={sample_dir}")
        print(
            f"[{TOOL_NAME}] 材料={len(materials)} 个 文件={len(inventory)} 个 复制={'是' if copy_enabled else '否'}"
        )
        print(f"[{TOOL_NAME}] 原始固件 sha256={original['sha256']} size={original['size']}")
        print(f"[{TOOL_NAME}] 标签={len(labels)} 条 警告={len(warnings)} 条 status=staging")
        if warnings and args.verbose:
            for item in warnings:
                print(f"[{TOOL_NAME}]   - {item.get('code')}: {item.get('message')}")
        print(
            f"[{TOOL_NAME}] 下一步: python scripts/bench_admission.py evaluate --sample-dir {sample_dir} --out {sample_dir / 'admission.json'} --reviewer <复核人>"
        )
    return EXIT_OK


def _write_json_and_hash(path: Path, payload: Any) -> str:
    """写 JSON 并返回文件字节的 sha256（Admission 用它做样本快照锚点）。"""
    write_json_file(path, payload)
    digest = hashlib.sha256()
    try:
        digest.update(path.read_bytes())
    except OSError as exc:
        raise ConflictError(f"读取刚写入的文件失败: {path} ({exc})") from exc
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "Ingest 层：把本地 source-candidates/1.0 选中的候选材料复制到 staging 样本目录，"
            "生成 sample.json / provenance.json / inventory/files.json / labels/labels.json / "
            "admission.json（初始 status=staging）。不下载、不解包、不执行任何材料。"
        ),
        epilog=(
            "退出码: 0 成功; 2 用法或读取错误; 3 已存在冲突或完整性冲突。\n"
            "示例: python scripts/bench_firmware_ingest.py "
            "--candidates candidates.json --candidate-id IVB-0123456789abcdef "
            "--material-root ../repo --sample-dir staging/RF-0001 "
            "--metadata metadata.json --copy-materials"
        ),
    )
    parser.add_argument(
        "--candidates",
        required=True,
        help="source-candidates/1.0 或 bench-source-candidates/1.0 JSON（也可为单个 candidate 对象）",
    )
    parser.add_argument(
        "--candidate-id",
        default="",
        help="要 ingest 的 candidate ID；候选文件只有一个时可省略",
    )
    parser.add_argument(
        "--material-root",
        required=True,
        help="adapter 扫描的本地仓库根；候选材料路径均相对该目录",
    )
    parser.add_argument(
        "--sample-dir",
        required=True,
        help="staging 样本目录（例如 assets/bench/real/staging/RF-0001）",
    )
    parser.add_argument(
        "--metadata",
        required=True,
        help="样本元数据 JSON（id/vendor/model/hardware/... 字段）",
    )
    parser.add_argument(
        "--labels",
        default="",
        help="可选 bench-labels/1.0 标签文件；缺省时使用 metadata.labels（空数组合法）",
    )
    parser.add_argument(
        "--copy-materials",
        action="store_true",
        help="复制候选材料到 sample-dir（默认只计算 hash，不复制）",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="允许覆盖已有 ingest 产物目录（拒绝覆盖非 ingest 目录）",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="输出完整 warning 明细",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="成功时不输出摘要",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run_ingest(args)
    except UsageError as exc:
        print(f"[{TOOL_NAME}] 用法错误: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except ConflictError as exc:
        print(f"[{TOOL_NAME}] 冲突: {exc}", file=sys.stderr)
        return EXIT_CONFLICT
    except OSError as exc:
        print(f"[{TOOL_NAME}] 文件系统错误: {exc}", file=sys.stderr)
        return EXIT_CONFLICT
    except BrokenPipeError:
        return EXIT_CONFLICT


if __name__ == "__main__":
    sys.exit(main())
