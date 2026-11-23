#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""IoTPwnBench Source Adapter（M2）。

扫描本地 IoTPwnBench 风格仓库，把每个合成基准用例登记为候选，输出
bench-source-candidates/1.0 JSON。

为什么单独做适配器
------------------
IoTPwnBench 是合成固件回归集，不是厂商真实固件。它的样本只能进入
synthetic 分区，**不得计入 Real Precision / Recall / F1 / FPR**。因此本
适配器在顶层文档写 dataset.kind=synthetic、real_metrics_eligible=false，
并在每个候选写 candidate_type=synthetic、labels 含 dataset:synthetic。

只读边界
--------
* 不联网、不执行 git、不运行仓库里的构建脚本、PoC、EXP 或固件；
* 只读取普通文件并流式计算 SHA256；
* 不伪造 CVE、CWE、架构、构建配置或 twin 关系；这些字段一律放在
  source_reported 下，表示“来源所述”，不是独立复核结论；
* 没有 firmware/rootfs/binary 的目录登记为 case-only，不当作固件样本；
* 解析失败、路径越界、链接逃逸、文件超限写 warnings/errors，不中断扫描。

布局假设
--------
默认把仓库顶层目录当作用例；若顶层是常见容器目录（cases、benchmarks、
samples、dataset 等），则下钻一层。该假设写在 --help 与输出 scan.layout
中，不做静默猜测。

用法::

    python adapter_iotpwnbench.py scan --repo PATH --out PATH [--repo-url URL]
    python adapter_iotpwnbench.py scan --repo PATH --json [--repo-url URL]

退出码：0 成功（允许记录 per-case 错误）；1 契约校验失败/意外；2 用法或 IO。
"""
from __future__ import annotations

import os
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import bench_source_common as common
from bench_source_common import (
    DEFAULT_MAX_FILE_BYTES,
    SourceError,
    build_material_entry,
    build_source_document,
    is_link_like,
    iter_repo_files,
    load_restricted_yaml_file,
    make_candidate,
    make_candidate_id,
    posix_path,
    resolve_source,
    run_adapter_cli,
    warning_entry,
)

ADAPTER_NAME = "iotpwnbench"
ADAPTER_VERSION = "1.0"
CONTAINER_DIRS = frozenset({
    "case", "cases", "benchmark", "benchmarks", "sample", "samples",
    "dataset", "datasets",
})
METADATA_FILES = (
    "metadata.yml", "metadata.yaml", "meta.yml", "meta.yaml",
    "case.yml", "case.yaml", "benchmark.yml", "benchmark.yaml",
    "info.yml", "info.yaml", "config.yml", "config.yaml",
)
FIRMWARE_KINDS = frozenset({"firmware", "rootfs", "binary"})
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
MAX_SKIP_WARNINGS = 20

VARIANT_SEGMENTS = {
    "vuln": "vulnerable",
    "vulnerable": "vulnerable",
    "fixed": "fixed",
    "fix": "fixed",
    "patched": "fixed",
    "patch": "fixed",
    "safe": "safe",
}
ROLE_KEYS = ("variant", "role", "kind", "build_type")
CVE_KEYS = ("cve", "cve_id", "cve_ids", "cve_list", "cves")
CWE_KEYS = ("cwe", "cwe_id", "cwe_ids", "cwe_list", "cwes")
ARCH_KEYS = ("architecture", "arch", "target_arch", "cpu")
TOOLCHAIN_KEYS = ("toolchain", "build_toolchain", "compiler", "sdk")
TWIN_KEYS = ("twin", "pair", "family", "twin_group", "case_family")
BUILD_KEYS = ("build", "build_config", "build_script", "build_command")


def _flatten_text(value: Any) -> List[str]:
    result: List[str] = []
    seen: Set[str] = set()

    def visit(item: Any, depth: int) -> None:
        if depth > 6:
            return
        if isinstance(item, str):
            text = item.strip()
            if text and text not in seen:
                seen.add(text)
                result.append(text)
            return
        if isinstance(item, (int, float)) and not isinstance(item, bool):
            text = str(item)
            if text not in seen:
                seen.add(text)
                result.append(text)
            return
        if isinstance(item, (list, tuple)):
            for child in item:
                visit(child, depth + 1)
            return
        if isinstance(item, dict):
            for child in item.values():
                visit(child, depth + 1)

    visit(value, 0)
    return result


def _lookup(mapping: Dict[str, Any], keys: Sequence[str]) -> Any:
    lowered: Dict[str, Any] = {}
    for key, value in mapping.items():
        if isinstance(key, str):
            lowered[key.strip().lower()] = value
    for key in keys:
        if key in lowered and lowered[key] not in (None, "", [], {}):
            return lowered[key]
    return None


def _pick_text(mapping: Dict[str, Any], keys: Sequence[str]) -> str:
    for value in _flatten_text(_lookup(mapping, keys)):
        if value:
            return value
    return ""


def _pick_list(mapping: Dict[str, Any], keys: Sequence[str]) -> List[str]:
    return _flatten_text(_lookup(mapping, keys))


def _normalize_role(value: str) -> str:
    text = value.strip().lower()
    if text in ("vuln", "vulnerable", "buggy", "bad"):
        return "vulnerable"
    if text in ("fixed", "fix", "patched", "patch", "safe", "good"):
        return "fixed"
    return ""


def _load_metadata(case_dir: str, case_rel: str,
                   warnings: List[Dict[str, Any]],
                   errors: List[Dict[str, Any]]) -> Tuple[Dict[str, Any], str]:
    for name in METADATA_FILES:
        path = os.path.join(case_dir, name)
        if not os.path.isfile(path):
            continue
        rel = posix_path((case_rel + "/" if case_rel else "") + name)
        if is_link_like(path):
            errors.append(common.error_entry(
                "SYMLINK_REJECTED", "元数据文件是符号链接/junction，已拒绝", rel))
            return {}, ""
        try:
            document = load_restricted_yaml_file(path)
        except SourceError as exc:
            warnings.append(warning_entry(
                "METADATA_PARSE_FAILED", "元数据解析失败，按无元数据继续: " + str(exc), rel))
            return {}, rel
        if not isinstance(document, dict):
            warnings.append(warning_entry(
                "METADATA_NOT_MAPPING", "元数据顶层不是映射，已忽略", rel))
            return {}, rel
        return document, rel
    return {}, ""


def _build_config_files(root: str, case_rel: str) -> List[str]:
    result: List[str] = []
    absolute = os.path.join(os.path.abspath(root), *case_rel.split("/")) if case_rel         else os.path.abspath(root)
    try:
        entries = sorted(os.scandir(absolute), key=lambda item: item.name)
    except OSError:
        return result
    for entry in entries:
        try:
            if is_link_like(entry.path) or not entry.is_file(follow_symlinks=False):
                continue
        except OSError:
            continue
        lowered = entry.name.lower()
        if (lowered in ("makefile", "dockerfile", "build.sh", "build", "cmakelists.txt")
                or lowered.endswith((".mk", ".cmake"))):
            result.append(posix_path((case_rel + "/" if case_rel else "") + entry.name))
    return result


def _variants(materials: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for material in materials:
        parts = posix_path(material.get("path", "")).lower().split("/")
        for part in parts[:-1]:
            role = VARIANT_SEGMENTS.get(part)
            if role:
                counts[role] = counts.get(role, 0) + 1
                break
    return {key: counts[key] for key in ("vulnerable", "fixed", "safe") if counts.get(key)}


def _scan_case(root: str, case_rel: str, *, max_bytes: int,
               warnings: List[Dict[str, Any]],
               errors: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    case_dir = common.safe_repo_path(root, case_rel, must_exist=True)
    if is_link_like(case_dir):
        errors.append(common.error_entry(
            "SYMLINK_REJECTED", "用例目录是符号链接/junction，已拒绝", case_rel))
        return None

    def on_warning(code: str, message: str, path: str) -> None:
        warnings.append(warning_entry(code, message, path))

    materials: List[Dict[str, Any]] = []
    kind_counts: Dict[str, int] = {}
    for rel in sorted(iter_repo_files(root, base_rel=case_rel, on_warning=on_warning)):
        try:
            entry = build_material_entry(root, rel, None, max_bytes=max_bytes)
        except SourceError as exc:
            errors.append(exc.as_entry(rel))
            continue
        materials.append(entry)
        kind_counts[entry["kind"]] = kind_counts.get(entry["kind"], 0) + 1

    metadata, metadata_rel = _load_metadata(case_dir, case_rel, warnings, errors)
    cves = _pick_list(metadata, CVE_KEYS)
    name_cves = [match.group(0).upper() for match in CVE_RE.finditer(case_rel)]
    for cve in name_cves:
        if cve not in cves:
            cves.append(cve)
    cwes = _pick_list(metadata, CWE_KEYS)
    arch = _pick_text(metadata, ARCH_KEYS)
    toolchain = _pick_text(metadata, TOOLCHAIN_KEYS)
    twin_group = _pick_text(metadata, TWIN_KEYS)
    role = _normalize_role(_pick_text(metadata, ROLE_KEYS))
    variants = _variants(materials)
    firmware_present = any(kind in FIRMWARE_KINDS for kind in kind_counts)
    name = os.path.basename(case_rel.rstrip("/"))

    if not firmware_present and not (metadata or cves or cwes):
        if len(warnings) < MAX_SKIP_WARNINGS:
            warnings.append(warning_entry(
                "CASE_SKIPPED_NO_FIRMWARE",
                "目录没有 firmware/rootfs/binary，也没有可识别元数据；未登记为候选",
                case_rel))
        return None

    notes = [
        "合成基准用例；不得计入真实固件指标",
        "材料文件: %d" % len(materials),
    ]
    if not firmware_present:
        notes.append("没有 firmware/rootfs/binary：按 case-only 记录，不是固件样本")
    if metadata_rel:
        notes.append("元数据: " + metadata_rel)

    extra: Dict[str, Any] = {
        "candidate_type": "synthetic",
        "dataset_kind": "synthetic",
        "real_metrics_eligible": False,
        "source_reported": {
            "cve": cves,
            "cwe": cwes,
            "architecture": arch,
            "toolchain": toolchain,
            "metadata_files": [metadata_rel] if metadata_rel else [],
        },
        "material_kinds": {kind: kind_counts[kind] for kind in sorted(kind_counts)},
        "build_config_files": _build_config_files(root, case_rel),
        "build_executed": False,
    }
    if variants:
        extra["variants"] = variants
        extra["twin"] = {
            "group": twin_group or name,
            "role": role or "unknown",
            "source_reported": True,
        }
    elif role:
        extra["twin"] = {"group": twin_group or name, "role": role,
                         "source_reported": True}

    return make_candidate(
        candidate_id=make_candidate_id(ADAPTER_NAME, case_rel),
        source_path=case_rel,
        title=name or case_rel,
        materials=materials,
        labels=["dataset:synthetic", "source:iotpwnbench"],
        notes=notes,
        extra=extra,
    )


def _candidate_dirs(root: str, warnings: List[Dict[str, Any]],
                    errors: List[Dict[str, Any]]) -> Tuple[List[str], str]:
    absolute_root = os.path.abspath(root)
    try:
        entries = sorted(os.scandir(absolute_root), key=lambda item: item.name)
    except OSError as exc:
        errors.append(common.error_entry("REPO_UNREADABLE", "无法读取仓库根目录: " + str(exc)))
        return [], "top-level"
    result: List[str] = []
    layout = "top-level"
    skipped = 0
    for entry in entries:
        if entry.name.startswith("."):
            continue
        rel = posix_path(entry.name)
        try:
            if is_link_like(entry.path):
                warnings.append(warning_entry(
                    "SYMLINK_SKIPPED", "顶层目录是符号链接/junction，已跳过", rel))
                continue
            is_dir = entry.is_dir(follow_symlinks=False)
        except OSError as exc:
            errors.append(common.error_entry(
                "ENTRY_UNREADABLE", "无法读取目录项: " + str(exc), rel))
            continue
        if not is_dir:
            if skipped < MAX_SKIP_WARNINGS:
                warnings.append(warning_entry(
                    "ROOT_FILE_IGNORED", "仓库根目录文件不属于任何用例，已忽略", rel))
                skipped += 1
            continue
        if entry.name.lower() in CONTAINER_DIRS:
            layout = "container/" + entry.name.lower()
            try:
                children = sorted(os.scandir(entry.path), key=lambda item: item.name)
            except OSError as exc:
                errors.append(common.error_entry(
                    "CONTAINER_UNREADABLE", "无法读取容器目录: " + str(exc), rel))
                continue
            for child in children:
                if child.name.startswith("."):
                    continue
                child_rel = rel + "/" + posix_path(child.name)
                try:
                    if is_link_like(child.path):
                        warnings.append(warning_entry(
                            "SYMLINK_SKIPPED", "用例目录是符号链接/junction，已跳过",
                            child_rel))
                        continue
                    if child.is_dir(follow_symlinks=False):
                        result.append(child_rel)
                except OSError as exc:
                    errors.append(common.error_entry(
                        "ENTRY_UNREADABLE", "无法读取用例目录: " + str(exc), child_rel))
            continue
        result.append(rel)
    return sorted(set(result)), layout


def scan(*, root: str, repo_url: Optional[str] = None,
         max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> Dict[str, Any]:
    warnings: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []

    def on_warning(code: str, message: str, path: str) -> None:
        warnings.append(warning_entry(code, message, path))

    source = resolve_source(root, repo_url, on_warning)
    candidates: List[Dict[str, Any]] = []
    used_ids: Set[str] = set()
    dirs, layout = _candidate_dirs(root, warnings, errors)
    for case_rel in dirs:
        try:
            candidate = _scan_case(root, case_rel, max_bytes=max_bytes,
                                   warnings=warnings, errors=errors)
        except (SourceError, OSError) as exc:
            errors.append(common.error_entry(
                "CASE_UNREADABLE", "无法扫描用例: " + str(exc), case_rel))
            continue
        if candidate is None:
            continue
        candidate_id = candidate["candidate_id"]
        if candidate_id in used_ids:
            suffix = 2
            while (candidate_id + "-" + str(suffix)) in used_ids:
                suffix += 1
            candidate["candidate_id"] = candidate_id + "-" + str(suffix)
        used_ids.add(candidate["candidate_id"])
        candidates.append(candidate)

    if not candidates:
        warnings.append(warning_entry(
            "NO_CASES", "没有发现可登记的合成用例", ""))
    candidates.sort(key=lambda item: item.get("source_path", ""))
    return build_source_document(
        adapter=ADAPTER_NAME,
        source=source,
        candidates=candidates,
        warnings=warnings,
        errors=errors,
        adapter_version=ADAPTER_VERSION,
        extra={
            "dataset": {
                "kind": "synthetic",
                "name": "IoTPwnBench",
                "partition": "synthetic-dev",
                "real_metrics_eligible": False,
                "note": "合成基准只能用于回归与 CWE 覆盖，不得计入真实固件指标",
            },
            "scan": {
                "layout": layout,
                "candidate_dirs": len(dirs),
                "max_file_bytes": int(max_bytes),
            },
        },
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    return run_adapter_cli(
        prog="adapter_iotpwnbench.py",
        description="IoTPwnBench Source Adapter：登记合成用例与 twin 关系（只读、不联网、不执行构建）",
        scan=scan,
        argv=argv,
    )


if __name__ == "__main__":
    sys.exit(main())
