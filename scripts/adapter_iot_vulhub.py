#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""IoT-vulhub Source Adapter（M1）。

按本地 IoT-vulhub 风格仓库的“顶层漏洞目录”扫描：每个顶层目录是一个候选，
目录内所有普通文件按 firmware/rootfs/binary/poc/exp/emulation_config/
documentation/unknown 分类并流式记录 SHA256 与大小。

约束与取舍
----------
* 只读、离线：不执行目录里的脚本/二进制，不调用 git、不联网；
* 不假定每个条目都有原始固件：没有 firmware/rootfs/binary 材料时
  firmware_present=false、reproduction_case_only=true；
* 不把 poc/exp/文档/仿真配置当作固件证据；
* 来源 repo_url/commit 只从 .git/config 与 .git/HEAD 文本读取，读不到就留空并
  写 warning；路径越界、链接逃逸、文件超限记 errors[]，不伪造数据、不崩溃。

用法::

    python adapter_iot_vulhub.py scan --repo PATH --out PATH [--repo-url URL]
    python adapter_iot_vulhub.py scan --repo PATH --json [--repo-url URL]

退出码：0 成功（允许记录 per-file 错误）；1 契约校验失败/意外；2 用法或 IO。
"""
from __future__ import annotations

import os
import sys
from typing import Any, Dict, List, Optional, Sequence, Set

import bench_source_common as common
from bench_source_common import (
    DEFAULT_MAX_FILE_BYTES,
    MATERIAL_KINDS,
    SourceError,
    build_material_entry,
    build_source_document,
    is_link_like,
    iter_repo_files,
    make_candidate,
    make_candidate_id,
    posix_path,
    resolve_source,
    run_adapter_cli,
    warning_entry,
)

ADAPTER_NAME = "iot-vulhub"
ADAPTER_VERSION = "1.0"
MAX_ROOT_WARNINGS = 20


def _top_level_dirs(root: str, warnings: List[Dict[str, Any]],
                    errors: List[Dict[str, Any]]) -> List[str]:
    """列出顶层候选目录；拒绝链接/junction 与隐藏目录，根文件只记 warning。"""
    absolute_root = os.path.abspath(root)
    try:
        entries = sorted(os.scandir(absolute_root), key=lambda item: item.name)
    except OSError as exc:
        errors.append(common.error_entry("REPO_UNREADABLE",
                                         "无法读取仓库根目录: " + str(exc)))
        return []
    directories: List[str] = []
    root_warnings = 0
    for entry in entries:
        if entry.name.startswith("."):
            continue
        rel = posix_path(entry.name)
        try:
            link_like = is_link_like(entry.path)
            is_dir = entry.is_dir(follow_symlinks=False)
        except OSError as exc:
            errors.append(common.error_entry("ENTRY_UNREADABLE",
                                             "无法读取目录项: " + str(exc), rel))
            continue
        if link_like:
            warnings.append(warning_entry(
                "SYMLINK_SKIPPED", "顶层目录是符号链接/junction，已跳过", rel))
            continue
        if is_dir:
            directories.append(rel)
            continue
        if root_warnings < MAX_ROOT_WARNINGS:
            warnings.append(warning_entry(
                "ROOT_FILE_IGNORED",
                "仓库根目录下的文件不属于任何顶层漏洞目录，已忽略", rel))
            root_warnings += 1
    return directories


def _candidate_files(root: str, dir_rel: str,
                     warnings: List[Dict[str, Any]]) -> List[str]:
    def on_warning(code: str, message: str, path: str) -> None:
        warnings.append(warning_entry(code, message, path))

    return sorted(iter_repo_files(root, base_rel=dir_rel, on_warning=on_warning))


def build_candidate(root: str, dir_rel: str, *, max_bytes: int,
                    warnings: List[Dict[str, Any]],
                    errors: List[Dict[str, Any]]) -> Dict[str, Any]:
    """扫描一个顶层漏洞目录：材料分类、hash、固件证据判定。"""
    materials: List[Dict[str, Any]] = []
    kind_counts: Dict[str, int] = {}
    for rel in _candidate_files(root, dir_rel, warnings):
        try:
            entry = build_material_entry(root, rel, None, max_bytes=max_bytes)
        except SourceError as exc:
            errors.append(exc.as_entry(rel))
            continue
        materials.append(entry)
        kind = entry["kind"]
        kind_counts[kind] = kind_counts.get(kind, 0) + 1
    notes = [
        "顶层漏洞目录: " + dir_rel,
        "材料文件: %d" % len(materials),
    ]
    if not materials:
        notes.append("目录内没有可读材料，按无固件案例记录")
    extra = {
        "material_kinds": {kind: kind_counts[kind]
                           for kind in MATERIAL_KINDS if kind_counts.get(kind)},
        "detail_path": "",
    }
    return make_candidate(
        candidate_id=make_candidate_id(ADAPTER_NAME, dir_rel),
        source_path=dir_rel,
        title=dir_rel,
        materials=common.dedupe_materials(materials),
        labels=["source:iot-vulhub"],
        notes=notes,
        extra=extra,
    )


def scan(*, root: str, repo_url: Optional[str] = None,
         max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> Dict[str, Any]:
    """扫描本地 IoT-vulhub 风格仓库，返回 bench-source-candidates/1.0 文档。"""
    warnings: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []

    def on_warning(code: str, message: str, path: str) -> None:
        warnings.append(warning_entry(code, message, path))

    source = resolve_source(root, repo_url, on_warning)
    top_dirs = _top_level_dirs(root, warnings, errors)
    if not top_dirs:
        warnings.append(warning_entry(
            "NO_TOP_LEVEL_DIRS", "仓库中没有可扫描的顶层漏洞目录", ""))
    candidates: List[Dict[str, Any]] = []
    used_ids: Set[str] = set()
    for dir_rel in top_dirs:
        try:
            candidate = build_candidate(root, dir_rel, max_bytes=max_bytes,
                                        warnings=warnings, errors=errors)
        except SourceError as exc:
            errors.append(exc.as_entry(dir_rel))
            continue
        candidate_id = candidate["candidate_id"]
        if candidate_id in used_ids:
            suffix = 2
            while (candidate_id + "-" + str(suffix)) in used_ids:
                suffix += 1
            candidate["candidate_id"] = candidate_id + "-" + str(suffix)
        used_ids.add(candidate["candidate_id"])
        candidates.append(candidate)
    candidates.sort(key=lambda item: item.get("source_path", ""))
    document = build_source_document(
        adapter=ADAPTER_NAME,
        source=source,
        candidates=candidates,
        warnings=warnings,
        errors=errors,
        adapter_version=ADAPTER_VERSION,
        extra={
            "scan": {
                "top_level_dirs": len(top_dirs),
                "max_file_bytes": int(max_bytes),
            },
        },
    )
    return document


def main(argv: Optional[Sequence[str]] = None) -> int:
    return run_adapter_cli(
        prog="adapter_iot_vulhub.py",
        description="IoT-vulhub Source Adapter：按顶层漏洞目录盘点材料并输出候选 JSON（只读、不联网、不执行脚本）",
        scan=scan,
        argv=argv,
    )


if __name__ == "__main__":
    sys.exit(main())
