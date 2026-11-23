#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""IoTVulBench Source Adapter（M1）。

递归查找本地 IoTVulBench 风格仓库里的 detail.yml，用受限 YAML 解析器读取常见
字段，把固件/rootfs/二进制/PoC/EXP/仿真配置/文档分类为 materials，输出
bench-source-candidates/1.0 JSON。

本适配器只做只读盘点与证据记录：
* 不联网、不执行 git、不运行 PoC/EXP 或任何仓库脚本；
* 不伪造来源、hash、版本与许可，缺失就留空并写 warning；
* 没有 firmware/rootfs/binary 材料时 firmware_present=false、
  reproduction_case_only=true（无固件案例，不是“已确认漏洞”）；
* 解析失败、路径越界、链接逃逸、文件超限都记入 errors[]，不中断扫描。

用法::

    python adapter_iotvulbench.py scan --repo PATH --out PATH [--repo-url URL]
    python adapter_iotvulbench.py scan --repo PATH --json [--repo-url URL]

退出码：0 成功（允许记录 per-candidate 错误）；1 契约校验失败/意外；2 用法或 IO。
"""
from __future__ import annotations

import argparse
import os
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import bench_source_common as common
from bench_source_common import (
    DEFAULT_MAX_FILE_BYTES,
    EXTERNAL_REF_RE,
    MATERIAL_KINDS,
    PathSafetyError,
    SourceError,
    build_material_entry,
    build_source_document,
    canonical_root,
    dedupe_materials,
    error_entry,
    guess_material_kind,
    iter_repo_files,
    load_restricted_yaml_file,
    make_candidate,
    make_candidate_id,
    normalize_material_kind,
    posix_path,
    resolve_source,
    run_adapter_cli,
    sniff_material_kind,
    to_repo_rel,
    warning_entry,
)

ADAPTER_NAME = "iotvulbench"
ADAPTER_VERSION = "1.0"
DETAIL_FILENAMES = ("detail.yml", "detail.yaml")

#: detail.yml 常见字段别名（全部大小写不敏感；缺字段不报错）。
TITLE_KEYS = ("name", "title", "vuln_name", "vulnerability", "issue")
VENDOR_KEYS = ("vendor", "manufacturer", "brand", "company", "vendor_name")
MODEL_KEYS = ("model", "device", "device_model", "product", "hardware",
              "device_name")
VERSION_KEYS = ("firmware_version", "version", "fw_version", "firmware_ver",
                "release")
DESCRIPTION_KEYS = ("description", "detail", "summary", "info", "abstract")
CVE_KEYS = ("cve", "cve_id", "cve_ids", "cve_list", "cves")
CWE_KEYS = ("cwe", "cwe_id", "cwe_ids", "cwe_list", "cwes")
FIRMWARE_KEYS = ("firmware", "firmware_path", "firmware_file", "firmware_image",
                 "firmware_url", "image", "img", "bin", "binary", "flash",
                 "rom", "fw")
ROOTFS_KEYS = ("rootfs", "rootfs_path", "filesystem", "squashfs", "fs",
               "rootfs_file")
BINARY_KEYS = ("binary_path", "binary_file", "elf", "executable")
PAYLOAD_KEYS = ("payload", "payload_path", "payload_file")
POC_KEYS = ("poc", "poc_path", "poc_file", "poc_script")
EXP_KEYS = ("exp", "exp_path", "exp_file", "exploit", "exploit_path",
            "exploit_file")
EMULATION_KEYS = ("emulation", "emulation_config", "emulate", "qemu", "qiling",
                  "firmadyne", "run_script", "docker", "environment")
DOC_KEYS = ("documentation", "doc", "docs", "writeup", "report", "reference",
            "references", "advisory")

#: 带这些字段名的路径按类别解释（字段名优先于扩展名猜测）。
_FIELD_KIND_HINTS: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (ROOTFS_KEYS, "rootfs"),
    (FIRMWARE_KEYS, "firmware"),
    (BINARY_KEYS, "binary"),
    (POC_KEYS, "poc"),
    (EXP_KEYS, "exp"),
    (EMULATION_KEYS, "emulation_config"),
    (DOC_KEYS, "documentation"),
    (PAYLOAD_KEYS, "exp"),
)


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return ""


def _flatten_text(value: Any) -> List[str]:
    """把标量/列表/嵌套 map 摊平成去重后的字符串列表（保序）。"""
    result: List[str] = []
    seen: Set[str] = set()

    def visit(item: Any, depth: int) -> None:
        if depth > 8:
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
        if isinstance(item, list) or isinstance(item, tuple):
            for child in item:
                visit(child, depth + 1)
            return
        if isinstance(item, dict):
            for child in item.values():
                visit(child, depth + 1)

    visit(value, 0)
    return result


def _map_lookup(mapping: Dict[str, Any], keys: Sequence[str]) -> Any:
    if not isinstance(mapping, dict):
        return None
    lowered: Dict[str, Any] = {}
    for key, value in mapping.items():
        if isinstance(key, str):
            lowered[key.strip().lower()] = value
    for key in keys:
        if key in lowered and lowered[key] not in (None, "", [], {}):
            return lowered[key]
    return None


def _pick_text(mapping: Dict[str, Any], keys: Sequence[str]) -> str:
    for value in _flatten_text(_map_lookup(mapping, keys)):
        if value and not EXTERNAL_REF_RE.match(value):
            return value
    return ""


def _pick_list(mapping: Dict[str, Any], keys: Sequence[str]) -> List[str]:
    values = _flatten_text(_map_lookup(mapping, keys))
    return [value for value in values if value]


def _field_kind(field_name: str) -> str:
    lowered = field_name.strip().lower()
    for names, kind in _FIELD_KIND_HINTS:
        if lowered in names:
            return kind
    return "unknown"


def _looks_like_local_reference(value: str) -> bool:
    """只有本地相对路径才当作材料；URL、容量字符串、纯版本号等一律忽略。"""
    text = value.strip()
    if not text or len(text) > 512:
        return False
    if EXTERNAL_REF_RE.match(text):
        return False
    if any(char in text for char in "\x00\r\n"):
        return False
    lowered = text.lower()
    if lowered in ("true", "false", "null", "none", "n/a", "unknown"):
        return False
    if "/" not in text and "\\" not in text:
        lower_name = lowered
        if not any(lower_name.endswith(ext) for ext in (
                ".bin", ".img", ".bin.gz", ".tar", ".gz", ".tgz", ".xz",
                ".zip", ".7z", ".squashfs", ".cramfs", ".jffs2", ".ubifs",
                ".ubi", ".elf", ".so", ".ko", ".py", ".sh", ".txt", ".md",
                ".pdf", ".json", ".yml", ".yaml", ".cfg", ".conf", ".hex",
                ".rom", ".trx", ".chk", ".fd", ".cpio", ".ext2", ".ext4")):
            return False
    return True


def _resolve_declared(root: str, base_rel: str, raw_path: str,
                      errors: List[Dict[str, Any]]) -> Optional[str]:
    """把 detail.yml 声明的路径安全解析为仓库相对路径（普通文件或目录）。"""
    text = raw_path.strip().replace("\\", "/")
    if not text:
        return None
    try:
        normalized = to_repo_rel(text)
    except SourceError as exc:
        errors.append(exc.as_entry(text))
        return None
    candidates: List[str] = []
    if base_rel:
        combined = base_rel + "/" + normalized
        try:
            candidates.append(to_repo_rel(combined))
        except SourceError as exc:
            errors.append(exc.as_entry(combined))
    candidates.append(normalized)
    for rel in candidates:
        try:
            absolute = common.safe_repo_path(root, rel, must_exist=True)
        except PathSafetyError as exc:
            if exc.code == "PATH_NOT_FOUND":
                continue
            errors.append(exc.as_entry(rel))
            continue
        if common.is_link_like(absolute):
            errors.append(error_entry("SYMLINK_REJECTED",
                                      "材料路径经过符号链接/junction，已拒绝", rel))
            continue
        if os.path.isfile(absolute) or os.path.isdir(absolute):
            return rel
    return None


def _dir_has_detail(root: str, dir_rel: str) -> bool:
    absolute = os.path.join(os.path.abspath(root), *dir_rel.split("/")) if dir_rel \
        else os.path.abspath(root)
    for name in DETAIL_FILENAMES:
        if os.path.isfile(os.path.join(absolute, name)):
            return True
    return False


def _nested_detail_dirs(root: str, candidate_dirs: Sequence[str]) -> List[str]:
    """候选目录内部若还有属于别的候选的 detail.yml，就剪掉那棵子树。"""
    pruned: List[str] = []
    for directory in candidate_dirs:
        for other in candidate_dirs:
            if other == directory:
                continue
            if not directory:
                if other:
                    pruned.append(other)
            elif other.startswith(directory + "/"):
                pruned.append(other)
    return sorted(set(pruned))


def collect_candidate_files(root: str, dir_rel: str, all_detail_dirs: Sequence[str],
                            warnings: List[Dict[str, Any]]) -> List[str]:
    """收集候选目录内的普通文件（跳过嵌套候选目录、链接与特殊文件）。"""
    prune = _nested_detail_dirs(root, all_detail_dirs)

    def on_warning(code: str, message: str, path: str) -> None:
        warnings.append(warning_entry(code, message, path))

    files = list(iter_repo_files(root, base_rel=dir_rel, prune_rel_dirs=prune,
                                on_warning=on_warning))
    return sorted(files)


def infer_title(detail: Dict[str, Any], dir_rel: str, fallback: str) -> str:
    title = _pick_text(detail, TITLE_KEYS)
    if title:
        return title
    if dir_rel:
        return dir_rel.split("/")[-1]
    return fallback


def _declared_materials(root: str, base_rel: str, detail: Dict[str, Any], *,
                        max_bytes: int, warnings: List[Dict[str, Any]],
                        errors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """解析 detail.yml 显式声明的材料路径（固件/rootfs/二进制/PoC/EXP/仿真/文档）。

    声明路径相对 detail.yml 所在目录解析，也兼容相对仓库根目录的写法；
    指向目录时递归纳入其下普通文件；不存在只记 warning，路径逃逸/链接记 error。
    """
    materials: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    external_warnings = 0
    missing_warnings = 0
    for key, value in detail.items():
        if not isinstance(key, str):
            continue
        field_kind = _field_kind(key)
        if field_kind == "unknown":
            continue
        for raw in _flatten_text(value):
            if EXTERNAL_REF_RE.match(raw):
                if external_warnings < 20:
                    warnings.append(warning_entry(
                        "EXTERNAL_REF_IGNORED",
                        "字段 %s 引用外部 URL，未下载未访问: %s" % (key, raw[:200]),
                        base_rel))
                    external_warnings += 1
                continue
            if not _looks_like_local_reference(raw):
                continue
            rel = _resolve_declared(root, base_rel, raw, errors)
            if rel is None:
                if missing_warnings < 20:
                    warnings.append(warning_entry(
                        "DECLARED_PATH_NOT_FOUND",
                        "字段 %s 引用的本地路径不存在或已拒绝: %s" % (key, raw[:200]),
                        base_rel))
                    missing_warnings += 1
                continue
            absolute = os.path.join(os.path.abspath(root), *rel.split("/"))
            if os.path.isdir(absolute):
                def on_warning(code: str, message: str, path: str) -> None:
                    warnings.append(warning_entry(code, message, path))

                sub_files = sorted(iter_repo_files(root, base_rel=rel,
                                                   on_warning=on_warning))
                for sub_rel in sub_files:
                    if sub_rel in seen:
                        continue
                    try:
                        entry = build_material_entry(root, sub_rel, None,
                                                     max_bytes=max_bytes)
                    except SourceError as exc:
                        errors.append(exc.as_entry(sub_rel))
                        continue
                    seen.add(sub_rel)
                    materials.append(entry)
                continue
            if rel in seen:
                continue
            try:
                entry = build_material_entry(root, rel, field_kind,
                                             max_bytes=max_bytes)
            except SourceError as exc:
                errors.append(exc.as_entry(rel))
                continue
            seen.add(rel)
            materials.append(entry)
    return materials


def _sibling_materials(root: str, dir_rel: str, detail_rel: str,
                       all_detail_dirs: Sequence[str], *,
                       max_bytes: int, warnings: List[Dict[str, Any]],
                       errors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """把候选目录中的其余普通文件也纳入证据清单，逐个分类与流式 hash。"""
    materials: List[Dict[str, Any]] = []
    files = collect_candidate_files(root, dir_rel, all_detail_dirs, warnings)
    for rel in files:
        try:
            entry = build_material_entry(root, rel, None, max_bytes=max_bytes)
        except SourceError as exc:
            errors.append(exc.as_entry(rel))
            continue
        materials.append(entry)
    return materials


def build_candidate_from_detail(root: str, detail_rel: str, *,
                                all_detail_dirs: Sequence[str],
                                max_bytes: int,
                                warnings: List[Dict[str, Any]],
                                errors: List[Dict[str, Any]]) -> Dict[str, Any]:
    """由一个 detail.yml 生成候选记录；解析失败不崩溃，降级为目录证据。"""
    dir_rel = posix_path(os.path.dirname(detail_rel)).strip("/")
    if dir_rel == ".":
        dir_rel = ""
    absolute = os.path.join(os.path.abspath(root), *detail_rel.split("/"))
    notes: List[str] = ["detail.yml: " + detail_rel]
    detail: Dict[str, Any] = {}
    try:
        loaded = load_restricted_yaml_file(absolute)
    except SourceError as exc:
        errors.append(exc.as_entry(detail_rel))
        notes.append("detail.yml 解析失败，字段留空，仅按目录文件盘点")
        loaded = None
    if loaded is not None and not isinstance(loaded, dict):
        warnings.append(warning_entry("DETAIL_NOT_MAPPING",
                                      "detail.yml 顶层不是 map，已忽略其字段",
                                      detail_rel))
        loaded = None
    if isinstance(loaded, dict):
        detail = loaded
    elif not notes or "解析失败" not in notes[-1]:
        warnings.append(warning_entry("DETAIL_EMPTY", "detail.yml 为空", detail_rel))

    materials = _declared_materials(root, dir_rel, detail,
                                    max_bytes=max_bytes, warnings=warnings,
                                    errors=errors)
    seen: Set[str] = {entry["path"] for entry in materials}
    for entry in _sibling_materials(root, dir_rel, detail_rel, all_detail_dirs,
                                    max_bytes=max_bytes, warnings=warnings,
                                    errors=errors):
        if entry["path"] in seen:
            continue
        seen.add(entry["path"])
        materials.append(entry)

    title = infer_title(detail, dir_rel, fallback="IoTVulBench 候选")
    source_path = dir_rel if dir_rel else detail_rel
    extra: Dict[str, Any] = {
        "detail_path": detail_rel,
        "labels_source": "detail.yml",
    }
    vendor = _pick_text(detail, VENDOR_KEYS)
    model = _pick_text(detail, MODEL_KEYS)
    version = _pick_text(detail, VERSION_KEYS)
    description = _pick_text(detail, DESCRIPTION_KEYS)
    cve_values = _pick_list(detail, CVE_KEYS)
    cwe_values = _pick_list(detail, CWE_KEYS)
    if vendor:
        extra["vendor"] = vendor
    if model:
        extra["model"] = model
    if version:
        extra["firmware_version"] = version
    if description:
        extra["description"] = description[:4000]
    if cve_values:
        extra["cve"] = cve_values
    if cwe_values:
        extra["cwe"] = cwe_values
    labels = ["source:iotvulbench"]
    if dir_rel:
        notes.append("候选目录: " + dir_rel)
    candidate = make_candidate(
        candidate_id=make_candidate_id(ADAPTER_NAME, source_path),
        source_path=source_path,
        title=title,
        materials=dedupe_materials(materials),
        labels=labels,
        notes=notes,
        extra=extra,
    )
    return candidate


def _find_detail_files(root: str, warnings: List[Dict[str, Any]],
                       errors: List[Dict[str, Any]]) -> List[str]:
    def on_warning(code: str, message: str, path: str) -> None:
        warnings.append(warning_entry(code, message, path))

    files = sorted(iter_repo_files(root, on_warning=on_warning))
    details: List[str] = []
    for rel in files:
        name = rel.rsplit("/", 1)[-1].lower()
        if name in DETAIL_FILENAMES:
            details.append(rel)
    return details


def _preferred_details(detail_files: Sequence[str]) -> List[str]:
    """同一目录同时有 detail.yml 与 detail.yaml 时只取 detail.yml。"""
    by_dir: Dict[str, List[str]] = {}
    for rel in detail_files:
        directory = posix_path(os.path.dirname(rel)).strip("/")
        if directory == ".":
            directory = ""
        by_dir.setdefault(directory, []).append(rel)
    chosen: List[str] = []
    for directory in sorted(by_dir):
        group = sorted(by_dir[directory])
        preferred = next((rel for rel in group
                          if rel.rsplit("/", 1)[-1].lower() == "detail.yml"), None)
        chosen.append(preferred if preferred else group[0])
    return chosen


def scan(*, root: str, repo_url: Optional[str] = None,
         max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> Dict[str, Any]:
    """扫描本地 IoTVulBench 风格仓库，返回 bench-source-candidates/1.0 文档。"""
    warnings: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []

    def on_warning(code: str, message: str, path: str) -> None:
        warnings.append(warning_entry(code, message, path))

    source = resolve_source(root, repo_url, on_warning)
    detail_files = _preferred_details(_find_detail_files(root, warnings, errors))
    detail_dirs: List[str] = []
    for rel in detail_files:
        directory = posix_path(os.path.dirname(rel)).strip("/")
        detail_dirs.append("" if directory == "." else directory)
    if not detail_files:
        warnings.append(warning_entry(
            "NO_DETAIL_FILES", "仓库中未找到 detail.yml/detail.yaml", ""))

    candidates: List[Dict[str, Any]] = []
    used_ids: Set[str] = set()
    for detail_rel in detail_files:
        candidate = build_candidate_from_detail(
            root, detail_rel, all_detail_dirs=detail_dirs,
            max_bytes=max_bytes, warnings=warnings, errors=errors)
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
                "detail_files": len(detail_files),
                "max_file_bytes": int(max_bytes),
            },
        },
    )
    return document


def main(argv: Optional[Sequence[str]] = None) -> int:
    return run_adapter_cli(
        prog="adapter_iotvulbench.py",
        description="IoTVulBench Source Adapter：递归解析 detail.yml 并输出候选 JSON（只读、不联网）",
        scan=scan,
        argv=argv,
    )


if __name__ == "__main__":
    sys.exit(main())
