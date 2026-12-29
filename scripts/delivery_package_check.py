#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""交付包检查：拒绝把凭据暂存文件带入最终交付物。"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import stat
import sys
import tarfile
import tempfile
import unicodedata
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

TOOL = "delivery-package-check"
VERSION = "1.0"
SCHEMA = "delivery-package-check/1.0"
FORBIDDEN_NAME = "50-secrets.local"
MAX_NESTED_ARCHIVE_DEPTH = 8
MAX_NESTED_ARCHIVE_BYTES = 128 * 1024 * 1024
TAR_SUFFIXES = (
    ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar",
)


class ScanError(Exception):
    """交付包无法被完整、安全地枚举。"""


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z")


def _write_json(path: str, payload: Dict[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=target.name + ".", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(
                descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, str(target))
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _forbidden_component(member: str) -> Optional[str]:
    forbidden = FORBIDDEN_NAME.casefold()
    normalized_member = unicodedata.normalize("NFKC", member)
    normalized_member = normalized_member.replace("\\", "/").casefold()
    if re.match(r"^[a-z]:", normalized_member):
        normalized_member = normalized_member[2:]
    for component in normalized_member.split("/"):
        for candidate in component.split(":"):
            if candidate.rstrip(" .") == forbidden:
                return FORBIDDEN_NAME
    return None


def _finding(code: str, member: str,
             target: Optional[str] = None) -> Dict[str, Any]:
    finding: Dict[str, Any] = {
        "code": code,
        "member": member,
        "match": FORBIDDEN_NAME,
    }
    if target is not None:
        finding["target"] = target
    return finding


def _file_finding(member: str) -> Optional[Dict[str, Any]]:
    if _forbidden_component(member) is None:
        return None
    return _finding("FORBIDDEN_SECRET_FILE", member)


def _link_finding(member: str, target: str) -> Optional[Dict[str, Any]]:
    if _forbidden_component(target) is None:
        return None
    return _finding("FORBIDDEN_SECRET_LINK", member, target)


def _nested_archive_kind(name: str) -> Optional[str]:
    lowered = name.casefold()
    if lowered.endswith(".zip"):
        return "zip"
    if lowered.endswith(TAR_SUFFIXES):
        return "tar"
    return None


def _limited_zip_read(archive: zipfile.ZipFile,
                      info: zipfile.ZipInfo,
                      label: str) -> bytes:
    if info.file_size > MAX_NESTED_ARCHIVE_BYTES:
        raise ScanError(f"ZIP 成员过大，无法安全检查：{label}")
    try:
        with archive.open(info, "r") as stream:
            data = stream.read(MAX_NESTED_ARCHIVE_BYTES + 1)
    except Exception as exc:
        raise ScanError(f"无法读取 ZIP 成员 {label}：{exc}") from exc
    if len(data) > MAX_NESTED_ARCHIVE_BYTES:
        raise ScanError(f"ZIP 成员超过大小上限：{label}")
    return data


def _limited_tar_read(archive: tarfile.TarFile,
                      member: tarfile.TarInfo,
                      label: str) -> bytes:
    if member.size > MAX_NESTED_ARCHIVE_BYTES:
        raise ScanError(f"tar 成员过大，无法安全检查：{label}")
    try:
        stream = archive.extractfile(member)
        if stream is None:
            raise ScanError(f"tar 成员不是可读文件：{label}")
        with stream:
            data = stream.read(MAX_NESTED_ARCHIVE_BYTES + 1)
    except ScanError:
        raise
    except Exception as exc:
        raise ScanError(f"无法读取 tar 成员 {label}：{exc}") from exc
    if len(data) > MAX_NESTED_ARCHIVE_BYTES:
        raise ScanError(f"tar 成员超过大小上限：{label}")
    return data


def _scan_nested_archive(data: bytes, kind: str, prefix: str,
                         depth: int) -> tuple:
    if depth > MAX_NESTED_ARCHIVE_DEPTH:
        raise ScanError(f"嵌套归档层数超过上限：{prefix}")
    stream = io.BytesIO(data)
    if kind == "zip":
        return _scan_zip(stream, prefix, depth)
    return _scan_tar(stream, prefix, depth)


def _scan_directory(root: Path) -> tuple:
    findings: List[Dict[str, Any]] = []
    entries = 0
    if _forbidden_component(root.name) is not None:
        findings.append(_finding("FORBIDDEN_SECRET_FILE", root.name))
    errors: List[OSError] = []
    for current, dirs, files in os.walk(
            str(root), followlinks=False, onerror=errors.append):
        for name in sorted(dirs + files):
            entries += 1
            member = (Path(current) / name).relative_to(root).as_posix()
            finding = _file_finding(member)
            if finding is not None:
                findings.append(finding)
                continue
            full = Path(current) / name
            if os.path.islink(str(full)):
                target = os.readlink(str(full))
                finding = _link_finding(member, target)
                if finding is not None:
                    findings.append(finding)
    if errors:
        raise OSError("目录扫描不完整：" + str(errors[0]))
    return findings, entries


def _scan_zip(source: Any, prefix: str = "", depth: int = 0) -> tuple:
    findings: List[Dict[str, Any]] = []
    entries = 0
    try:
        with zipfile.ZipFile(source, "r") as archive:
            for info in archive.infolist():
                entries += 1
                member = prefix + info.filename
                finding = _file_finding(member)
                if finding is not None:
                    findings.append(finding)
                    continue
                if stat.S_ISLNK((info.external_attr >> 16) & 0xFFFF):
                    target = _limited_zip_read(
                        archive, info, member).decode("utf-8", "replace")
                    finding = _link_finding(member, target)
                    if finding is not None:
                        findings.append(finding)
                    continue
                kind = _nested_archive_kind(info.filename)
                if kind is None or info.is_dir():
                    continue
                data = _limited_zip_read(archive, info, member)
                nested, nested_entries = _scan_nested_archive(
                    data, kind, member + "!/", depth + 1)
                findings.extend(nested)
                entries += nested_entries
    except ScanError:
        raise
    except Exception as exc:
        raise ScanError(f"无法完整读取 ZIP：{exc}") from exc
    return findings, entries


def _scan_tar(source: Any, prefix: str = "", depth: int = 0) -> tuple:
    findings: List[Dict[str, Any]] = []
    entries = 0
    try:
        if isinstance(source, (str, os.PathLike)):
            archive = tarfile.open(name=os.fspath(source), mode="r:*")
        else:
            archive = tarfile.open(fileobj=source, mode="r:*")
        with archive:
            for member in archive:
                entries += 1
                full_name = prefix + member.name
                finding = _file_finding(full_name)
                if finding is not None:
                    findings.append(finding)
                    continue
                if member.issym() or member.islnk():
                    finding = _link_finding(full_name, member.linkname)
                    if finding is not None:
                        findings.append(finding)
                    continue
                if not member.isreg():
                    continue
                kind = _nested_archive_kind(member.name)
                if kind is None:
                    continue
                data = _limited_tar_read(archive, member, full_name)
                nested, nested_entries = _scan_nested_archive(
                    data, kind, full_name + "!/", depth + 1)
                findings.extend(nested)
                entries += nested_entries
            while archive.fileobj.read(1024 * 1024):
                pass
    except ScanError:
        raise
    except Exception as exc:
        raise ScanError(f"无法完整读取 tar：{exc}") from exc
    return findings, entries


def _tar_format(path: Path) -> str:
    lowered = path.name.casefold()
    for suffix, name in (
        (".tar.gz", "tar.gz"), (".tgz", "tar.gz"),
        (".tar.bz2", "tar.bz2"), (".tbz2", "tar.bz2"),
        (".tar.xz", "tar.xz"), (".txz", "tar.xz"),
        (".tar", "tar"),
    ):
        if lowered.endswith(suffix):
            return name
    return "tar"


def _path_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="delivery_package_check.py",
        description="检查交付目录或归档是否包含 50-secrets.local")
    parser.add_argument("--input", required=True, help="交付目录或归档文件")
    parser.add_argument("--json", dest="json_out", help="输出机器可读结果")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    source = Path(args.input).resolve()
    if not source.exists():
        print("[error] --input 不存在：" + str(source), file=sys.stderr)
        return 2
    output_path = (
        Path(os.path.abspath(args.json_out)) if args.json_out else None)
    if output_path is not None:
        try:
            output_candidates = (
                output_path,
                output_path.parent.resolve() / output_path.name,
                output_path.resolve(),
            )
        except (OSError, RuntimeError) as exc:
            print("[error] 无法解析 --json 路径：" + str(exc),
                  file=sys.stderr)
            return 2
        if any(_path_within(path, source) for path in output_candidates):
            print("[error] --json 不得写入交付输入：" + str(output_path),
                  file=sys.stderr)
            return 2

    kind: Optional[str] = None
    archive_format: Optional[str] = None
    archive_size: Optional[int] = None
    findings: List[Dict[str, Any]] = []
    entries = 0
    try:
        metadata = source.stat()
        if stat.S_ISDIR(metadata.st_mode):
            kind = "directory"
            findings, entries = _scan_directory(source)
        elif stat.S_ISREG(metadata.st_mode):
            archive_size = metadata.st_size
            if zipfile.is_zipfile(str(source)):
                kind = "archive"
                archive_format = "zip"
                findings, entries = _scan_zip(source)
            elif tarfile.is_tarfile(str(source)):
                kind = "archive"
                archive_format = _tar_format(source)
                findings, entries = _scan_tar(source)
        else:
            print("[error] --input 不是普通目录或文件：" + str(source),
                  file=sys.stderr)
            return 2
    except Exception as exc:
        print("[error] 无法完整扫描交付包：" + str(exc), file=sys.stderr)
        return 2

    if kind is None:
        print("[error] 不支持的交付包格式：" + str(source), file=sys.stderr)
        return 2

    blocked = bool(findings)
    doc: Dict[str, Any] = {
        "schema_version": SCHEMA,
        "tool": TOOL,
        "tool_version": VERSION,
        "checked_at": _now(),
        "status": "BLOCKED" if blocked else "PASS",
        "passed": not blocked,
        "input": {
            "path": str(source),
            "kind": kind,
            "format": archive_format,
            "size": archive_size,
        },
        "policy": {"forbidden_names": [FORBIDDEN_NAME]},
        "findings": findings,
        "summary": {"entries_scanned": entries, "findings": len(findings)},
    }
    if output_path is not None:
        try:
            _write_json(str(output_path), doc)
        except OSError as exc:
            print("[error] 无法写结果：" + str(exc), file=sys.stderr)
            return 2
    print(doc["status"] + ": " + str(source))
    for finding in findings:
        print("  " + finding["code"] + " " + finding["member"])
    return 1 if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
