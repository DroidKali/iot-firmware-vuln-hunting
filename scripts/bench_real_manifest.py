#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bench_real_manifest.py — 从已准入样本目录组装真实基准 manifest。

为什么需要它
------------
真实样本经过采集、哈希、解包、标注和独立复核后，不能手工把字段抄进
manifest。手工抄写会让 manifest 与 sample.json / admission.json 脱节，也会
绕过去重、路径、哈希和分区检查。

本工具只做一件事：读取每个样本目录里的 sample.json、provenance.json 和
admission.json，只接纳 admission.status=admitted 的样本，重新核对文件哈希，
按 real-dev / real-holdout / real-negative 分区组装 bench-manifest/1.0。
它不下载、不解包、不执行固件，也不修改样本目录。

用法
----
    python scripts/bench_real_manifest.py build --samples-dir assets/bench/real/samples --out assets/bench/real/manifest.json --dataset-name example-real --license CC-BY-4.0 --curation curation.json
    python scripts/bench_real_manifest.py build --samples-dir staging --out build/real.json --dataset-name test --license TEST --curation curation.json --allow-incomplete

退出码：0 成功；1 样本或输入无效；2 用法/IO；3 没有准入样本、输出已存在或契约未就绪。
纯标准库。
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
from typing import Any, Dict, List, Optional, Tuple

VERSION = "1.0"
SCHEMA = "bench-manifest/1.0"
ADMISSION_SCHEMA = "bench-admission/1.0"
HEX64 = re.compile("^[0-9a-f]{64}$")
PARTITIONS = ("real-dev", "real-holdout", "real-negative")
KINDS = ("vuln", "safe", "hard-negative")
NEGATIVE_KINDS = ("safe", "hard-negative")
ARCHS = ("mips", "arm", "x86_64")
REVIEW_STATES = ("candidate", "needs_review", "reviewed", "rejected", "unknown")
URL_PREFIX = ("http://", "https://")


class ManifestError(Exception):
    """可机器识别的组装错误。"""

    def __init__(self, code: str, message: str, exit_code: int = 1) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def scan_actual_files(sample_dir: Path) -> List[Dict[str, Any]]:
    """扫描样本目录的当前文件并重算哈希。

    manifest 的 files[] 必须覆盖磁盘上的实际文件；只抄 sample.json 里的清单会
    漏掉后写入的 admission.json / labels.json，bench_eval 会判为未覆盖。
    符号链接一律拒绝：它可能把样本目录外的文件带进哈希清单。
    """
    files: List[Dict[str, Any]] = []
    for path in sorted(sample_dir.rglob("*")):
        if path.is_symlink():
            raise ManifestError("SYMLINK_REJECTED", f"样本目录内不允许符号链接: {path}")
        if not path.is_file():
            continue
        rel = path.relative_to(sample_dir).as_posix()
        files.append({"path": rel, "sha256": sha256_file(path), "size": path.stat().st_size})
    return files


def read_json(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8-sig") as fh:
            return json.load(fh)
    except FileNotFoundError as exc:
        raise ManifestError("FILE_MISSING", f"文件不存在: {path}", 2) from exc
    except OSError as exc:
        raise ManifestError("FILE_READ_FAILED", f"文件读取失败: {path}: {exc}", 2) from exc
    except json.JSONDecodeError as exc:
        raise ManifestError("JSON_INVALID", f"JSON 解析失败: {path}: {exc}", 1) from exc


def require_text(obj: Dict[str, Any], key: str, ctx: str) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ManifestError("SAMPLE_FIELD_MISSING", f"{ctx}.{key} 必须是非空字符串")
    return value.strip()


def optional_text(obj: Dict[str, Any], key: str) -> str:
    value = obj.get(key)
    return value.strip() if isinstance(value, str) else ""


def is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def safe_rel(rel: Any, ctx: str) -> str:
    if not isinstance(rel, str) or not rel.strip():
        raise ManifestError("PATH_INVALID", f"{ctx} 必须是非空相对路径")
    text = rel.strip().replace(chr(92), "/")
    if text.startswith("/") or text.startswith("../") or "/../" in text or text == "..":
        raise ManifestError("PATH_INVALID", f"{ctx} 不得越出样本目录: {rel!r}")
    parts = [part for part in text.split("/") if part not in ("", ".")]
    if not parts:
        raise ManifestError("PATH_INVALID", f"{ctx} 为空路径: {rel!r}")
    return "/".join(parts)


def require_iso_date(value: str, ctx: str) -> str:
    try:
        date.fromisoformat(value)
    except (TypeError, ValueError) as exc:
        raise ManifestError("DATE_INVALID", f"{ctx} 必须是 ISO 日期（YYYY-MM-DD）: {value!r}") from exc
    return value


def verify_files(sample_dir: Path, files_raw: Any, ctx: str) -> List[Dict[str, Any]]:
    if not isinstance(files_raw, list) or not files_raw:
        raise ManifestError("FILES_MISSING", f"{ctx}.files 必须是非空数组")
    files: List[Dict[str, Any]] = []
    seen = set()
    for index, item in enumerate(files_raw):
        if not isinstance(item, dict):
            raise ManifestError("FILE_ENTRY_INVALID", f"{ctx}.files[{index}] 必须是 object")
        rel = safe_rel(item.get("path"), f"{ctx}.files[{index}].path")
        if rel in seen:
            raise ManifestError("FILE_DUPLICATE", f"{ctx}.files 含重复路径: {rel}")
        seen.add(rel)
        digest = item.get("sha256")
        if not isinstance(digest, str) or not HEX64.match(digest.lower()):
            raise ManifestError("FILE_HASH_INVALID", f"{ctx}.files[{index}].sha256 不是 64 位小写十六进制")
        size = item.get("size")
        if not is_int(size) or size < 0:
            raise ManifestError("FILE_SIZE_INVALID", f"{ctx}.files[{index}].size 必须是非负整数")
        path = sample_dir / rel
        if path.is_symlink():
            raise ManifestError("SYMLINK_REJECTED", f"{ctx}.files[{index}] 是符号链接: {rel}")
        if not path.is_file():
            raise ManifestError("FILE_MISSING", f"{ctx}.files[{index}] 文件不存在: {rel}")
        actual_size = path.stat().st_size
        if actual_size != size:
            raise ManifestError("FILE_SIZE_MISMATCH", f"{ctx}.files[{index}] 大小不符: {rel} {actual_size} != {size}")
        actual_hash = sha256_file(path)
        if actual_hash != digest.lower():
            raise ManifestError("FILE_HASH_MISMATCH", f"{ctx}.files[{index}] 哈希不符: {rel} {actual_hash} != {digest}")
        files.append({"path": rel, "sha256": actual_hash, "size": actual_size})
    return files


def load_labels(sample_dir: Path, sample: Dict[str, Any]) -> List[Any]:
    """标签可写进 sample.json，也可写进 labels/labels.json。

    真实采集流程里标签由独立复核工具维护，放在 labels/labels.json；组装器
    两种位置都读，但只输出到 manifest 的 labels[]。
    """
    labels = sample.get("labels")
    path = sample_dir / "labels" / "labels.json"
    if path.is_file():
        document = read_json(path)
        if isinstance(document, dict) and isinstance(document.get("labels"), list):
            return document["labels"]
    return [] if labels is None else labels


def verify_labels(labels: Any, files: List[Dict[str, Any]], ctx: str) -> int:
    if not isinstance(labels, list):
        raise ManifestError("LABELS_INVALID", f"{ctx}.labels 必须是数组")
    file_paths = {item["path"] for item in files}
    seen = set()
    reviewed = 0
    for index, label in enumerate(labels):
        if not isinstance(label, dict):
            raise ManifestError("LABEL_INVALID", f"{ctx}.labels[{index}] 必须是 object")
        label_id = require_text(label, "id", f"{ctx}.labels[{index}]")
        if label_id in seen:
            raise ManifestError("LABEL_DUPLICATE", f"{ctx} 标签 ID 重复: {label_id}")
        seen.add(label_id)
        require_text(label, "category", f"{ctx} 标签 {label_id}")
        label_file = safe_rel(label.get("file"), f"{ctx} 标签 {label_id}.file")
        if label_file not in file_paths:
            raise ManifestError("LABEL_FILE_MISSING", f"{ctx} 标签 {label_id}.file 不在 files[]: {label_file}")
        require_text(label, "cwe", f"{ctx} 标签 {label_id}")
        require_text(label, "severity", f"{ctx} 标签 {label_id}")
        require_text(label, "evidence", f"{ctx} 标签 {label_id}")
        review = require_text(label, "review", f"{ctx} 标签 {label_id}")
        if review not in REVIEW_STATES:
            raise ManifestError("LABEL_REVIEW_INVALID", f"{ctx} 标签 {label_id}.review 非法: {review!r}")
        if review == "reviewed":
            reviewed += 1
            basis = require_text(label, "basis", f"{ctx} 标签 {label_id}")
            labeler = require_text(label, "labeler", f"{ctx} 标签 {label_id}")
            reviewer = require_text(label, "reviewer", f"{ctx} 标签 {label_id}")
            reviewed_at = require_text(label, "reviewed_at", f"{ctx} 标签 {label_id}")
            require_iso_date(reviewed_at, f"{ctx} 标签 {label_id}.reviewed_at")
            require_text(label, "cwe_basis", f"{ctx} 标签 {label_id}")
            require_text(label, "evidence_ref", f"{ctx} 标签 {label_id}")
            if reviewer == labeler:
                raise ManifestError("LABEL_REVIEW_NOT_INDEPENDENT", f"{ctx} 标签 {label_id} 的 reviewer 与 labeler 相同")
            if not basis:
                raise ManifestError("LABEL_FIELD_MISSING", f"{ctx} 标签 {label_id}.basis 为空")
    return reviewed


def verify_sample(sample_dir: Path) -> Dict[str, Any]:
    ctx = f"[样本 {sample_dir.name}]"
    sample = read_json(sample_dir / "sample.json")
    if not isinstance(sample, dict):
        raise ManifestError("SAMPLE_INVALID", f"{ctx} sample.json 顶层必须是 object")
    sample.setdefault("notes", "")
    provenance = read_json(sample_dir / "provenance.json")
    admission = read_json(sample_dir / "admission.json")
    if not isinstance(provenance, dict):
        raise ManifestError("PROVENANCE_INVALID", f"{ctx} provenance.json 顶层必须是 object")
    if not isinstance(admission, dict):
        raise ManifestError("ADMISSION_INVALID", f"{ctx} admission.json 顶层必须是 object")
    if admission.get("schema") != ADMISSION_SCHEMA:
        raise ManifestError("ADMISSION_SCHEMA", f"{ctx} admission schema 必须为 {ADMISSION_SCHEMA}")
    if admission.get("status") != "admitted":
        raise ManifestError("SAMPLE_NOT_ADMITTED", f"{ctx} admission.status={admission.get('status')!r}，未准入", 3)
    if admission.get("blocking_codes"):
        raise ManifestError("SAMPLE_BLOCKED", f"{ctx} admission.blocking_codes 非空，不能进入 manifest")

    sid = require_text(sample, "id", ctx)
    if sample_dir.name != sid:
        raise ManifestError("SAMPLE_ID_MISMATCH", f"{ctx} 目录名与 sample.id 不一致: {sid}")
    require_text(sample, "kind", ctx)
    if sample["kind"] not in KINDS:
        raise ManifestError("SAMPLE_KIND_INVALID", f"{ctx} kind 必须是 {'/'.join(KINDS)}")
    arch = require_text(sample, "arch", ctx)
    if arch not in ARCHS:
        raise ManifestError("SAMPLE_ARCH_INVALID", f"{ctx} arch 必须是 {'/'.join(ARCHS)}")
    partition = require_text(sample, "partition", ctx)
    if partition not in PARTITIONS:
        raise ManifestError("SAMPLE_PARTITION_INVALID", f"{ctx} partition 必须是 {'/'.join(PARTITIONS)}")
    if partition == "real-negative" and sample["kind"] not in NEGATIVE_KINDS:
        raise ManifestError("NEGATIVE_PARTITION_KIND_MISMATCH", f"{ctx} real-negative 只允许 safe/hard-negative")
    for key in ("vendor", "model", "hardware", "firmware_version", "filesystem", "endianness", "usage_restrictions", "acquired_at", "authorization", "license"):
        require_text(sample, key, ctx)
    require_iso_date(sample["acquired_at"], f"{ctx}.acquired_at")
    raw_source = sample.get("source")
    if isinstance(raw_source, dict):
        source = raw_source.get("repository") or raw_source.get("url") or ""
    else:
        source = raw_source if isinstance(raw_source, str) else ""
    source = source.strip()
    if not source.lower().startswith(URL_PREFIX):
        raise ManifestError("SAMPLE_SOURCE_INVALID", f"{ctx}.source 必须是 http(s) URL 或含 repository/url 的对象")
    sample["source"] = source

    files_raw = sample.get("files")
    files = verify_files(sample_dir, files_raw, ctx) if files_raw is not None else scan_actual_files(sample_dir)
    if not files:
        raise ManifestError("FILES_MISSING", f"{ctx} 目录中没有可登记文件")
    anchor = safe_rel(sample.get("path"), f"{ctx}.path")
    if anchor not in {item["path"] for item in files}:
        raise ManifestError("SAMPLE_ANCHOR_MISSING", f"{ctx}.path 不在 files[]: {anchor}")
    digest = sample.get("sha256")
    if not isinstance(digest, str) or not HEX64.match(digest.lower()):
        raise ManifestError("SAMPLE_HASH_INVALID", f"{ctx}.sha256 不是 64 位小写十六进制")
    size = sample.get("size")
    if not is_int(size) or size < 0:
        raise ManifestError("SAMPLE_SIZE_INVALID", f"{ctx}.size 必须是非负整数")
    anchor_meta = next(item for item in files if item["path"] == anchor)
    if digest.lower() != anchor_meta["sha256"] or size != anchor_meta["size"]:
        raise ManifestError("SAMPLE_ANCHOR_MISMATCH", f"{ctx} 锚点哈希/大小与 files[] 不一致")

    unpack = sample.get("unpack")
    if not isinstance(unpack, dict):
        raise ManifestError("UNPACK_INVALID", f"{ctx}.unpack 必须是 object")
    for key in ("method", "tool", "tool_version", "result", "rootfs"):
        require_text(unpack, key, f"{ctx}.unpack")
    rootfs = safe_rel(unpack.get("rootfs"), f"{ctx}.unpack.rootfs")
    if not (sample_dir / rootfs).is_dir():
        raise ManifestError("ROOTFS_MISSING", f"{ctx}.unpack.rootfs 不存在或不是目录: {rootfs}")
    key_files = unpack.get("key_files")
    if not isinstance(key_files, list) or not key_files:
        raise ManifestError("UNPACK_KEY_FILES_MISSING", f"{ctx}.unpack.key_files 必须是非空数组")
    known_paths = {item["path"] for item in files}
    for index, item in enumerate(key_files):
        rel = safe_rel(item, f"{ctx}.unpack.key_files[{index}]")
        if rel not in known_paths:
            raise ManifestError("UNPACK_KEY_FILE_UNLISTED", f"{ctx}.unpack.key_files[{index}] 不在 files[]: {rel}")
        if not (sample_dir / rel).is_file():
            raise ManifestError("UNPACK_KEY_FILE_MISSING", f"{ctx}.unpack.key_files[{index}] 文件不存在: {rel}")

    original = sample.get("original")
    if not isinstance(original, dict):
        raise ManifestError("ORIGINAL_INVALID", f"{ctx}.original 必须是 object")
    original_hash = original.get("sha256")
    if not isinstance(original_hash, str) or not HEX64.match(original_hash.lower()):
        raise ManifestError("ORIGINAL_HASH_INVALID", f"{ctx}.original.sha256 不是 64 位小写十六进制")
    if not is_int(original.get("size")) or original["size"] < 0:
        raise ManifestError("ORIGINAL_SIZE_INVALID", f"{ctx}.original.size 必须是非负整数")
    require_text(original, "filename", f"{ctx}.original")

    distribution = sample.get("distribution")
    if not isinstance(distribution, dict) or not isinstance(distribution.get("allowed"), bool):
        raise ManifestError("DISTRIBUTION_INVALID", f"{ctx}.distribution.allowed 必须是布尔值")
    require_text(distribution, "terms", f"{ctx}.distribution")

    labels = load_labels(sample_dir, sample)
    reviewed = verify_labels(labels, files, ctx)
    sample["labels"] = labels
    if sample["kind"] == "vuln" and reviewed == 0:
        raise ManifestError("VULN_LABEL_UNREVIEWED", f"{ctx} 是漏洞样本，但没有 reviewed 标签")
    if sample["kind"] in NEGATIVE_KINDS:
        require_text(sample, "negative_evidence", ctx)
        reviewer = require_text(sample, "negative_evidence_reviewer", ctx)
        reviewed_at = require_text(sample, "negative_evidence_reviewed_at", ctx)
        require_iso_date(reviewed_at, f"{ctx}.negative_evidence_reviewed_at")
        labelers = {label.get("labeler") for label in sample.get("labels") or [] if isinstance(label, dict)}
        if reviewer in labelers:
            raise ManifestError("NEGATIVE_REVIEW_NOT_INDEPENDENT", f"{ctx} 负样本复核人不能是标注人")

    if provenance.get("schema") not in (None, "bench-provenance/1.0"):
        raise ManifestError("PROVENANCE_SCHEMA", f"{ctx} provenance schema 不受支持")
    return sample


def load_curation(path: Path) -> Dict[str, Any]:
    data = read_json(path)
    if not isinstance(data, dict):
        raise ManifestError("CURATION_INVALID", "curation 必须是 object")
    for key in ("custodian", "review_process"):
        if not isinstance(data.get(key), str) or not data[key].strip():
            raise ManifestError("CURATION_FIELD_MISSING", f"curation.{key} 必须是非空字符串")
    if not isinstance(data.get("reviewed_at"), str):
        raise ManifestError("CURATION_FIELD_MISSING", "curation.reviewed_at 必须是 ISO 日期")
    require_iso_date(data["reviewed_at"], "curation.reviewed_at")
    return data


def build_manifest(
    samples_dir: Path,
    dataset_name: str,
    dataset_version: str,
    created: str,
    license_value: str,
    description: str,
    curation: Dict[str, Any],
) -> Tuple[Dict[str, Any], List[str]]:
    if not samples_dir.is_dir():
        raise ManifestError("SAMPLES_DIR_MISSING", f"样本目录不存在: {samples_dir}", 2)
    samples: List[Dict[str, Any]] = []
    skipped: List[str] = []
    for child in sorted(samples_dir.iterdir(), key=lambda item: item.name):
        if not child.is_dir():
            continue
        try:
            sample = verify_sample(child)
        except ManifestError as exc:
            if exc.code == "SAMPLE_NOT_ADMITTED":
                skipped.append(child.name)
                continue
            raise
        entry = dict(sample)
        anchor = entry.get("path")
        prefix = "samples/" + entry["id"] + "/"
        if isinstance(anchor, str) and not anchor.startswith(prefix):
            entry["path"] = prefix + anchor
        entry["files"] = scan_actual_files(child)
        samples.append(entry)
    if not samples:
        raise ManifestError("NO_ADMITTED_SAMPLES", "没有 admission.status=admitted 的样本", 3)
    seen_ids = set()
    for sample in samples:
        if sample["id"] in seen_ids:
            raise ManifestError("SAMPLE_ID_DUPLICATE", f"样本 ID 重复: {sample['id']}")
        seen_ids.add(sample["id"])
    splits: Dict[str, List[str]] = {name: [] for name in PARTITIONS}
    for sample in samples:
        splits[sample["partition"]].append(sample["id"])
    nonempty_splits = {name: ids for name, ids in splits.items() if ids}
    real_firmware = sorted({f"{s['vendor']} {s['model']}@{s['firmware_version']}" for s in samples})
    manifest = {
        "schema": SCHEMA,
        "template": False,
        "dataset": {
            "name": dataset_name,
            "version": dataset_version,
            "created": created,
            "kind": "real",
            "license": license_value,
            "description": description,
            "real_firmware": "; ".join(real_firmware),
            "real_contract": "r03/1.0",
            "curation": curation,
        },
        "splits": nonempty_splits,
        "samples": samples,
        "real_benchmark": {
            "status": "collected",
            "samples": len(samples),
            "skipped": skipped,
            "built_at": utc_now(),
            "builder": "bench_real_manifest.py",
        },
        "rule_version": "1.2",
        "tool_version": VERSION,
        "notes": "由已准入样本组装；准入证据见各样本 admission.json 与 provenance.json。",
    }
    return manifest, skipped


def validate_with_bench_eval(path: Path) -> Tuple[List[str], Dict[str, Any]]:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        import bench_eval  # type: ignore
    except Exception as exc:
        raise ManifestError("BENCH_EVAL_UNAVAILABLE", f"无法导入 bench_eval.py: {exc}", 2) from exc
    try:
        bench = bench_eval.validate_manifest(path, require_ready=True)
    except Exception as exc:
        raise ManifestError("BENCH_EVAL_FAILED", f"bench_eval 校验失败: {exc}", 3) from exc
    return list(bench.issues), dict(bench.readiness or {})


def write_atomic(path: Path, payload: Dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", newline=chr(10), delete=False,
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp",
    )
    temp_path = Path(handle.name)
    try:
        with handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write(chr(10))
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        temp_path.unlink(missing_ok=True)
        raise
    return temp_path


def cmd_build(args: argparse.Namespace) -> int:
    out = Path(args.out)
    samples_dir = Path(args.samples_dir).resolve()
    if out.resolve().is_relative_to(samples_dir):
        print("输出不得位于 --samples-dir 内；否则 manifest 会进入下一轮的 files[]", file=sys.stderr)
        return 2
    if out.exists() and not args.force:
        print(f"输出已存在: {out}；使用 --force 覆盖", file=sys.stderr)
        return 3
    curation = load_curation(Path(args.curation))
    manifest, skipped = build_manifest(
        samples_dir,
        args.dataset_name,
        args.dataset_version,
        args.created,
        args.license,
        args.description,
        curation,
    )
    temp_path = write_atomic(out, manifest)
    try:
        issues, readiness = validate_with_bench_eval(temp_path)
    except ManifestError:
        temp_path.unlink(missing_ok=True)
        raise
    if issues and not args.allow_incomplete:
        temp_path.unlink(missing_ok=True)
        summary = "; ".join(issues[:5])
        raise ManifestError("MANIFEST_NOT_READY", f"契约未就绪，未写入 {out}: {summary}", 3)
    try:
        os.replace(temp_path, out)
    except OSError as exc:
        temp_path.unlink(missing_ok=True)
        raise ManifestError("OUTPUT_WRITE_FAILED", f"写出失败: {out}: {exc}", 2) from exc
    payload = {
        "ok": True,
        "out": str(out),
        "samples": len(manifest["samples"]),
        "skipped": skipped,
        "splits": manifest["splits"],
        "readiness": readiness.get("status"),
        "issues": issues,
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"已写出 {out}：{len(manifest['samples'])} 个已准入样本，跳过 {len(skipped)} 个")
        print(f"readiness={readiness.get('status')} issues={len(issues)}")
        if skipped:
            print("skipped=" + ",".join(skipped))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bench_real_manifest.py",
        description="从已准入样本目录组装真实基准 manifest（不下载、不解包、不执行固件）",
    )
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="组装 bench-manifest/1.0")
    build.add_argument("--samples-dir", required=True, help="包含 <sample-id>/sample.json 的目录")
    build.add_argument("--out", required=True, help="输出 manifest 路径")
    build.add_argument("--dataset-name", required=True)
    build.add_argument("--dataset-version", default="0.1.0")
    build.add_argument("--created", default=date.today().isoformat())
    build.add_argument("--license", required=True, help="数据集许可证")
    build.add_argument("--description", default="真实固件基准；样本准入证据见各样本 admission.json。")
    build.add_argument("--curation", required=True, help="curation JSON（custodian/review_process/reviewed_at）")
    build.add_argument("--allow-incomplete", action="store_true", help="契约未 READY 时仍写出，供 staging 检查")
    build.add_argument("--force", action="store_true", help="覆盖已存在的输出")
    build.add_argument("--json", action="store_true", help="输出机器可读摘要")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            return cmd_build(args)
        parser.error("未知命令")
    except ManifestError as exc:
        print(f"[{exc.code}] {exc.message}", file=sys.stderr)
        return exc.exit_code
    return 2


if __name__ == "__main__":
    sys.exit(main())
