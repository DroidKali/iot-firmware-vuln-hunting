#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bench_split_guard.py — Holdout 隔离审计（split-audit/1.0）。

为什么需要它
------------
真实固件基准的 holdout 一旦泄漏到开发侧，评测数字就失去了盲测意义。
本工具独立读取 bench-manifest/1.0（不 import bench_eval.py，避免评测逻辑与
审计逻辑互相依赖），同时支持旧式 dev/holdout 与 R-03 四分区：

    synthetic-dev / real-dev / real-holdout / real-negative

检查项
------
SPLIT_DUPLICATE            同一样本被分配到多个分组（或在同一分组重复出现）
SPLIT_HOLDOUT_LEAKAGE      holdout 样本或同镜像内容出现在 dev / real-dev
SPLIT_FAMILY_OVERLAP       同一设备/固件 family 同时出现在 real-dev 与 real-holdout
SPLIT_NEGATIVE_IN_DEV      real-negative 样本出现在开发侧，或 real-dev 混入负样本
HOLDOUT_LABEL_UNREVIEWED   holdout 漏洞样本存在未 reviewed 标签（real 模式为失败）
HOLDOUT_ACCESS_LOG_MISSING real 模式缺少 reviews/holdout-access.jsonl 访问审计日志
SPLIT_FAMILY_DERIVED       样本缺少 family，按 vendor/model 派生（警告）
SPLIT_FAMILY_MISSING       无 family 也无法派生（警告）
SPLIT_UNKNOWN_SAMPLE       splits 引用了 samples 中不存在的样本 ID（信息）
SPLIT_UNKNOWN_SPLIT        未知 split 名被忽略（信息）

输出 split-audit/1.0：status（pass/warn/fail）、counts、findings、manifest_sha256、
audited_at。退出码：0 通过或仅有警告；1 审计失败；2 用法/读取错误。
本工具只读 manifest，不联网、不执行样本内容、不修改 manifest。
纯标准库，Python 3.10+。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

TOOL_NAME = "bench_split_guard.py"
SCHEMA_MANIFEST = "bench-manifest/1.0"
SCHEMA_AUDIT = "split-audit/1.0"
SPLIT_ORDER = ("dev", "holdout")
PARTITION_ORDER = ("synthetic-dev", "real-dev", "real-holdout", "real-negative")
KNOWN_SPLITS = SPLIT_ORDER + PARTITION_ORDER
REAL_SPLITS = ("real-dev", "real-holdout", "real-negative")
DEV_GROUPS = ("dev", "real-dev")
HOLDOUT_GROUPS = ("holdout", "real-holdout")
MAX_MANIFEST_BYTES = 32 * 1024 * 1024
FINDING_ORDER = (
    "SPLIT_DUPLICATE",
    "SPLIT_HOLDOUT_LEAKAGE",
    "SPLIT_FAMILY_OVERLAP",
    "SPLIT_NEGATIVE_IN_DEV",
    "HOLDOUT_LABEL_UNREVIEWED",
    "HOLDOUT_ACCESS_LOG_MISSING",
    "SPLIT_FAMILY_DERIVED",
    "SPLIT_FAMILY_MISSING",
    "SPLIT_UNKNOWN_SAMPLE",
    "SPLIT_UNKNOWN_SPLIT",
)


class GuardError(Exception):
    """可预期的输入/读取错误；exit_code 通常为 2。"""

    def __init__(self, message: str, exit_code: int = 2) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = int(exit_code)


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------
def configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def nonempty_str(value: Any) -> str:
    return value.strip() if isinstance(value, str) and value.strip() else ""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json_file(path: Path, what: str) -> Any:
    if not path.is_file():
        raise GuardError(f"{what}不存在: {path}")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise GuardError(f"无法读取{what} {path}: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise GuardError(f"{what}不是合法 JSON {path}: {exc}") from exc


def write_json_atomic(path: Path, data: Any) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise GuardError(f"无法创建输出目录 {path.parent}: {exc}") from exc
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
        raise GuardError(f"写入审计输出失败 {path}: {exc}") from exc


def join_limited(items: list[str], limit: int = 20) -> str:
    shown = items[:limit]
    suffix = f" 等 {len(items)} 项" if len(items) > limit else ""
    return "、".join(shown) + suffix


def norm_identity_path(value: Any) -> str:
    text = nonempty_str(value).replace("\\", "/")
    if not text:
        return ""
    parts: list[str] = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "/".join(parts).casefold()


# ---------------------------------------------------------------------------
# 读取 manifest
# ---------------------------------------------------------------------------
def _read_manifest(
    path: Path,
) -> tuple[dict[str, Any], dict[str, list[str]], dict[str, dict[str, Any]], list[str],
           list[str], dict[str, Any]]:
    if not path.is_file():
        raise GuardError(f"manifest 不存在: {path}")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise GuardError(f"无法读取 manifest 状态 {path}: {exc}") from exc
    if size > MAX_MANIFEST_BYTES:
        raise GuardError(f"manifest 过大（{size} 字节，上限 {MAX_MANIFEST_BYTES}）: {path}")
    data = read_json_file(path, "manifest 文件")
    if not isinstance(data, dict):
        raise GuardError("manifest 顶层必须是 JSON 对象")
    schema = data.get("schema")
    if schema != SCHEMA_MANIFEST:
        raise GuardError(f"不支持的 manifest schema: {schema!r}（要求 {SCHEMA_MANIFEST}）")
    splits_raw = data.get("splits")
    if not isinstance(splits_raw, dict) or not splits_raw:
        raise GuardError("manifest 缺少非空 splits 对象")
    splits: dict[str, list[str]] = {}
    unknown_splits: list[str] = []
    for name, value in splits_raw.items():
        if name not in KNOWN_SPLITS:
            unknown_splits.append(str(name))
            continue
        if not isinstance(value, list):
            raise GuardError(f"splits.{name} 必须是数组")
        cleaned: list[str] = []
        for item in value:
            sid = nonempty_str(item)
            if sid:
                cleaned.append(sid)
        splits[name] = cleaned
    if not splits:
        raise GuardError("manifest 没有任何已识别的 split（dev/holdout 或四分区）")
    samples_raw = data.get("samples")
    if not isinstance(samples_raw, list):
        raise GuardError("manifest 的 samples 必须是数组")
    samples: dict[str, dict[str, Any]] = {}
    sample_order: list[str] = []
    for index, raw in enumerate(samples_raw):
        if not isinstance(raw, dict):
            raise GuardError(f"samples[{index}] 必须是 JSON 对象")
        sid = nonempty_str(raw.get("id"))
        if not sid:
            raise GuardError(f"samples[{index}] 缺少非空 id")
        if sid in samples:
            raise GuardError(f"manifest 存在重复样本 ID: {sid}")
        samples[sid] = raw
        sample_order.append(sid)
    dataset = data.get("dataset") if isinstance(data.get("dataset"), dict) else {}
    return data, splits, samples, sample_order, unknown_splits, dataset


def _sample_kind(sample: dict[str, Any]) -> str:
    return nonempty_str(sample.get("kind"))


def _identity_keys(sample: dict[str, Any]) -> set[str]:
    """镜像/路径身份键，用于发现 ID 不同但内容相同的跨 split 泄漏。"""
    keys: set[str] = set()
    sha = nonempty_str(sample.get("sha256")).lower()
    if len(sha) == 64 and all(ch in "0123456789abcdef" for ch in sha):
        keys.add("sha256:" + sha)
    original = sample.get("original")
    if isinstance(original, dict):
        sha = nonempty_str(original.get("sha256")).lower()
        if len(sha) == 64 and all(ch in "0123456789abcdef" for ch in sha):
            keys.add("sha256:" + sha)
    path_key = norm_identity_path(sample.get("path"))
    if path_key:
        keys.add("path:" + path_key)
    return keys


def _family_of(
    sid: str, sample: dict[str, Any], family_map: dict[str, str]
) -> tuple[str, str]:
    """返回 (family, 来源)；来源为 mapped/explicit/derived/missing。"""
    mapped = family_map.get(sid)
    if mapped:
        return mapped, "mapped"
    explicit = nonempty_str(sample.get("family"))
    if explicit:
        return explicit, "explicit"
    vendor = nonempty_str(sample.get("vendor"))
    model = nonempty_str(sample.get("model"))
    derived = "/".join(part for part in (vendor, model) if part)
    if derived:
        return derived, "derived"
    return "", "missing"


# ---------------------------------------------------------------------------
# 审计
# ---------------------------------------------------------------------------
def _finding(
    code: str, severity: str, message: str, sample_ids: list[str],
    families: Optional[list[str]] = None,
) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "message": message,
        "sample_ids": sorted(set(sample_ids)),
        "families": sorted(set(families or [])),
    }


def audit_manifest(manifest_path: Path, family_map: dict[str, str]) -> dict[str, Any]:
    data, splits, samples, sample_order, unknown_splits, dataset = _read_manifest(manifest_path)
    dataset_kind = nonempty_str(dataset.get("kind"))
    real_mode = dataset_kind == "real" or any(splits.get(name) for name in REAL_SPLITS)
    findings: list[dict[str, Any]] = []

    # 每个样本出现过的分组（同一分组重复出现也计入）。
    occurrences: dict[str, list[str]] = {sid: [] for sid in sample_order}
    unknown_refs: list[dict[str, str]] = []
    for name in KNOWN_SPLITS:
        for sid in splits.get(name, []):
            if sid in occurrences:
                occurrences[sid].append(name)
            else:
                unknown_refs.append({"split": name, "sample": sid})

    # ---- SPLIT_DUPLICATE ----
    duplicate_ids = sorted(sid for sid, groups in occurrences.items() if len(groups) > 1)
    if duplicate_ids:
        details: list[str] = []
        for sid in duplicate_ids[:20]:
            counts = Counter(occurrences[sid])
            desc = "、".join(
                f"{name}x{count}" if count > 1 else name for name, count in counts.items()
            )
            details.append(f"{sid} -> {desc}")
        findings.append(_finding(
            "SPLIT_DUPLICATE",
            "fail",
            "样本被分配到多个分组/在同一分组重复出现: " + "；".join(details),
            duplicate_ids,
        ))

    # ---- SPLIT_HOLDOUT_LEAKAGE ----
    dev_ids = set(splits.get("dev", [])) | set(splits.get("real-dev", []))
    holdout_ids = set(splits.get("holdout", [])) | set(splits.get("real-holdout", []))
    leak_ids = dev_ids & holdout_ids
    dev_identity: dict[str, str] = {}
    holdout_identity: dict[str, str] = {}
    for sid in sample_order:
        groups = occurrences[sid]
        if not groups:
            continue
        keys = _identity_keys(samples[sid])
        on_dev = any(group in DEV_GROUPS for group in groups)
        on_holdout = any(group in HOLDOUT_GROUPS for group in groups)
        if on_dev:
            for key in keys:
                dev_identity.setdefault(key, sid)
        if on_holdout:
            for key in keys:
                holdout_identity.setdefault(key, sid)
    for key, dev_sid in dev_identity.items():
        if key in holdout_identity:
            leak_ids.add(dev_sid)
            leak_ids.add(holdout_identity[key])
    if leak_ids:
        findings.append(_finding(
            "SPLIT_HOLDOUT_LEAKAGE",
            "fail",
            "Holdout 样本或同镜像/同路径内容出现在开发侧: " + join_limited(sorted(leak_ids)),
            list(leak_ids),
        ))

    # ---- SPLIT_NEGATIVE_IN_DEV ----
    negative_ids = set(splits.get("real-negative", []))
    dev_side_all = set(splits.get("dev", [])) | set(splits.get("real-dev", []))
    negative_in_dev = sorted(negative_ids & dev_side_all)
    if negative_in_dev:
        findings.append(_finding(
            "SPLIT_NEGATIVE_IN_DEV",
            "fail",
            "real-negative 样本同时出现在开发侧: " + join_limited(negative_in_dev),
            negative_in_dev,
        ))

    # ---- 真实模式：family 隔离与 holdout 标签权限 ----
    derived_families: dict[str, str] = {}
    missing_family_ids: list[str] = []
    if real_mode:
        real_dev_ids: set[str] = set(splits.get("real-dev", []))
        real_holdout_ids: set[str] = set(splits.get("real-holdout", []))
        if dataset_kind == "real":
            real_dev_ids |= set(splits.get("dev", []))
            real_holdout_ids |= set(splits.get("holdout", []))

        dev_families: dict[str, list[str]] = {}
        holdout_families: dict[str, list[str]] = {}
        for sid in sample_order:
            in_dev = sid in real_dev_ids
            in_holdout = sid in real_holdout_ids
            if not in_dev and not in_holdout:
                continue
            family, source = _family_of(sid, samples[sid], family_map)
            if source == "derived":
                derived_families[sid] = family
            elif source == "missing":
                missing_family_ids.append(sid)
                continue
            key = family.casefold()
            if in_dev:
                dev_families.setdefault(key, []).append(sid)
            if in_holdout:
                holdout_families.setdefault(key, []).append(sid)
        overlap_keys = sorted(set(dev_families) & set(holdout_families))
        if overlap_keys:
            overlap_ids: list[str] = []
            overlap_names: list[str] = []
            for key in overlap_keys:
                overlap_ids.extend(dev_families[key])
                overlap_ids.extend(holdout_families[key])
                overlap_names.append(dev_families[key][0])
            findings.append(_finding(
                "SPLIT_FAMILY_OVERLAP",
                "fail",
                "同一设备/固件 family 同时出现在 real-dev 与 real-holdout: "
                + join_limited(sorted(overlap_names)),
                overlap_ids,
                overlap_names,
            ))
        if derived_families:
            findings.append(_finding(
                "SPLIT_FAMILY_DERIVED",
                "warn",
                "以下样本缺少显式 family，已按 vendor/model 派生: "
                + join_limited([f"{sid}({fam})" for sid, fam in sorted(derived_families.items())]),
                list(derived_families),
                list(derived_families.values()),
            ))
        if missing_family_ids:
            findings.append(_finding(
                "SPLIT_FAMILY_MISSING",
                "warn",
                "以下样本缺少 family，且无法由 vendor/model 派生: "
                + join_limited(sorted(missing_family_ids)),
                missing_family_ids,
            ))

    # ---- HOLDOUT_LABEL_UNREVIEWED ----
    holdout_any: list[str] = []
    for name in HOLDOUT_GROUPS:
        holdout_any.extend(splits.get(name, []))
    unreviewed_holdout: list[str] = []
    label_details: list[str] = []
    for sid in holdout_any:
        sample = samples.get(sid)
        if not sample or _sample_kind(sample) != "vuln":
            continue
        labels = sample.get("labels")
        labels = labels if isinstance(labels, list) else []
        if not labels:
            unreviewed_holdout.append(sid)
            label_details.append(f"{sid}(无标签)")
            continue
        bad_labels: list[str] = []
        for label in labels:
            if not isinstance(label, dict):
                bad_labels.append("?")
            elif nonempty_str(label.get("review")) != "reviewed":
                bad_labels.append(nonempty_str(label.get("id")) or "?")
        if bad_labels:
            unreviewed_holdout.append(sid)
            label_details.append(f"{sid}({'/'.join(bad_labels)})")
    if unreviewed_holdout:
        severity = "fail" if real_mode else "warn"
        findings.append(_finding(
            "HOLDOUT_LABEL_UNREVIEWED",
            severity,
            "Holdout 漏洞样本存在未 reviewed 标签: " + join_limited(sorted(label_details)),
            unreviewed_holdout,
        ))

    # ---- HOLDOUT_ACCESS_LOG_MISSING ----
    if real_mode and holdout_any:
        access_log = manifest_path.parent / "reviews" / "holdout-access.jsonl"
        if not access_log.is_file():
            findings.append(_finding(
                "HOLDOUT_ACCESS_LOG_MISSING",
                "warn",
                f"缺少 Holdout 访问审计日志: {access_log}（访问需授权、用途与时间记录）",
                [],
            ))

    # ---- 信息级问题 ----
    if unknown_refs:
        findings.append(_finding(
            "SPLIT_UNKNOWN_SAMPLE",
            "info",
            "splits 引用了 samples 中不存在的样本 ID: "
            + join_limited([f"{item['split']}:{item['sample']}" for item in unknown_refs]),
            [item["sample"] for item in unknown_refs],
        ))
    if unknown_splits:
        findings.append(_finding(
            "SPLIT_UNKNOWN_SPLIT",
            "info",
            "忽略未知 split 名: " + join_limited(sorted(unknown_splits)),
            [],
        ))

    # 保留每个样本的 id/partition/family 归属，便于审计报告直接引用。
    assignments: list[dict[str, Any]] = []
    for sid in sample_order:
        groups = sorted(set(occurrences.get(sid, [])))
        partition = ""
        for name in groups:
            if name in PARTITION_ORDER:
                partition = name
                break
        if not partition and groups:
            if dataset_kind == "real":
                if "dev" in groups:
                    partition = "real-dev"
                elif "holdout" in groups:
                    partition = "real-holdout"
            else:
                partition = "synthetic-dev"
        family, family_source = _family_of(sid, samples[sid], family_map)
        assignments.append({
            "sample_id": sid,
            "partition": partition,
            "splits": groups,
            "kind": _sample_kind(samples[sid]),
            "family": family,
            "family_source": family_source,
        })

    order_index = {code: index for index, code in enumerate(FINDING_ORDER)}
    findings.sort(key=lambda item: (order_index.get(item["code"], 999), item["code"]))
    severity_counts = Counter(item["severity"] for item in findings)
    if severity_counts.get("fail"):
        status = "fail"
    elif severity_counts.get("warn"):
        status = "warn"
    else:
        status = "pass"
    counts = {
        "samples": len(sample_order),
        "splits": {name: len(splits.get(name, [])) for name in KNOWN_SPLITS if name in splits},
        "dev_side": len(dev_ids | set(splits.get("synthetic-dev", []))),
        "holdout_side": len(holdout_ids),
        "real_negative": len(negative_ids),
        "findings": {
            "fail": severity_counts.get("fail", 0),
            "warn": severity_counts.get("warn", 0),
            "info": severity_counts.get("info", 0),
            "total": len(findings),
        },
    }
    return {
        "schema": SCHEMA_AUDIT,
        "status": status,
        "manifest": str(manifest_path),
        "manifest_sha256": sha256_file(manifest_path),
        "audited_at": utc_now(),
        "dataset_kind": dataset_kind,
        "real_mode": real_mode,
        "counts": counts,
        "samples": assignments,
        "findings": findings,
    }


def load_family_map(path: Path) -> dict[str, str]:
    raw = read_json_file(path, "family-map 文件")
    if not isinstance(raw, dict):
        raise GuardError("family-map 顶层必须是 JSON 对象")
    if isinstance(raw.get("families"), dict):
        raw = raw["families"]
    mapping: dict[str, str] = {}
    for key, value in raw.items():
        name = str(key).strip()
        if not name:
            continue
        if isinstance(value, str):
            family = value.strip()
            if not family:
                raise GuardError(f"family-map 中 {name!r} 的 family 为空")
            mapping[name] = family
        elif isinstance(value, list):
            # {"family-A": ["S-001", "S-002"]} 反向映射。
            for item in value:
                sid = nonempty_str(item)
                if not sid:
                    raise GuardError(f"family-map 中 {name!r} 的样本 ID 列表含空值")
                mapping[sid] = name
        else:
            raise GuardError(f"family-map 中 {name!r} 的值必须是字符串或样本 ID 数组")
    return mapping


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def cmd_audit(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    family_map: dict[str, str] = {}
    if args.family_map:
        family_map = load_family_map(Path(args.family_map))
    payload = audit_manifest(manifest_path, family_map)
    write_json_atomic(Path(args.out), payload)
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"Split 隔离审计: {payload['status']}  (manifest={manifest_path})")
        counts = payload["counts"]
        print(
            f"样本: {counts['samples']}  dev 侧: {counts['dev_side']}  "
            f"holdout 侧: {counts['holdout_side']}  real-negative: {counts['real_negative']}"
        )
        if payload["findings"]:
            for item in payload["findings"]:
                print(f"[{item['severity']}] {item['code']}: {item['message']}")
        else:
            print("未发现 split 隔离问题")
        print(f"审计结果已写入: {args.out}")
    return 1 if payload["status"] == "fail" else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Holdout 隔离审计：检查 split 重复/泄漏、family 重叠、负样本落入开发侧、holdout 标签独立复核与访问日志。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "退出码：0 通过或仅有警告；1 审计失败；2 用法或读取错误。\n"
            "示例：\n"
            "  python scripts/bench_split_guard.py audit --manifest assets/bench/real/manifest.json --out build/split-audit.json\n"
            "  python scripts/bench_split_guard.py audit --manifest manifest.json --out audit.json --family-map families.json --json"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="{audit}")
    audit = sub.add_parser(
        "audit",
        help="审计 manifest 的 split 隔离与 holdout 权限",
        description="读取 bench-manifest/1.0（不改写 manifest），输出 split-audit/1.0 JSON。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    audit.add_argument("--manifest", required=True, help="bench-manifest/1.0 manifest 路径")
    audit.add_argument("--out", required=True, help="审计结果输出路径（split-audit/1.0 JSON）")
    audit.add_argument(
        "--family-map",
        default=None,
        dest="family_map",
        help="可选 family 映射 JSON（{sample_id: family} 或 {\"families\": {...}}）",
    )
    audit.add_argument("--json", action="store_true", help="同时把审计结果以 JSON 打印到 stdout")
    audit.set_defaults(func=cmd_audit)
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
    except GuardError as exc:
        print(f"[错误] {exc.message}", file=sys.stderr)
        return exc.exit_code
    except OSError as exc:
        print(f"[错误] IO 失败: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
