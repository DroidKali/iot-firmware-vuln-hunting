#!/usr/bin/env python3
"""Check the reproducible success criteria for a firmware skill dry-run.

This checker consumes Phase 0–2 artifacts and the Layer 1 scan record.  It does
not execute firmware, call external tools, or infer vulnerability conclusions.
Later-phase artifacts are validated when present, but incomplete Phase 2.5–5
work is reported as a gate-blocking state rather than treated as a scan crash.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

try:
    from contracts import (
        validate_audit_stages,
        validate_audit_task,
        validate_firmware_manifest,
        validate_tool_index,
    )
except ImportError as exc:
    print("[error] contracts.py 不可用: " + str(exc), file=sys.stderr)
    raise SystemExit(2)

SCHEMA = "e2e-dryrun/1.0"
TOOL = "e2e_dryrun_check.py"
VERSION = "1.0"

REQUIRED_FILES = (
    "00-scope.md",
    "00-tool-index.json",
    "00-metrics.json",
    "00-manifest.json",
    "01-manifest.json",
    "02-tiering.json",
    "03-audit-plan.md",
    "20-tasks.json",
    "10-layer1-sinks.json",
)

PLAN_ROW = re.compile(
    r"^\|\s*\[[ xX]\]\s*\|\s*`([^`]+)`\s*\|\s*(T1|T2|T3|SKIP)\s*\|"
)
HEX64 = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
SKIP_DIRS = {"proc", "sys", "dev"}
TOP_DIRS = ("bin", "usr", "etc", "lib")
BOOT_MARKERS = ("bin/sh", "bin/busybox", "etc/init.d")


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def norm_rel(path: str) -> str:
    value = str(path or "").replace("\\", "/").strip()
    while value.startswith("./"):
        value = value[2:]
    return value.strip("/")


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def add_check(checks: List[Dict[str, Any]], cid: str, ok: bool, detail: str) -> None:
    checks.append({"id": cid, "ok": bool(ok), "detail": detail})


def read_json(path: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not os.path.isfile(path):
        return None, "文件不存在"
    try:
        with open(path, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        return None, str(exc)
    if not isinstance(obj, dict):
        return None, "顶层必须是 JSON 对象"
    return obj, None


def iter_rootfs_files(rootfs: str) -> List[str]:
    out: List[str] = []
    for dirpath, dirnames, filenames in os.walk(rootfs):
        rel_dir = os.path.relpath(dirpath, rootfs).replace("\\", "/")
        parts = [] if rel_dir == "." else [p for p in rel_dir.split("/") if p]
        if any(part in SKIP_DIRS for part in parts):
            dirnames[:] = []
            continue
        for name in filenames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            try:
                st = os.stat(full)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                out.append(norm_rel(os.path.relpath(full, rootfs)))
    return sorted(out)


def nested_extract_dirs(rootfs: str) -> List[str]:
    hits: List[str] = []
    for dirpath, dirnames, _ in os.walk(rootfs):
        for name in dirnames:
            if name.endswith("_extract"):
                hits.append(norm_rel(os.path.relpath(os.path.join(dirpath, name), rootfs)))
    return sorted(hits)


def rootfs_ok_project(rootfs: str, files: List[str]) -> Tuple[bool, str]:
    dirs = 0
    for name in TOP_DIRS:
        if os.path.isdir(os.path.join(rootfs, name)):
            dirs += 1
    has_elf_or_script = False
    for rel in files:
        full = os.path.join(rootfs, rel)
        try:
            with open(full, "rb") as fh:
                head = fh.read(64)
        except OSError:
            continue
        if head.startswith(b"\x7fELF") or head.startswith(b"#!"):
            has_elf_or_script = True
            break
    has_boot_marker = any(
        os.path.lexists(os.path.join(rootfs, marker))
        for marker in BOOT_MARKERS
    )
    ok = dirs >= 2 and has_elf_or_script and has_boot_marker
    return ok, (
        f"top_dirs={dirs}/{len(TOP_DIRS)} "
        f"elf_or_script={has_elf_or_script} boot_marker={has_boot_marker}"
    )


def parse_plan(path: str) -> Dict[str, str]:
    rows: Dict[str, str] = {}
    try:
        text = open(path, "r", encoding="utf-8").read()
    except OSError:
        return rows
    for line in text.splitlines():
        match = PLAN_ROW.match(line.strip())
        if match:
            rows[norm_rel(match.group(1))] = match.group(2)
    return rows


def resolve_path(workspace: str, value: Optional[str], default: str) -> str:
    raw = value or default
    if os.path.isabs(raw):
        return os.path.abspath(raw)
    return os.path.abspath(os.path.join(workspace, raw))


def tiering_core(tiering: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(tiering, dict):
        return {}
    direct = tiering.get("tiering")
    if isinstance(direct, dict):
        return direct
    analysis = tiering.get("rootfs_analysis")
    nested = analysis.get("tiering") if isinstance(analysis, dict) else None
    return nested if isinstance(nested, dict) else {}


def collect_expected_files(tiering: Dict[str, Any]) -> Tuple[List[str], List[str], List[str], List[str]]:
    t = tiering_core(tiering)
    lists = []
    for key in ("t1_list", "t2_list", "t3_list", "skip_list"):
        value = t.get(key)
        lists.append([norm_rel(item) for item in value] if isinstance(value, list) else [])
    return lists[0], lists[1], lists[2], lists[3]


def validate_manifest_doc(doc: Optional[Dict[str, Any]], checks: List[Dict[str, Any]],
                          cid: str) -> None:
    if doc is None:
        add_check(checks, cid, False, "文件不存在或无法解析")
        return
    errors = validate_firmware_manifest(doc)
    add_check(
        checks,
        cid,
        not errors,
        "契约通过" if not errors else "；".join(
            f"{item.get('path')}: {item.get('message')}" for item in errors[:3]
        ),
    )


def run_check(workspace: str, firmware_arg: Optional[str], rootfs_arg: Optional[str]) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []
    workspace = os.path.abspath(workspace)

    missing = [
        name for name in REQUIRED_FILES
        if not os.path.isfile(os.path.join(workspace, name))
    ]
    add_check(
        checks,
        "required-artifacts",
        not missing,
        "齐全" if not missing else "缺少: " + ", ".join(missing),
    )

    manifest, manifest_err = read_json(os.path.join(workspace, "00-manifest.json"))
    validate_manifest_doc(manifest, checks, "firmware-manifest")

    metrics, metrics_err = read_json(os.path.join(workspace, "00-metrics.json"))
    tool_index, tool_err = read_json(os.path.join(workspace, "00-tool-index.json"))
    extraction, extraction_err = read_json(os.path.join(workspace, "01-manifest.json"))
    tiering, tiering_err = read_json(os.path.join(workspace, "02-tiering.json"))
    task, task_err = read_json(os.path.join(workspace, "20-tasks.json"))
    layer1, layer1_err = read_json(os.path.join(workspace, "10-layer1-sinks.json"))

    if tool_index is None:
        add_check(checks, "tool-index", False, tool_err or "无法解析")
    else:
        errors = validate_tool_index(tool_index)
        add_check(
            checks,
            "tool-index",
            not errors,
            "契约通过" if not errors else "；".join(
                f"{item.get('path')}: {item.get('message')}" for item in errors[:3]
            ),
        )

    firmware_path = ""
    if firmware_arg:
        firmware_path = os.path.abspath(firmware_arg)
    elif isinstance(manifest, dict):
        image = manifest.get("image") if isinstance(manifest.get("image"), dict) else {}
        if isinstance(image.get("path"), str) and image.get("path"):
            firmware_path = resolve_path(workspace, image["path"], "firmware.bin")
    if not firmware_path:
        firmware_path = resolve_path(workspace, None, "firmware.bin")
    firmware_exists = os.path.isfile(firmware_path)
    firmware_sha = sha256_file(firmware_path) if firmware_exists else None
    firmware_size = os.path.getsize(firmware_path) if firmware_exists else None
    add_check(
        checks,
        "firmware-file",
        firmware_exists and firmware_sha is not None,
        f"{firmware_path} sha256={firmware_sha or '—'} size={firmware_size if firmware_size is not None else '—'}",
    )

    manifest_image = (
        manifest.get("image")
        if isinstance(manifest, dict) and isinstance(manifest.get("image"), dict)
        else {}
    )
    shared_ok = (
        firmware_exists
        and HEX64.match(str(manifest_image.get("sha256") or "")) is not None
        and str(manifest_image.get("sha256") or "").lower() == str(firmware_sha or "").lower()
        and manifest_image.get("size") == firmware_size
    )
    add_check(
        checks,
        "firmware-hash-size",
        shared_ok,
        f"manifest={str(manifest_image.get('sha256') or '—')[:16]}…/{manifest_image.get('size')} "
        f"actual={str(firmware_sha or '—')[:16]}…/{firmware_size}",
    )

    metrics_image = (
        metrics.get("image")
        if isinstance(metrics, dict) and isinstance(metrics.get("image"), dict)
        else {}
    )
    metrics_ok = (
        firmware_sha is not None
        and str(metrics_image.get("sha256") or "").lower() == firmware_sha.lower()
        and metrics_image.get("size") == firmware_size
    )
    add_check(
        checks,
        "phase0-metrics",
        metrics_ok,
        "哈希与大小匹配" if metrics_ok else (
            f"declared={str(metrics_image.get('sha256') or '—')[:16]}…/"
            f"{metrics_image.get('size')} actual={str(firmware_sha or '—')[:16]}…/"
            f"{firmware_size} parse_error={metrics_err or '—'}"
        ),
    )

    scope_path = os.path.join(workspace, "00-scope.md")
    scope_text = ""
    try:
        scope_text = open(scope_path, "r", encoding="utf-8").read()
    except OSError:
        pass
    scope_ok = (
        bool(scope_text.strip())
        and firmware_sha is not None
        and firmware_sha.lower() in scope_text.lower()
    )
    add_check(
        checks,
        "phase0-scope",
        scope_ok,
        "范围非空且绑定固件 SHA256" if scope_ok else "范围文件为空或未写固件哈希",
    )

    rootfs_default = "01-extract/rootfs"
    if isinstance(manifest, dict):
        unpack = manifest.get("unpack")
        if isinstance(unpack, dict) and isinstance(unpack.get("rootfs"), str):
            rootfs_default = unpack["rootfs"]
    rootfs_path = (
        os.path.abspath(rootfs_arg)
        if rootfs_arg
        else resolve_path(workspace, None, rootfs_default)
    )
    rootfs_exists = os.path.isdir(rootfs_path)
    actual_files = iter_rootfs_files(rootfs_path) if rootfs_exists else []
    actual_set = set(actual_files)
    add_check(
        checks,
        "rootfs-path",
        rootfs_exists,
        rootfs_path if rootfs_exists else f"目录不存在: {rootfs_path}",
    )

    nested = nested_extract_dirs(rootfs_path) if rootfs_exists else []
    add_check(
        checks,
        "rootfs-clean",
        rootfs_exists and not nested,
        "无嵌套 *_extract 目录" if not nested else "发现: " + ", ".join(nested[:5]),
    )

    rootfs_ok, rootfs_detail = (
        rootfs_ok_project(rootfs_path, actual_files)
        if rootfs_exists
        else (False, "rootfs 不存在")
    )
    add_check(checks, "rootfs-ok", rootfs_ok, rootfs_detail)

    if extraction is None:
        add_check(checks, "phase1-extraction-record", False, extraction_err or "无法解析")
    else:
        attempts = extraction.get("attempts")
        success_attempts = [
            item for item in attempts
            if isinstance(item, dict) and item.get("verdict") == "success"
        ] if isinstance(attempts, list) else []
        final_rootfs = ""
        final = extraction.get("final")
        if isinstance(final, dict) and isinstance(final.get("rootfs_dir"), str):
            final_rootfs = resolve_path(workspace, final["rootfs_dir"], rootfs_default)
        final_ok = (
            not final_rootfs
            or os.path.realpath(final_rootfs) == os.path.realpath(rootfs_path)
        )
        extraction_ok = (
            extraction.get("rootfs_ok") is True
            and bool(success_attempts)
            and final_ok
        )
        add_check(
            checks,
            "phase1-extraction-record",
            extraction_ok,
            f"rootfs_ok={extraction.get('rootfs_ok')} "
            f"attempts={len(attempts) if isinstance(attempts, list) else 0} "
            f"success={len(success_attempts)} final_matches={final_ok}",
        )

    if tiering is None:
        add_check(checks, "phase2-tiering", False, tiering_err or "无法解析")
        t1_list: List[str] = []
        t2_list: List[str] = []
        t3_list: List[str] = []
        skip_list: List[str] = []
        tiering_file_count = None
    else:
        t1_list, t2_list, t3_list, skip_list = collect_expected_files(tiering)
        analysis = tiering.get("rootfs_analysis")
        tiering_file_count = analysis.get("file_count") if isinstance(analysis, dict) else None
        all_tiered = t1_list + t2_list + t3_list + skip_list
        duplicates = len(all_tiered) - len(set(all_tiered))
        missing_tier = sorted(actual_set - set(all_tiered))
        extra_tier = sorted(set(all_tiered) - actual_set)
        tiering_ok = (
            duplicates == 0
            and not missing_tier
            and not extra_tier
            and tiering_file_count == len(actual_files)
        )
        add_check(
            checks,
            "phase2-tiering",
            tiering_ok,
            f"files={len(actual_files)} records={len(all_tiered)} "
            f"missing={len(missing_tier)} extra={len(extra_tier)} dup={duplicates} "
            f"recorded_file_count={tiering_file_count}",
        )

    plan_path = os.path.join(workspace, "03-audit-plan.md")
    plan_map = parse_plan(plan_path)
    plan_expected = actual_set - set(skip_list)
    plan_ok = set(plan_map) == plan_expected and all(
        plan_map[rel] == (
            "T1" if rel in t1_list else
            "T2" if rel in t2_list else
            "T3" if rel in t3_list else
            "SKIP" if rel in skip_list else ""
        )
        for rel in plan_expected
    )
    add_check(
        checks,
        "phase2-audit-plan",
        plan_ok,
        f"plan_rows={len(plan_map)} non_skip_files={len(plan_expected)} "
        f"rootfs_files={len(actual_files)}",
    )

    if task is None:
        add_check(checks, "phase2-audit-task", False, task_err or "无法解析")
    else:
        task_errors = validate_audit_task(task)
        manifest_id = manifest.get("id") if isinstance(manifest, dict) else None
        task_scope = task.get("scope") if isinstance(task.get("scope"), dict) else {}
        expected_scope = {
            "t1_count": len(t1_list),
            "t2_count": len(t2_list),
            "skip_count": len(skip_list),
        }
        scope_ok = all(task_scope.get(key) == value for key, value in expected_scope.items())
        ealb_expected = None
        if tiering is not None:
            t = tiering_core(tiering)
            ealb_expected = t.get("ealoc_total")
        ealb_ok = (
            isinstance(ealb_expected, (int, float))
            and isinstance(task_scope.get("ealb_total"), (int, float))
            and abs(float(task_scope["ealb_total"]) - float(ealb_expected)) <= 0.01
        )
        agents_ok = task.get("agents") == tiering_core(tiering).get("agents")
        task_ok = (
            not task_errors
            and manifest_id is not None
            and task.get("manifest_id") == manifest_id
            and scope_ok
            and ealb_ok
            and agents_ok
        )
        add_check(
            checks,
            "phase2-audit-task",
            task_ok,
            f"contract_errors={len(task_errors)} manifest_id_ok={task.get('manifest_id') == manifest_id} "
            f"scope_ok={scope_ok} ealb_ok={ealb_ok} agents_ok={agents_ok}",
        )

    if layer1 is None:
        add_check(checks, "layer1-integrity", False, layer1_err or "无法解析")
        add_check(checks, "layer1-engine-recorded", False, "Layer 1 文件无法解析")
        engine_verdict = None
    else:
        integrity = (
            layer1.get("scan_integrity")
            if isinstance(layer1.get("scan_integrity"), dict)
            else None
        )
        verdict = integrity.get("verdict") if integrity else None
        findings = layer1.get("findings")
        valid_verdict = verdict in ("complete", "scoped")
        complete = bool(integrity.get("complete")) if integrity else False
        files_scanned = integrity.get("files_scanned") if integrity else None
        files_partial = integrity.get("files_partial") if integrity else None
        walk_errors = integrity.get("walk_errors") if integrity else None
        scanned_int = isinstance(files_scanned, int) and not isinstance(files_scanned, bool)
        count_ok = (
            scanned_int
            and (verdict == "scoped" or files_scanned == len(actual_files))
            and (not actual_files or files_scanned > 0)
        )
        integrity_ok = (
            integrity is not None
            and valid_verdict
            and not files_partial
            and not walk_errors
            and isinstance(findings, list)
            and count_ok
            and (complete or verdict == "scoped")
        )
        add_check(
            checks,
            "layer1-integrity",
            integrity_ok,
            f"verdict={verdict} complete={complete} scanned={files_scanned} "
            f"rootfs_files={len(actual_files)} partial={files_partial} walk_errors={len(walk_errors or [])}",
        )
        engine = layer1.get("engine_status")
        engine_verdict = engine.get("verdict") if isinstance(engine, dict) else None
        add_check(
            checks,
            "layer1-engine-recorded",
            isinstance(engine, dict) and isinstance(engine_verdict, str),
            f"engine_status.verdict={engine_verdict or '—'}",
        )

    stages_path = os.path.join(workspace, "30-stages.json")
    if os.path.isfile(stages_path):
        stages, stages_err = read_json(stages_path)
        if stages is None:
            add_check(checks, "audit-stages", False, stages_err or "无法解析")
        else:
            errors = validate_audit_stages(stages)
            add_check(
                checks,
                "audit-stages",
                not errors,
                "契约通过" if not errors else "；".join(
                    f"{item.get('path')}: {item.get('message')}" for item in errors[:3]
                ),
            )

    delivery_path = os.path.join(workspace, "41-delivery.json")
    delivery_summary = None
    if os.path.isfile(delivery_path):
        delivery, delivery_err = read_json(delivery_path)
        if delivery is None:
            add_check(checks, "phase5-delivery-record", False, delivery_err or "无法解析")
        else:
            delivery_summary = {
                "status": delivery.get("status"),
                "passed": delivery.get("passed"),
                "blocked_reasons": delivery.get("blocked_reasons") or [],
            }
            add_check(
                checks,
                "phase5-delivery-record",
                isinstance(delivery.get("status"), str) and isinstance(delivery.get("passed"), bool),
                f"status={delivery.get('status')} passed={delivery.get('passed')}",
            )

    passed = sum(1 for item in checks if item["ok"])
    failed = len(checks) - passed
    degradations = []
    if engine_verdict == "skipped":
        degradations.append("Layer 1 结构引擎 skipped（regex-only scan）")
    if isinstance(extraction, dict) and extraction.get("rootfs_ok") is True:
        warnings = extraction.get("warnings")
        if isinstance(warnings, list):
            degradations.extend(str(item) for item in warnings)

    return {
        "schema": SCHEMA,
        "tool": TOOL,
        "version": VERSION,
        "generated_at": utc_now(),
        "workspace": workspace,
        "firmware": {
            "path": firmware_path,
            "exists": firmware_exists,
            "sha256": firmware_sha,
            "size": firmware_size,
        },
        "rootfs": {
            "path": rootfs_path,
            "exists": rootfs_exists,
            "file_count": len(actual_files),
        },
        "phase5": delivery_summary,
        "acceptable_degradations": degradations,
        "summary": {"total": len(checks), "passed": passed, "failed": failed},
        "ok": failed == 0,
        "verdict": "pass" if failed == 0 else "fail",
        "checks": checks,
    }


def main() -> int:
    ap = argparse.ArgumentParser(
        description="校验真实固件 dry-run 的 Phase 0–2/Layer 1 产物与成功标准"
    )
    ap.add_argument("--workspace", required=True, help="审计工作目录（含 00-*..20-* 产物）")
    ap.add_argument("--firmware", help="固件镜像路径；缺省读 00-manifest.json 的 image.path")
    ap.add_argument("--rootfs", help="rootfs 路径；缺省读 00-manifest.json 的 unpack.rootfs")
    ap.add_argument("--json", dest="json_out", help="输出 JSON 路径")
    ap.add_argument("--pretty", action="store_true", help="缩进输出")
    args = ap.parse_args()

    workspace = os.path.abspath(args.workspace)
    if not os.path.isdir(workspace):
        print("[error] 工作目录不存在: " + workspace, file=sys.stderr)
        return 2

    result = run_check(workspace, args.firmware, args.rootfs)
    text = json.dumps(result, ensure_ascii=False, indent=2 if args.pretty else None)
    if args.json_out:
        try:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
        except OSError as exc:
            print("[error] 无法写入 JSON: " + str(exc), file=sys.stderr)
            return 2
        print(f"[e2e-dryrun] {result['verdict']} ({result['summary']['passed']}/{result['summary']['total']}) -> {args.json_out}")
    else:
        print(text)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
