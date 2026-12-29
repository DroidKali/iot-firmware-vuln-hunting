#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把服务级运行记录物化为可导入黑板的 EmulationResult / Evidence。

输入是 `emulation-run-record/1.0`，不是运行日志本身。物化时会重新计算每个
artifact 的 SHA256，拒绝记录与磁盘不一致，避免「运行记录写一套、证据附另一套」。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

import contracts

IMPORT_SCHEMA = "emulation-service-import/1.0"
TOOL = "emulation_record.py"
VERSION = "1.0"


class MaterializeError(ValueError):
    """运行记录不能安全物化；消息首段是稳定错误码。"""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> Optional[str]:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
    except OSError:
        return None
    return h.hexdigest()


def _short(seed: str, n: int = 12) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:n]


def _inside(path: str, root: str) -> bool:
    child = os.path.normcase(os.path.realpath(os.path.abspath(path)))
    base = os.path.normcase(os.path.realpath(os.path.abspath(root)))
    return child == base or child.startswith(base + os.sep)


def _resolve_artifact(base_dir: str, raw_path: Any) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise MaterializeError("ARTIFACT_PATH_INVALID：artifact 路径为空")
    if os.path.isabs(raw_path) or re.match(r"^[A-Za-z]:", raw_path) \
            or ".." in re.split(r"[\\/]", raw_path):
        raise MaterializeError(
            "ARTIFACT_PATH_INVALID：artifact 必须是记录目录内的相对路径：%s"
            % raw_path)
    candidate = os.path.abspath(os.path.join(base_dir, raw_path))
    if not _inside(candidate, base_dir):
        raise MaterializeError(
            "ARTIFACT_PATH_INVALID：相对 artifact 路径逃出记录目录：%s" % raw_path)
    return candidate


def _verify_artifacts(record: Dict[str, Any],
                      base_dir: str) -> Dict[str, Dict[str, Any]]:
    verified: Dict[str, Dict[str, Any]] = {}
    for index, row in enumerate(record.get("artifacts") or []):
        if not isinstance(row, dict):
            raise MaterializeError("ARTIFACT_INVALID：artifacts[%d] 不是对象" % index)
        raw_path = row.get("path")
        full = _resolve_artifact(base_dir, raw_path)
        if not os.path.isfile(full):
            raise MaterializeError(
                "ARTIFACT_NOT_FOUND：artifacts[%d] 不存在：%s" % (index, raw_path))
        digest = sha256_file(full)
        if digest is None:
            raise MaterializeError(
                "ARTIFACT_UNREADABLE：无法读取 artifacts[%d]：%s" % (index, raw_path))
        want = str(row.get("sha256") or "").lower()
        if digest != want:
            raise MaterializeError(
                "ARTIFACT_HASH_MISMATCH：%s 记录 %s，实际 %s"
                % (raw_path, want[:12], digest[:12]))
        size = os.path.getsize(full)
        if row.get("size") is not None and row["size"] != size:
            raise MaterializeError(
                "ARTIFACT_SIZE_MISMATCH：%s 记录 %s，实际 %s"
                % (raw_path, row["size"], size))
        verified[raw_path] = {
            "path": raw_path,
            "sha256": digest,
            "size": size,
            "abs_path": full,
        }
    return verified


def _pick_artifact(verified: Dict[str, Dict[str, Any]],
                   names: Tuple[str, ...]) -> Optional[Dict[str, Any]]:
    by_name = {
        os.path.basename(path.replace("\\", "/")): row
        for path, row in verified.items()
    }
    for name in names:
        if name in by_name:
            return by_name[name]
    return None


def _verify_metadata(record: Dict[str, Any],
                     verified: Dict[str, Dict[str, Any]]) -> None:
    trace = record.get("trace") or {}
    trace_path = trace.get("path")
    if trace_path not in verified:
        raise MaterializeError(
            "TRACE_ARTIFACT_MISSING：trace.path 未登记为 artifact：%s"
            % trace_path)
    if verified[trace_path]["sha256"] != str(trace.get("sha256") or "").lower():
        raise MaterializeError(
            "TRACE_HASH_MISMATCH：trace.sha256 与 artifact 实际哈希不一致")

    events: Dict[str, Dict[str, Any]] = {}
    try:
        with open(verified[trace_path]["abs_path"], encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError("trace 第 %d 行不是对象" % lineno)
                event_id = row.get("event_id")
                if not isinstance(event_id, str) or not event_id:
                    raise ValueError("trace 第 %d 行缺 event_id" % lineno)
                if event_id in events:
                    raise ValueError("trace 事件 ID 重复：%s" % event_id)
                events[event_id] = row
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise MaterializeError("TRACE_INVALID：%s" % exc) from exc

    request = record.get("request") or {}
    response = record.get("response") or {}
    for event_id in trace.get("sink_event_ids") or []:
        event = events.get(event_id)
        if not event:
            raise MaterializeError(
                "TRACE_EVENT_MISSING：sink_event_ids 引用了不存在的事件：%s"
                % event_id)
        if event.get("kind") != "service-handler":
            raise MaterializeError(
                "TRACE_EVENT_INVALID：%s 不是 service-handler" % event_id)
        if event.get("request_id") != request.get("request_id"):
            raise MaterializeError(
                "TRACE_REQUEST_MISMATCH：%s 未绑定本次请求" % event_id)
        if response.get("status_code") is not None \
                and event.get("status_code") != response.get("status_code"):
            raise MaterializeError(
                "TRACE_STATUS_MISMATCH：%s 的响应状态与记录不一致" % event_id)
        for key in ("method", "path"):
            if request.get(key) is not None and event.get(key) != request.get(key):
                raise MaterializeError(
                    "TRACE_REQUEST_MISMATCH：%s 的 %s 与受控请求不一致"
                    % (event_id, key))

    for field, filename in (
            ("stdout_sha256", "service-start.log"),
            ("headers_sha256", "response.headers"),
            ("body_sha256", "response.body")):
        group = (record.get("service_start")
                 if field == "stdout_sha256" else response)
        digest = (group or {}).get(field)
        if digest is None:
            continue
        row = _pick_artifact(verified, (filename,))
        if row is None:
            raise MaterializeError(
                "ARTIFACT_MISSING：缺少 %s 对应的 artifact" % filename)
        if row["sha256"] != str(digest).lower():
            raise MaterializeError(
                "METADATA_HASH_MISMATCH：%s 与 %s 不一致" % (field, filename))

    if record.get("status") == "SUCCESS" \
            and int(record.get("capability_level") or 0) >= 4:
        for name in ("service-start.log", "response.headers",
                     "response.body", "service-trace.jsonl"):
            if _pick_artifact(verified, (name,)) is None:
                raise MaterializeError(
                    "L4_ARTIFACT_MISSING：L4 成功记录缺少 %s" % name)


def _evidence_status(record_status: str) -> str:
    if record_status == "SUCCESS":
        return "parsed"
    if record_status == "PARTIAL":
        return "partial"
    return "failed"


def _evidence_artifact(row: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not row:
        return None
    return {"path": row["path"], "sha256": row["sha256"], "size": row["size"]}


def build_import(record: Dict[str, Any],
                 record_path_or_dir: str) -> Dict[str, Any]:
    """校验 record 与 artifact，返回 `emulation-service-import/1.0`。"""
    errors = contracts.validate_emulation_run_record(record)
    if errors:
        raise MaterializeError(
            "RECORD_INVALID：" + contracts.summarize(errors))
    status = str(record["status"])
    if status == "NOT_RUN":
        raise MaterializeError("RECORD_NOT_RUN：模板或未运行记录不能回写黑板")

    record_path = record_path_or_dir
    if os.path.isdir(record_path_or_dir):
        base_dir = os.path.abspath(record_path_or_dir)
    else:
        base_dir = os.path.dirname(os.path.abspath(record_path_or_dir))
    verified = _verify_artifacts(record, base_dir)
    _verify_metadata(record, verified)
    record_sha = (sha256_file(record_path)
                  if os.path.isfile(record_path) else None)
    if record_sha is None:
        canonical = json.dumps(record, ensure_ascii=False, sort_keys=True,
                               separators=(",", ":")).encode("utf-8")
        record_sha = sha256_bytes(canonical)

    run_id = str(record["run_id"])
    intent_id = str(record["intent_id"])
    firmware_sha = str(record["firmware"]["sha256"]).lower()
    target = record.get("target") or {}
    target_sha = target.get("sha256")
    if isinstance(target_sha, str):
        target_sha = target_sha.lower()
    backend = record.get("backend") or {}
    observed_at = str(record.get("finished_at")
                      or (record.get("service_start") or {}).get("observed_at")
                      or "1970-01-01T00:00:00Z")
    limitations = [str(x) for x in record.get("limitations") or []]
    if status == "PARTIAL" and not limitations:
        limitations = ["运行记录未达到完整服务级验证"]
    ev_status = _evidence_status(status)
    ev_lim = [] if status == "SUCCESS" else limitations
    seed = "|".join((run_id, firmware_sha, intent_id,
                     str((record.get("trace") or {}).get("sha256") or ""),
                     record_sha))
    short = _short(seed)
    start_row = (_pick_artifact(verified, ("service-start.log", "serial.log"))
                 or next(iter(verified.values()), None))
    trace_row = _pick_artifact(verified, ("service-trace.jsonl", "trace.jsonl",
                                          "serial.log"))
    source_base = {
        "type": "emulation",
        "tool": str(backend.get("name") or "qemu-system"),
        "tool_version": str(backend.get("version") or "unverified"),
    }
    rejection = (record.get("failure_category") or "服务运行未完成")
    if status in ("FAILED", "BLOCKED", "TIMED_OUT"):
        limitations = limitations or ["运行失败：%s" % rejection]
        ev_lim = limitations

    start_ev_id = "E-SERVICE-START-" + _short(seed + "|start")
    start_event_args = {
        "service": target.get("service"),
        "binary": target.get("binary"),
        "init_script": target.get("init_script"),
        "start_command": (record.get("service_start") or {}).get("command"),
        "pid": (record.get("service_start") or {}).get("pid"),
        "capability_level": record.get("capability_level"),
    }
    start_ev: Dict[str, Any] = {
        "schema": "evidence/1.1",
        "evidence_id": start_ev_id,
        "run_id": run_id,
        "firmware_sha256": firmware_sha,
        "type": "emulation",
        "observed_at": observed_at,
        "status": ev_status,
        "source": dict(source_base),
        "event": {"type": "service-start", "trigger": False,
                  "args": start_event_args},
    }
    if target_sha:
        start_ev["target_sha256"] = target_sha
    art = _evidence_artifact(start_row)
    if art:
        start_ev["artifact"] = art
        start_ev["source"]["path"] = art["path"]
    if ev_lim:
        start_ev["limitations"] = list(ev_lim)

    evidence: List[Dict[str, Any]] = [start_ev]
    net_refs: List[str] = []
    network = record.get("network") or {}
    response = record.get("response") or {}
    if (record.get("capability_level") or 0) >= 4 or network.get("listen"):
        net_ev_id = "E-SERVICE-NET-" + _short(seed + "|network")
        trace = record.get("trace") or {}
        net_event_args = {
            "service": target.get("service"),
            "protocol": (record.get("expected") or {}).get("protocol")
            or ("http" if (record.get("request") or {}).get("method") else None),
            "listen": network.get("listen") or [],
            "request_id": (record.get("request") or {}).get("request_id"),
            "status_code": response.get("status_code"),
            "trace_event_ids": trace.get("sink_event_ids") or [],
        }
        net_ev: Dict[str, Any] = {
            "schema": "evidence/1.1",
            "evidence_id": net_ev_id,
            "run_id": run_id,
            "firmware_sha256": firmware_sha,
            "type": "emulation",
            "observed_at": observed_at,
            "status": ev_status if response.get("status_code") is not None
            else "partial",
            "source": dict(source_base),
            "event": {"type": "http-request", "trigger": False,
                      "args": net_event_args},
        }
        if target_sha:
            net_ev["target_sha256"] = target_sha
        net_art = _evidence_artifact(trace_row)
        if net_art:
            net_ev["artifact"] = net_art
            net_ev["source"]["path"] = net_art["path"]
        if status != "SUCCESS":
            net_ev["limitations"] = list(limitations or
                                         ["服务监听/请求未完整观察到"])
        evidence.append(net_ev)
        net_refs.append(net_ev_id)

    facts: List[Dict[str, Any]] = []
    start_fact_id = "F-SERVICE-" + _short(seed + "|fact-start")
    facts.append({
        "schema": "fact/1.0",
        "fact_id": start_fact_id,
        "run_id": run_id,
        "firmware_sha256": firmware_sha,
        "type": "runtime-process",
        "observed_at": observed_at,
        "value": {
            "service": target.get("service"),
            "binary": target.get("binary"),
            "start_command": (record.get("service_start") or {}).get("command"),
            "pid": (record.get("service_start") or {}).get("pid"),
            "started": status in ("SUCCESS", "PARTIAL")
            and (record.get("service_start") or {}).get("pid") is not None,
            "capability_level": record.get("capability_level"),
        },
        "evidence_refs": [start_ev_id],
        "source": dict(source_base),
    })
    if network.get("listen") or network.get("request"):
        facts.append({
            "schema": "fact/1.0",
            "fact_id": "F-NET-" + _short(seed + "|fact-net"),
            "run_id": run_id,
            "firmware_sha256": firmware_sha,
            "type": "port-response",
            "observed_at": observed_at,
            "value": {
                "service": target.get("service"),
                "listen": network.get("listen") or [],
                "request": record.get("request"),
                "response": record.get("response"),
                "trace_event_ids": (record.get("trace") or {}).get("sink_event_ids") or [],
            },
            "evidence_refs": [net_refs[0]] if net_refs else [start_ev_id],
            "source": dict(source_base),
        })
    facts.append({
        "schema": "fact/1.0",
        "fact_id": "F-STAGE-" + _short(seed + "|fact-stage"),
        "run_id": run_id,
        "firmware_sha256": firmware_sha,
        "type": "stage",
        "observed_at": observed_at,
        "value": {
            "backend": backend.get("name"),
            "backend_version": backend.get("version"),
            "status": status,
            "capability_level": record.get("capability_level"),
            "failure_category": record.get("failure_category"),
            "network_mode": network.get("mode"),
        },
        "evidence_refs": [start_ev_id],
        "source": dict(source_base),
    })

    evidence_refs = [e["evidence_id"] for e in evidence]
    observations = [
        {"type": "emulation", "kind": "service-start",
         "service": target.get("service"),
         "command": (record.get("service_start") or {}).get("command"),
         "pid": (record.get("service_start") or {}).get("pid")},
    ]
    for listen in network.get("listen") or []:
        observations.append({"type": "emulation", "kind": "network-listen",
                             **listen})
    if (record.get("request") or {}).get("request_id"):
        observations.append({
            "type": "emulation", "kind": "controlled-request",
            "request_id": record["request"].get("request_id"),
            "method": record["request"].get("method"),
            "path": record["request"].get("path"),
        })
    if response.get("status_code") is not None:
        observations.append({
            "type": "emulation", "kind": "http-response",
            "status_code": response.get("status_code"),
            "body_sha256": response.get("body_sha256"),
            "headers_sha256": response.get("headers_sha256"),
        })
    for event_id in (record.get("trace") or {}).get("sink_event_ids") or []:
        observations.append({"type": "emulation", "kind": "service-trace",
                             "event_id": event_id})

    resource = record.get("resource_usage") or {}
    result: Dict[str, Any] = {
        "schema": "emulation-result/1.0",
        "emulation_id": "EMU-SERVICE-" + short,
        "run_id": run_id,
        "intent_id": intent_id,
        "firmware_sha256": firmware_sha,
        "backend": str(backend.get("name") or "qemu-system"),
        "backend_version": str(backend.get("version") or "unverified"),
        "status": status,
        "environment": {
            "mode": "sandbox",
            "host_fallback": False,
            "service": target.get("service"),
            "capability_level": record.get("capability_level"),
            "network": network.get("mode"),
            "sandbox_image": backend.get("sandbox_image"),
            "sandbox_mode": "sandbox",
            "sandbox_timed_out": bool(resource.get("timed_out")),
            "kernel": (record.get("boot") or {}).get("kernel"),
            "kernel_sha256": (record.get("boot") or {}).get("kernel_sha256"),
            "image": (record.get("rootfs") or {}).get("path"),
            "image_sha256": (record.get("rootfs") or {}).get("sha256"),
            "policy_sha256": backend.get("policy_sha256"),
            "serial_log": "serial.log",
        },
        "observations": observations,
        "evidence_refs": evidence_refs,
        "artifacts": [
            {"path": a["path"], "sha256": a["sha256"], "size": a["size"]}
            for a in verified.values()
        ],
        "resource_usage": {
            "duration_s": resource.get("duration_s"),
            "timeout_s": resource.get("timeout_s"),
            "exit_code": resource.get("exit_code"),
            "timed_out": bool(resource.get("timed_out")),
            "serial_bytes": resource.get("serial_bytes"),
            "serial_truncated": bool(resource.get("serial_truncated")),
        },
        "started_at": record.get("started_at") or observed_at,
        "finished_at": record.get("finished_at") or observed_at,
        "limitations": list(limitations),
    }
    if target_sha:
        result["target_sha256"] = target_sha
    if status in ("FAILED", "BLOCKED", "TIMED_OUT"):
        result["failure"] = {
            "category": record.get("failure_category") or "unknown",
            "reason": str((record.get("observations") or {}).get("actual")
                          or rejection),
            "retryable": bool(resource.get("retryable", False)),
        }
    elif status == "PARTIAL" and not result["limitations"]:
        result["limitations"] = ["服务运行只达到部分能力"]

    return {
        "schema": IMPORT_SCHEMA,
        "record_id": "SERVICE-RUN-" + record_sha[:12],
        "record_sha256": record_sha,
        "run_id": run_id,
        "intent_id": intent_id,
        "firmware_sha256": firmware_sha,
        "status": status,
        "capability_level": record.get("capability_level"),
        "evidence": evidence,
        "facts": facts,
        "result": result,
    }


def write_import(record: Dict[str, Any], record_path: str,
                 out_path: str) -> Dict[str, Any]:
    bundle = build_import(record, record_path)
    parent = os.path.dirname(os.path.abspath(out_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(bundle, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    return bundle
