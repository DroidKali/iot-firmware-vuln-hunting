#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""多 Agent 协同：咨询式派单、分片候选合并与覆盖汇总（G-18）。

边界
----
* dispatch 只生成建议分配，不授予执行权；worker 仍必须调用
  board_scheduler.py claim，由黑板锁、CAS、lease_id 与 fence 决定唯一持有者。
* merge 只合并已落盘的独立分片候选文件，不执行固件，也不把候选升级成漏洞。
* coverage 汇总调度任务与分片产物完成度，不替代 Coverage Gate 或 Phase 5。
* 同一位置保留置信度更高的候选，其余 ID 写入 dupes；同一候选 ID 对应不同
  内容时拒绝合并，避免静默覆盖审计结论。

子命令：dispatch / merge / coverage。
退出码：0 成功；1 冲突或校验失败；2 用法/IO 错误；3 分片不完整。
"""
from __future__ import annotations

import argparse
import copy
import datetime
import hashlib
import json
import os
import posixpath
import re
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    from board_events import canonical_json
    from board_scheduler import collect_ready, readiness
    from board_store import BoardStore, StoreError
    from contracts import validate_candidate
except Exception as exc:  # pragma: no cover
    raise SystemExit(f"无法加载同目录模块：{exc}")

VERSION = "1.0"
DISPATCH_SCHEMA = "multiagent-dispatch/1.0"
MERGE_SCHEMA = "multiagent-merge/1.0"
COVERAGE_SCHEMA = "multiagent-coverage/1.0"
SHARD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

CONFIDENCE_RANK = {
    "confirmed": 7,
    "validated": 6,
    "high": 5,
    "medium": 4,
    "candidate": 3,
    "low": 2,
    "hypothesis": 1,
}
STATUS_RANK = {
    "confirmed": 7,
    "validated": 6,
    "pending_dynamic_validation": 5,
    "pending_static_analysis": 4,
    "hypothesis": 3,
    "blocked_by_environment": 2,
    "not_reproduced": 2,
    "not_applicable": 1,
    "not_found": 1,
}


class MultiAgentError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = 1,
                 details: Optional[List[Dict[str, Any]]] = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.details = details or []

    def as_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "ok": False,
            "code": self.code,
            "message": self.message,
        }
        if self.details:
            out["details"] = self.details
        return out


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _read_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_write_json(path: str, obj: Any) -> None:
    target = os.path.abspath(path)
    parent = os.path.dirname(target) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".multiagent-", suffix=".tmp",
                               dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(obj, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _optional_out(path: Optional[str], payload: Dict[str, Any]) -> None:
    if path:
        _atomic_write_json(path, payload)


def _validate_workers(values: Sequence[str]) -> List[str]:
    workers: List[str] = []
    seen = set()
    for raw in values:
        worker = str(raw).strip()
        if not worker:
            raise MultiAgentError("WORKER_REQUIRED", "worker 名称不能为空", 2)
        if worker in seen:
            raise MultiAgentError(
                "WORKER_DUPLICATE", f"worker 重复：{worker}", 2)
        seen.add(worker)
        workers.append(worker)
    if not workers:
        raise MultiAgentError("WORKER_REQUIRED", "至少需要一个 worker", 2)
    return workers


def cmd_dispatch(args: argparse.Namespace) -> Dict[str, Any]:
    workers = _validate_workers(args.worker)
    limit = args.limit
    if limit is not None and limit < 1:
        raise MultiAgentError("LIMIT_INVALID", "--limit 必须是正整数", 2)
    try:
        store = BoardStore.load(args.workspace)
    except (StoreError, OSError, ValueError) as exc:
        raise MultiAgentError("BOARD_LOAD_ERROR", f"无法加载黑板：{exc}", 2)
    ready = [row for row in collect_ready(store) if row.get("state") == "READY"]
    if limit is not None:
        selected = ready[:limit]
    else:
        selected = ready
    assignments: List[Dict[str, Any]] = []
    for index, worker in enumerate(workers):
        rows = selected[index::len(workers)]
        if rows:
            assignments.append({"worker": worker, "intents": rows})
    out = {
        "schema": DISPATCH_SCHEMA,
        "ok": True,
        "advisory": True,
        "claim_required": True,
        "run_id": store.state.get("run_id"),
        "firmware_sha256": store.state.get("firmware_sha256"),
        "generated_at": _utc_now(),
        "workers": workers,
        "ready_total": len(ready),
        "assigned": len(selected),
        "unassigned": len(ready) - len(selected),
        "assignments": assignments,
        "note": "派单不授予执行权；每个 worker 必须独立 claim，CAS/租约决定唯一持有者。",
    }
    _optional_out(args.out, out)
    return out


def _normalize_file(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MultiAgentError("CANDIDATE_LOCATION_INVALID",
                              "候选 file 必须是非空相对路径")
    text = value.strip().replace("\\", "/")
    if text.startswith("/") or re.match(r"^[A-Za-z]:", text):
        raise MultiAgentError("CANDIDATE_LOCATION_INVALID",
                              f"候选 file 不得是绝对路径：{value!r}")
    normalized = posixpath.normpath(text)
    if normalized in ("", ".", "..") or normalized.startswith("../"):
        raise MultiAgentError("CANDIDATE_LOCATION_INVALID",
                              f"候选 file 不得逃出 rootfs：{value!r}")
    return normalized


def _candidate_location(candidate: Dict[str, Any]) -> Tuple[str, str, Any]:
    path = _normalize_file(candidate.get("file"))
    for key in ("offset", "line"):
        if key in candidate and candidate[key] is not None:
            value = candidate[key]
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise MultiAgentError(
                    "CANDIDATE_LOCATION_INVALID",
                    f"候选 {candidate.get('id')} 的 {key} 必须是非负整数")
            return path, key, value
    function = candidate.get("function")
    if isinstance(function, str) and function.strip():
        return path, "function", function.strip()
    return path, "unique", None


def _location_key(shard_id: str, candidate: Dict[str, Any],
                 location: Tuple[str, str, Any]) -> str:
    path, kind, value = location
    if kind == "unique":
        return f"unique:{shard_id}:{candidate.get('id')}"
    return f"{path}|{kind}|{value}"


def _location_label(location: Tuple[str, str, Any]) -> str:
    path, kind, value = location
    if kind == "offset":
        return f"{path}:0x{value:x}"
    if kind == "line":
        return f"{path}:{value}"
    if kind == "function":
        return f"{path}#{value}"
    return path


def _confidence_rank(candidate: Dict[str, Any]) -> int:
    confidence = str(candidate.get("confidence") or "").strip().lower()
    status = str(candidate.get("status") or "").strip().lower()
    return max(CONFIDENCE_RANK.get(confidence, 0),
               STATUS_RANK.get(status, 0))


def _dupes_of(candidate: Dict[str, Any]) -> List[str]:
    raw = candidate.get("dupes")
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise MultiAgentError(
            "CANDIDATE_DUPES_INVALID",
            f"候选 {candidate.get('id')} 的 dupes 必须是字符串数组")
    dupes: List[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise MultiAgentError(
                "CANDIDATE_DUPES_INVALID",
                f"候选 {candidate.get('id')} 的 dupes 含非法 ID")
        dupes.append(item)
    return dupes


def _parse_candidate_file(path: str) -> Tuple[List[Dict[str, Any]],
                                                List[Dict[str, Any]]]:
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            raw = fh.read()
    except OSError as exc:
        raise MultiAgentError("SHARD_READ_ERROR",
                              f"无法读取分片候选：{path}：{exc}", 2)
    rows: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    stripped = raw.lstrip("\ufeff \t\r\n")
    if stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("candidates"), list):
            schema = doc.get("schema")
            if schema not in (None, "candidates/1.0"):
                errors.append({"line": 1, "col": 1,
                               "code": "UNSUPPORTED_SCHEMA",
                               "message": f"不支持的候选 schema：{schema!r}"})
            for index, item in enumerate(doc["candidates"], 1):
                if isinstance(item, dict):
                    rows.append(item)
                else:
                    errors.append({"line": index, "col": 1,
                                   "code": "CANDIDATE_NOT_OBJECT",
                                   "message": "候选条目必须是 JSON 对象"})
            return rows, errors
        if isinstance(doc, dict) and "id" in doc:
            return [doc], errors
        if doc is not None:
            errors.append({"line": 1, "col": 1, "code": "CANDIDATE_SHAPE",
                           "message": "候选 JSON 既不是 envelope，也不是单条候选"})
            return rows, errors
    for lineno, line in enumerate(raw.splitlines(), 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        try:
            item = json.loads(text)
        except json.JSONDecodeError as exc:
            errors.append({"line": lineno, "col": exc.colno,
                           "code": "JSON_PARSE_ERROR",
                           "message": exc.msg})
            continue
        if not isinstance(item, dict):
            errors.append({"line": lineno, "col": 1,
                           "code": "CANDIDATE_NOT_OBJECT",
                           "message": "候选行必须是 JSON 对象"})
            continue
        rows.append(item)
    return rows, errors


def _validate_shard_candidates(rows: Sequence[Dict[str, Any]]) -> Tuple[
        List[Dict[str, Any]], List[Dict[str, Any]]]:
    errors: List[Dict[str, Any]] = []
    candidates: List[Dict[str, Any]] = []
    seen = set()
    for index, row in enumerate(rows, 1):
        contract_errors = validate_candidate(row)
        if contract_errors:
            for err in contract_errors:
                errors.append({
                    "index": index,
                    "code": err.get("code", "CANDIDATE_INVALID"),
                    "path": err.get("path", f"candidates[{index - 1}]"),
                    "message": err.get("message", ""),
                })
            continue
        candidate_id = str(row.get("id") or "").strip()
        if not candidate_id:
            errors.append({"index": index, "code": "CANDIDATE_ID_INVALID",
                           "path": f"candidates[{index - 1}].id",
                           "message": "候选 id 不能为空"})
            continue
        if candidate_id in seen:
            errors.append({"index": index, "code": "DUPLICATE_ID",
                           "path": f"candidates[{index - 1}].id",
                           "message": f"分片内候选 ID 重复：{candidate_id}"})
            continue
        seen.add(candidate_id)
        try:
            _candidate_location(row)
            _dupes_of(row)
        except MultiAgentError as exc:
            errors.append({"index": index, "code": exc.code,
                           "path": f"candidates[{index - 1}]",
                           "message": exc.message})
            continue
        candidates.append(copy.deepcopy(row))
    return candidates, errors


def _shard_expected_files(shard: Dict[str, Any]) -> List[str]:
    raw: Any = shard.get("file_list")
    if not isinstance(raw, list):
        raw = shard.get("files")
    if isinstance(raw, list) and all(isinstance(item, str) for item in raw):
        return sorted(set(raw))
    items = shard.get("items")
    if isinstance(items, list):
        files = [item.get("file") for item in items
                 if isinstance(item, dict) and isinstance(item.get("file"), str)]
        return sorted(set(files))
    return []


def _load_tiering(path: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    try:
        doc = _read_json(path)
    except OSError as exc:
        raise MultiAgentError("TIERING_READ_ERROR",
                              f"无法读取 tiering：{path}：{exc}", 2)
    except json.JSONDecodeError as exc:
        raise MultiAgentError("TIERING_PARSE_ERROR",
                              f"tiering 不是合法 JSON：{exc}", 2)
    if not isinstance(doc, dict) or not isinstance(doc.get("shards"), list) \
            or not doc["shards"]:
        raise MultiAgentError("TIERING_INVALID",
                              "tiering 必须包含非空 shards 数组", 2)
    shards: List[Dict[str, Any]] = []
    seen = set()
    for index, row in enumerate(doc["shards"]):
        if not isinstance(row, dict):
            raise MultiAgentError("TIERING_INVALID",
                                  f"shards[{index}] 必须是对象", 2)
        shard_id = row.get("id")
        if not isinstance(shard_id, str) or not SHARD_ID_RE.fullmatch(shard_id) \
                or ".." in shard_id:
            raise MultiAgentError(
                "SHARD_ID_INVALID",
                f"分片 ID 必须是安全文件名：{shard_id!r}", 2)
        if shard_id in seen:
            raise MultiAgentError("SHARD_ID_DUPLICATE",
                                  f"分片 ID 重复：{shard_id}", 2)
        seen.add(shard_id)
        shards.append({"id": shard_id,
                       "expected_files": _shard_expected_files(row)})
    return doc, shards


def _find_shard_file(shards_dir: str, shard_id: str) -> Optional[str]:
    names = (
        f"20-findings-candidates.{shard_id}.jsonl",
        f"20-findings-candidates.{shard_id}.json",
        f"{shard_id}.jsonl",
        f"{shard_id}.json",
    )
    for name in names:
        path = os.path.join(shards_dir, name)
        if os.path.isfile(path):
            return path
    return None


def _merge_entries(entries: Sequence[Tuple[str, Dict[str, Any]]]) -> Tuple[
        List[Dict[str, Any]], List[Dict[str, Any]], int]:
    by_id: Dict[str, Tuple[str, Dict[str, Any]]] = {}
    unique_entries: List[Tuple[str, Dict[str, Any]]] = []
    identical_duplicates = 0
    for shard_id, candidate in entries:
        candidate_id = candidate["id"]
        if candidate_id in by_id:
            previous_shard, previous = by_id[candidate_id]
            if canonical_json(previous) == canonical_json(candidate):
                identical_duplicates += 1
                continue
            raise MultiAgentError(
                "CANDIDATE_ID_CONFLICT",
                f"候选 ID {candidate_id} 在分片 {previous_shard} 与 "
                f"{shard_id} 中内容不一致",
                details=[{"candidate_id": candidate_id,
                          "shards": [previous_shard, shard_id]}])
        by_id[candidate_id] = (shard_id, candidate)
        unique_entries.append((shard_id, candidate))

    groups: Dict[str, List[Tuple[str, Dict[str, Any], Tuple[str, str, Any]]]] = {}
    for shard_id, candidate in unique_entries:
        location = _candidate_location(candidate)
        key = _location_key(shard_id, candidate, location)
        groups.setdefault(key, []).append((shard_id, candidate, location))

    merged: List[Dict[str, Any]] = []
    conflicts: List[Dict[str, Any]] = []
    collapsed = 0
    for rows in groups.values():
        ranked = sorted(
            rows,
            key=lambda item: (-_confidence_rank(item[1]),
                              item[0], str(item[1].get("id"))),
        )
        winner_shard, winner, location = ranked[0]
        winner_copy = copy.deepcopy(winner)
        dupes = _dupes_of(winner_copy)
        winner_score = _confidence_rank(winner)
        if len(ranked) > 1:
            for loser_shard, loser, _loser_location in ranked[1:]:
                loser_id = str(loser.get("id"))
                dupes.append(loser_id)
                dupes.extend(_dupes_of(loser))
                loser_score = _confidence_rank(loser)
                conflicts.append({
                    "location": _location_label(location),
                    "winner_id": winner.get("id"),
                    "winner_shard": winner_shard,
                    "winner_confidence": winner.get("confidence"),
                    "winner_score": winner_score,
                    "loser_id": loser.get("id"),
                    "loser_shard": loser_shard,
                    "loser_confidence": loser.get("confidence"),
                    "loser_score": loser_score,
                    "resolution": ("higher-confidence"
                                   if winner_score > loser_score
                                   else "deterministic-tie-break"),
                })
                collapsed += 1
        unique_dupes = sorted(set(dupes))
        if unique_dupes:
            winner_copy["dupes"] = unique_dupes
        merged.append(winner_copy)

    def _sort_key(candidate: Dict[str, Any]) -> Tuple[Any, ...]:
        location = _candidate_location(candidate)
        path, kind, value = location
        kind_rank = {"offset": 0, "line": 1, "function": 2, "unique": 3}[kind]
        numeric = value if isinstance(value, int) else -1
        text = value if isinstance(value, str) else ""
        return path, kind_rank, numeric, text, str(candidate.get("id"))

    merged.sort(key=_sort_key)
    return merged, conflicts, identical_duplicates + collapsed


def _shard_coverage(shards: Sequence[Dict[str, Any]],
                    inputs: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    by_id = {row.get("shard_id"): row for row in inputs}
    complete = sum(1 for shard in shards
                   if (by_id.get(shard["id"]) or {}).get("status") == "complete")
    missing = sum(1 for shard in shards
                  if (by_id.get(shard["id"]) or {}).get("status") == "missing")
    invalid = len(shards) - complete - missing
    expected_files = sorted({
        path for shard in shards for path in shard.get("expected_files") or []
    })
    total = len(shards)
    return {
        "status": "complete" if complete == total else "incomplete",
        "total_shards": total,
        "complete_shards": complete,
        "missing_shards": missing,
        "invalid_shards": invalid,
        "expected_files": len(expected_files),
        "complete_rate": round(complete / total, 6) if total else 0.0,
    }


def cmd_merge(args: argparse.Namespace) -> Dict[str, Any]:
    tiering, shards = _load_tiering(args.tiering)
    inputs: List[Dict[str, Any]] = []
    entries: List[Tuple[str, Dict[str, Any]]] = []
    details: List[Dict[str, Any]] = []
    for shard in shards:
        shard_id = shard["id"]
        path = _find_shard_file(args.shards_dir, shard_id)
        if path is None:
            row = {"shard_id": shard_id, "path": None,
                   "sha256": None, "status": "missing",
                   "candidates": 0, "errors": []}
            inputs.append(row)
            details.append({"shard_id": shard_id, "code": "SHARD_MISSING",
                            "message": "分片候选文件不存在"})
            continue
        rows, errors = _parse_candidate_file(path)
        candidates: List[Dict[str, Any]] = []
        if not errors:
            candidates, errors = _validate_shard_candidates(rows)
        status = "complete" if not errors else "invalid"
        inputs.append({
            "shard_id": shard_id,
            "path": path,
            "sha256": _sha256_file(path),
            "status": status,
            "candidates": len(candidates),
            "errors": errors,
        })
        if errors:
            details.append({"shard_id": shard_id,
                            "code": "SHARD_INVALID",
                            "message": f"{len(errors)} 个候选错误"})
        else:
            entries.extend((shard_id, candidate) for candidate in candidates)

    coverage = _shard_coverage(shards, inputs)
    report: Dict[str, Any] = {
        "schema": MERGE_SCHEMA,
        "ok": True,
        "status": "complete",
        "generated_at": _utc_now(),
        "tiering": {
            "path": args.tiering,
            "sha256": _sha256_file(args.tiering),
            "shards": len(shards),
        },
        "inputs": inputs,
        "coverage": coverage,
        "conflicts": [],
        "duplicates": 0,
        "candidates": {"input": len(entries), "output": 0, "collapsed": 0},
    }
    if coverage["status"] != "complete":
        report["ok"] = False
        report["status"] = "incomplete"
        report["errors"] = details
        if args.report:
            _atomic_write_json(args.report, report)
        raise MultiAgentError(
            "SHARDS_INCOMPLETE",
            "存在缺失或非法的分片候选，拒绝生成合并结果",
            3, details)

    try:
        merged, conflicts, duplicates = _merge_entries(entries)
    except MultiAgentError as exc:
        report["ok"] = False
        report["status"] = "conflict"
        report["errors"] = [{"code": exc.code, "message": exc.message}]
        if args.report:
            _atomic_write_json(args.report, report)
        raise

    merged_doc = {"schema": "candidates/1.0", "candidates": merged}
    _atomic_write_json(args.out, merged_doc)
    report["conflicts"] = conflicts
    report["duplicates"] = duplicates
    report["candidates"] = {
        "input": len(entries),
        "output": len(merged),
        "collapsed": len(entries) - len(merged),
    }
    report["output"] = {
        "path": args.out,
        "sha256": _sha256_file(args.out),
        "candidates": len(merged),
    }
    if args.report:
        _atomic_write_json(args.report, report)
    return report


def cmd_coverage(args: argparse.Namespace) -> Dict[str, Any]:
    try:
        store = BoardStore.load(args.workspace)
    except (StoreError, OSError, ValueError) as exc:
        raise MultiAgentError("BOARD_LOAD_ERROR", f"无法加载黑板：{exc}", 2)
    intents = [row for row in store.state.get("intents") or []
               if isinstance(row, dict)]
    by_id = {row.get("intent_id"): row for row in intents}
    by_status: Dict[str, int] = {
        "open": 0, "claimed": 0, "done": 0, "failed": 0, "cancelled": 0
    }
    by_outcome: Dict[str, int] = {}
    workers: Dict[str, Dict[str, int]] = {}
    unfinished: List[Dict[str, Any]] = []
    for intent in intents:
        status = str(intent.get("status") or "unknown")
        by_status[status] = by_status.get(status, 0) + 1
        outcome = intent.get("outcome")
        if outcome:
            by_outcome[str(outcome)] = by_outcome.get(str(outcome), 0) + 1
        worker = intent.get("completed_worker") or intent.get("worker")
        if isinstance(worker, str) and worker:
            counts = workers.setdefault(worker, {})
            counts[status] = counts.get(status, 0) + 1
        if status in ("open", "claimed"):
            verdict, reason = readiness(intent, by_id)
            unfinished.append({
                "intent_id": intent.get("intent_id"),
                "status": status,
                "state": verdict if status == "open" else "CLAIMED",
                "reason": reason,
                "worker": intent.get("worker"),
            })

    ready_count = sum(1 for row in unfinished
                      if row["status"] == "open" and row["state"] == "READY")
    waiting_count = sum(1 for row in unfinished
                        if row["status"] == "open" and row["state"] == "WAITING")
    blocked_count = sum(1 for row in unfinished
                        if row["status"] == "open" and row["state"] == "BLOCKED")
    total = len(intents)
    terminal = by_status.get("done", 0) + by_status.get("failed", 0) \
        + by_status.get("cancelled", 0)
    if total == 0:
        task_status = "empty"
    elif terminal < total:
        task_status = "in-progress"
    elif by_status.get("failed", 0) or by_status.get("cancelled", 0):
        task_status = "partial"
    else:
        task_status = "complete"

    shard_coverage: Optional[Dict[str, Any]] = None
    if args.merge_report:
        try:
            merge_report = _read_json(args.merge_report)
        except OSError as exc:
            raise MultiAgentError(
                "MERGE_REPORT_READ_ERROR",
                f"无法读取 merge report：{args.merge_report}：{exc}", 2)
        except json.JSONDecodeError as exc:
            raise MultiAgentError(
                "MERGE_REPORT_INVALID",
                f"merge report 不是合法 JSON：{exc}")
        if not isinstance(merge_report, dict) \
                or merge_report.get("schema") != MERGE_SCHEMA \
                or not isinstance(merge_report.get("coverage"), dict):
            raise MultiAgentError(
                "MERGE_REPORT_INVALID",
                f"merge report 必须使用 {MERGE_SCHEMA} 且包含 coverage")
        shard_coverage = copy.deepcopy(merge_report["coverage"])

    if task_status == "in-progress" or (
            shard_coverage and shard_coverage.get("status") != "complete"):
        overall = "incomplete"
    elif task_status in ("partial", "empty"):
        overall = "partial"
    else:
        overall = "complete"

    out = {
        "schema": COVERAGE_SCHEMA,
        "ok": True,
        "generated_at": _utc_now(),
        "run_id": store.state.get("run_id"),
        "firmware_sha256": store.state.get("firmware_sha256"),
        "status": overall,
        "tasks": {
            "status": task_status,
            "total": total,
            "terminal": terminal,
            "ready": ready_count,
            "waiting": waiting_count,
            "blocked": blocked_count,
            "by_status": by_status,
            "by_outcome": by_outcome,
            "completion_rate": round(terminal / total, 6) if total else 0.0,
            "success_rate": (round(by_status.get("done", 0) / total, 6)
                             if total else 0.0),
            "unfinished": unfinished,
        },
        "workers": workers,
        "shards": shard_coverage,
        "boundary": "这是调度任务与分片产物完成度汇总，不替代 Coverage Gate 或 Phase 5。",
    }
    _optional_out(args.out, out)
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="board_multiagent.py",
        description="多 Agent 咨询式派单、候选合并与覆盖汇总（G-18）")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    dispatch = sub.add_parser("dispatch", help="为 READY Intent 生成建议分配")
    dispatch.add_argument("--workspace", required=True)
    dispatch.add_argument("--worker", action="append", required=True)
    dispatch.add_argument("--limit", type=int)
    dispatch.add_argument("--out")

    merge = sub.add_parser("merge", help="合并独立分片候选文件")
    merge.add_argument("--tiering", required=True)
    merge.add_argument("--shards-dir", required=True, dest="shards_dir")
    merge.add_argument("--out", required=True)
    merge.add_argument("--report")

    coverage = sub.add_parser("coverage",
                              help="汇总调度任务与分片产物完成度")
    coverage.add_argument("--workspace", required=True)
    coverage.add_argument("--merge-report", dest="merge_report")
    coverage.add_argument("--out")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "dispatch":
            out = cmd_dispatch(args)
        elif args.command == "merge":
            out = cmd_merge(args)
        elif args.command == "coverage":
            out = cmd_coverage(args)
        else:  # pragma: no cover
            return 2
    except MultiAgentError as exc:
        print(json.dumps(exc.as_dict(), ensure_ascii=False, indent=2))
        print(f"[multiagent] {exc.code}: {exc.message}", file=sys.stderr)
        return exc.exit_code
    except (OSError, ValueError, StoreError) as exc:
        out = {"ok": False, "code": "MULTIAGENT_ERROR", "message": str(exc)}
        print(json.dumps(out, ensure_ascii=False, indent=2))
        print(f"[multiagent] MULTIAGENT_ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
