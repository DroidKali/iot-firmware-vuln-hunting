#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AFL++ fuzz 适配器。

边界
----
* run 只通过 sandbox_run.py 执行；没有宿主回退；
* 计划绑定 run、Intent、固件哈希、目标哈希、种子树哈希与 harness；
* crash 必须对应 crash 目录中的普通文件，并由适配器重新哈希；
  runner 自报 crash_count 不能单独升级结果；
* 明确区分 crash / no-crash-observed / blocked / incomplete；
* parse 只读取既有产物，不执行目标或 harness。

用法
----
    python scripts/adapter_fuzz.py plan --target fw/rootfs/usr/sbin/parser \
        --firmware-root fw --corpus seeds --run-id RUN-1 \
        --intent-id INTENT-1 --firmware-sha256 <64hex> \
        --harness-cmd "/firmware/usr/sbin/parser @@" \
        --json fuzz-plan.json
    python scripts/adapter_fuzz.py run --plan fuzz-plan.json --out out/
    python scripts/adapter_fuzz.py parse --plan fuzz-plan.json \
        --runner out/fuzz-runner.json --sandbox out/sandbox-run.json \
        --crash-dir out/fuzz-out/default/crashes

退出码：0 SUCCESS/解析完成；1 FAILED/PARTIAL；2 用法；3 BLOCKED；
4 策略；5 资源准入；124 TIMED_OUT。纯标准库。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    from contracts import summarize as _contract_summary
    from contracts import validate_emulation_result as _validate_emulation_result
    from contracts import validate_fuzz_import as _validate_fuzz_import
    from contracts import validate_fuzz_plan as _validate_fuzz_plan
    from contracts import validate_fuzz_result as _validate_fuzz_result
except Exception:  # pragma: no cover
    _contract_summary = None
    _validate_emulation_result = None
    _validate_fuzz_import = None
    _validate_fuzz_plan = None
    _validate_fuzz_result = None

VERSION = "1.0"
TOOL = "adapter_fuzz.py"
SCHEMA_PLAN = "fuzz-plan/1.0"
SCHEMA_RESULT = "fuzz-result/1.0"
SCHEMA_IMPORT = "fuzz-import/1.0"
DEFAULT_IMAGE = "iot-fw/aflplus:latest"
DEFAULT_TIMEOUT = 120
DEFAULT_MAX_CRASHES = 64
DEFAULT_MAX_CRASH_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_CORPUS_FILES = 256
DEFAULT_MAX_CORPUS_BYTES = 64 * 1024 * 1024
SANDBOX_TIMEOUT_PAD = 60
PROCESS_TIMEOUT_PAD = 60
HERE = os.path.dirname(os.path.abspath(__file__))
SANDBOX_RUN = os.path.join(HERE, "sandbox_run.py")
RUNNER = os.path.join(HERE, "fuzz_runner.py")

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_BLOCKED = 3
EXIT_POLICY = 4
EXIT_ADMISSION = 5
EXIT_TIMEOUT = 124


class AdapterError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = EXIT_FAILED) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))


def short_hash(value: Any, n: int = 12) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()[:n]


def file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _write_bytes(path: str, data: bytes) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".fuzz-", dir=parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _write_json(path: str, obj: Any) -> None:
    data = (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    _write_bytes(path, data)


def _mtime_iso(path: str) -> str:
    return datetime.fromtimestamp(os.path.getmtime(path), timezone.utc) \
        .isoformat(timespec="seconds").replace("+00:00", "Z")


def _stable_mtime(path: Optional[str]) -> str:
    if isinstance(path, str) and path and os.path.isfile(path):
        try:
            return _mtime_iso(path)
        except OSError:
            pass
    return "1970-01-01T00:00:00Z"


def _artifact(path: str) -> Dict[str, Any]:
    return {"path": os.path.abspath(path), "sha256": file_sha256(path),
            "size": os.path.getsize(path)}


def _inside(child: str, parent: str) -> bool:
    try:
        return os.path.commonpath([os.path.realpath(child),
                                   os.path.realpath(parent)]) \
            == os.path.realpath(parent)
    except (OSError, ValueError):
        return False


def _container_path(firmware_root: str, path: str) -> Optional[str]:
    root = os.path.realpath(firmware_root)
    target = os.path.realpath(path)
    try:
        rel = os.path.relpath(target, root)
    except ValueError:
        return None
    if rel == os.pardir or rel.startswith(os.pardir + os.sep):
        return None
    return "/firmware/" + rel.replace(os.sep, "/")


def _safe_remove(path: str) -> None:
    if not os.path.lexists(path):
        return
    mode = os.lstat(path).st_mode
    if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
        os.unlink(path)
        return
    shutil.rmtree(path)


def _blocker(code: str, message: str, next_action: str) -> Dict[str, str]:
    return {"code": code, "message": message, "next_action": next_action}


def _scan_corpus(root: str, max_files: int,
                 max_bytes: int) -> Tuple[List[Dict[str, Any]], List[str]]:
    if not os.path.isdir(root):
        return [], ["CORPUS_MISSING: 种子目录不存在"]
    files: List[Dict[str, Any]] = []
    errors: List[str] = []
    total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in list(dirnames):
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                errors.append("CORPUS_SYMLINK: 种子目录包含符号链接：%s" % full)
        for name in filenames:
            full = os.path.join(dirpath, name)
            try:
                st = os.lstat(full)
            except OSError as exc:
                errors.append("CORPUS_UNREADABLE: %s: %s" % (full, exc))
                continue
            if not stat.S_ISREG(st.st_mode):
                errors.append("CORPUS_NOT_REGULAR: 种子必须是普通文件：%s" % full)
                continue
            if len(files) >= max_files:
                errors.append("CORPUS_TOO_MANY: 种子文件数超过 %d" % max_files)
                break
            total += st.st_size
            if total > max_bytes:
                errors.append("CORPUS_TOO_LARGE: 种子总字节数超过 %d" % max_bytes)
                break
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            files.append({
                "relative_path": rel,
                "host_path": os.path.abspath(full),
                "size": st.st_size,
                "sha256": file_sha256(full),
            })
        if errors:
            break
    files.sort(key=lambda row: row["relative_path"])
    if not files and not errors:
        errors.append("CORPUS_EMPTY: 种子目录至少需要一个普通文件")
    return files, errors


def _corpus_manifest(files: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    digest = hashlib.sha256()
    for row in files:
        line = "%s\0%d\0%s\n" % (row["relative_path"], row["size"],
                                 row["sha256"])
        digest.update(line.encode("utf-8"))
    return {
        "file_count": len(files),
        "total_bytes": sum(int(row["size"]) for row in files),
        "tree_sha256": digest.hexdigest(),
    }


def _requires(value: Optional[str], name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AdapterError("USAGE", "缺少 --%s" % name, EXIT_USAGE)
    return value.strip()


def build_plan(target: str, firmware_root: str, corpus: str,
               run_id: str, intent_id: str, firmware_sha256: str,
               harness_cmd: str, image: str = DEFAULT_IMAGE,
               timeout_s: int = DEFAULT_TIMEOUT,
               max_crashes: int = DEFAULT_MAX_CRASHES,
               max_crash_bytes: int = DEFAULT_MAX_CRASH_BYTES,
               max_corpus_files: int = DEFAULT_MAX_CORPUS_FILES,
               max_corpus_bytes: int = DEFAULT_MAX_CORPUS_BYTES,
               target_sha256: Optional[str] = None) -> Dict[str, Any]:
    run_id = _requires(run_id, "run-id")
    intent_id = _requires(intent_id, "intent-id")
    firmware_sha256 = _requires(firmware_sha256, "firmware-sha256").lower()
    if not all(ch in "0123456789abcdef" for ch in firmware_sha256) \
            or len(firmware_sha256) != 64:
        raise AdapterError("USAGE", "--firmware-sha256 必须是 64 位十六进制",
                           EXIT_USAGE)
    if timeout_s <= 0:
        raise AdapterError("USAGE", "--timeout 必须是正整数", EXIT_USAGE)
    for name, value in (
        ("max-crashes", max_crashes),
        ("max-crash-bytes", max_crash_bytes),
        ("max-corpus-files", max_corpus_files),
        ("max-corpus-bytes", max_corpus_bytes),
    ):
        if value <= 0:
            raise AdapterError("USAGE", "--%s 必须是正整数" % name, EXIT_USAGE)
    fw = os.path.abspath(firmware_root)
    tgt = os.path.abspath(target)
    corp = os.path.abspath(corpus)
    if not os.path.isdir(fw):
        raise AdapterError("USAGE", "firmware root 不存在：%s" % fw, EXIT_USAGE)
    if not os.path.isfile(tgt):
        raise AdapterError("USAGE", "target 不存在或不是普通文件：%s" % tgt,
                           EXIT_USAGE)
    if not _inside(tgt, fw):
        raise AdapterError("USAGE", "target 必须位于 firmware root 内",
                           EXIT_USAGE)
    actual_target_hash = file_sha256(tgt)
    if target_sha256 and actual_target_hash != target_sha256.lower():
        raise AdapterError("USAGE", "--target-sha256 与目标实际哈希不一致",
                           EXIT_USAGE)
    try:
        harness_argv = shlex.split(harness_cmd, posix=True)
    except ValueError as exc:
        raise AdapterError("USAGE", "无法解析 --harness-cmd：%s" % exc,
                           EXIT_USAGE)
    if not harness_argv:
        raise AdapterError("USAGE", "--harness-cmd 不能为空", EXIT_USAGE)
    target_container = _container_path(fw, tgt)
    if not target_container:
        raise AdapterError("USAGE", "无法映射 target 到 /firmware", EXIT_USAGE)
    normalized_argv: List[str] = []
    for token in harness_argv:
        if token == tgt:
            normalized_argv.append(target_container)
        elif fw in token:
            raise AdapterError(
                "USAGE",
                "harness 参数使用容器路径，不得包含宿主 firmware root：%s" % token,
                EXIT_USAGE)
        else:
            normalized_argv.append(token)
    input_mode = "file" if "@@" in normalized_argv else "stdin"
    files, errors = _scan_corpus(corp, max_corpus_files, max_corpus_bytes)
    if errors:
        raise AdapterError("USAGE", "; ".join(errors[:4]), EXIT_USAGE)
    corpus_info = _corpus_manifest(files)
    plan: Dict[str, Any] = {
        "schema": SCHEMA_PLAN,
        "tool": TOOL,
        "version": VERSION,
        "plan_id": "",
        "run_id": run_id,
        "intent_id": intent_id,
        "firmware_sha256": firmware_sha256,
        "firmware_root": fw,
        "target": {
            "host_path": tgt,
            "container_path": target_container,
            "sha256": actual_target_hash,
            "size": os.path.getsize(tgt),
        },
        "corpus": {
            "host_path": corp,
            **corpus_info,
        },
        "runtime": {
            "backend": "afl++",
            "image": image,
            "network": "none",
            "mode": "sandbox",
            "python": "python3",
        },
        "execution": {
            "target": target_container,
            "firmware_root": "/firmware",
            "harness_argv": normalized_argv,
            "input_mode": input_mode,
            "seeds": "/out/fuzz-seeds",
            "output": "/out/fuzz-out",
        },
        "budget": {"timeout_s": int(timeout_s)},
        "limits": {
            "max_crashes": int(max_crashes),
            "max_crash_bytes": int(max_crash_bytes),
            "max_corpus_files": int(max_corpus_files),
            "max_corpus_bytes": int(max_corpus_bytes),
        },
        "limitations": [
            "harness 必须能在同一容器镜像内运行；跨架构目标需要在 harness 中接入相应的 "
            "QEMU user/Qiling/Unicorn 等手段。",
            "容器网络固定为 none；需要网络输入的服务必须先在镜像内重定向为文件输入。",
            "AFL++ 的长时 campaign 需要自行周期性回写，本计划只覆盖一次有界预算。",
        ],
    }
    plan["plan_id"] = "FPL-" + short_hash(
        {key: value for key, value in plan.items() if key != "plan_id"})
    validate_plan_doc(plan)
    return plan


def validate_plan_doc(plan: Any) -> None:
    if not isinstance(plan, dict):
        raise AdapterError("PLAN_INVALID", "计划顶层必须是对象", EXIT_USAGE)
    if _validate_fuzz_plan is not None:
        errs = _validate_fuzz_plan(plan)
        if errs:
            raise AdapterError(
                "PLAN_INVALID",
                _contract_summary(errs) if _contract_summary else str(errs),
                EXIT_USAGE)
    if plan.get("schema") != SCHEMA_PLAN:
        raise AdapterError("PLAN_SCHEMA", "计划 schema 必须是 %s" % SCHEMA_PLAN,
                           EXIT_USAGE)


def verify_plan(plan: Dict[str, Any]) -> List[Dict[str, str]]:
    blockers: List[Dict[str, str]] = []
    fw = plan.get("firmware_root")
    target = (plan.get("target") or {}).get("host_path")
    if not isinstance(fw, str) or not os.path.isdir(fw):
        blockers.append(_blocker("FIRMWARE_ROOT_MISSING", "firmware root 已不存在",
                                 "重新解包固件并生成计划"))
    if not isinstance(target, str) or not os.path.isfile(target) \
            or not _inside(target, str(fw or "")):
        blockers.append(_blocker("TARGET_MISSING", "目标已不存在或越出 firmware root",
                                 "重新检查目标并生成计划"))
    else:
        expected = (plan.get("target") or {}).get("sha256")
        if expected and file_sha256(target) != expected:
            blockers.append(_blocker("TARGET_HASH_MISMATCH", "目标哈希已变化",
                                     "重新生成计划"))
    corpus = plan.get("corpus") or {}
    limits = plan.get("limits") or {}
    files, errors = _scan_corpus(
        str(corpus.get("host_path") or ""),
        int(limits.get("max_corpus_files") or DEFAULT_MAX_CORPUS_FILES),
        int(limits.get("max_corpus_bytes") or DEFAULT_MAX_CORPUS_BYTES))
    current = _corpus_manifest(files) if not errors else {}
    if errors:
        blockers.append(_blocker("CORPUS_INVALID", "; ".join(errors[:3]),
                                 "修复种子目录后重新生成计划"))
    elif current.get("tree_sha256") != corpus.get("tree_sha256") \
            or current.get("file_count") != corpus.get("file_count") \
            or current.get("total_bytes") != corpus.get("total_bytes"):
        blockers.append(_blocker("CORPUS_HASH_MISMATCH", "种子树在计划生成后已变化",
                                 "重新生成计划，避免把未登记语料带入执行"))
    return blockers


def _copy_corpus_to_out(plan: Dict[str, Any], seeds_out: str) -> None:
    corpus = plan.get("corpus") or {}
    limits = plan.get("limits") or {}
    files, errors = _scan_corpus(
        str(corpus.get("host_path") or ""),
        int(limits.get("max_corpus_files") or DEFAULT_MAX_CORPUS_FILES),
        int(limits.get("max_corpus_bytes") or DEFAULT_MAX_CORPUS_BYTES))
    if errors:
        raise AdapterError("CORPUS_INVALID", "; ".join(errors[:3]), EXIT_BLOCKED)
    current = _corpus_manifest(files)
    if current.get("tree_sha256") != corpus.get("tree_sha256"):
        raise AdapterError("CORPUS_HASH_MISMATCH", "复制前种子树哈希不一致",
                           EXIT_BLOCKED)
    _safe_remove(seeds_out)
    os.makedirs(seeds_out, exist_ok=True)
    for index, row in enumerate(files):
        dest = os.path.join(seeds_out, "%06d" % index)
        with open(row["host_path"], "rb") as src_fh, \
                open(dest, "wb") as dst_fh:
            shutil.copyfileobj(src_fh, dst_fh)
        if file_sha256(dest) != row["sha256"]:
            raise AdapterError("SEED_COPY_MISMATCH",
                               "复制后的种子哈希不一致：%s" % row["relative_path"],
                               EXIT_BLOCKED)


def _load_json_artifact(path: Optional[str], default: Dict[str, Any]) -> Dict[str, Any]:
    if not path or not os.path.isfile(path):
        return dict(default)
    try:
        doc = _read_json(path)
    except (OSError, ValueError):
        return dict(default, _path=path)
    if not isinstance(doc, dict):
        return dict(default, _path=path)
    doc["_path"] = path
    return doc


def _load_runner(path: Optional[str]) -> Dict[str, Any]:
    return _load_json_artifact(path, {})


def _load_sandbox(path: Optional[str]) -> Dict[str, Any]:
    return _load_json_artifact(path, {})


def _hash_regular_file(path: str, max_bytes: int) -> Tuple[str, int]:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValueError("无法读取 crash 文件：%s" % exc)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("crash 路径不是普通文件")
    if st.st_size > max_bytes:
        raise ValueError("crash 文件超过 %d 字节" % max_bytes)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            raise ValueError("crash 打开后不是普通文件")
        if opened.st_size > max_bytes:
            raise ValueError("crash 文件超过 %d 字节" % max_bytes)
        digest = hashlib.sha256()
        size = 0
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                size += len(chunk)
                if size > max_bytes:
                    raise ValueError("crash 文件超过 %d 字节" % max_bytes)
                digest.update(chunk)
        return digest.hexdigest(), size
    finally:
        if fd >= 0:
            os.close(fd)


def _no_symlink_between(root: str, path: str) -> bool:
    root_abs = os.path.abspath(root)
    path_abs = os.path.abspath(path)
    try:
        rel = os.path.relpath(path_abs, root_abs)
    except ValueError:
        return False
    if rel == os.pardir or rel.startswith(os.pardir + os.sep):
        return False
    current = root_abs
    for part in rel.split(os.sep):
        if part in ("", "."):
            continue
        current = os.path.join(current, part)
        if os.path.islink(current):
            return False
    return True


def scan_crashes(crash_dir: Optional[str], plan: Dict[str, Any],
                 run_id: str, root: Optional[str] = None) -> Tuple[
                     List[Dict[str, Any]], List[Dict[str, str]], bool]:
    crashes: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    if not crash_dir or not os.path.lexists(crash_dir):
        return crashes, errors, False
    if root is not None and not _no_symlink_between(root, crash_dir):
        errors.append({"path": crash_dir, "code": "CRASH_DIR_SYMLINK",
                       "message": "crash 路径越出产物根或在父级包含符号链接"})
        return crashes, errors, False
    try:
        mode = os.lstat(crash_dir).st_mode
    except OSError as exc:
        errors.append({"path": crash_dir, "code": "CRASH_DIR_UNREADABLE",
                       "message": str(exc)})
        return crashes, errors, False
    if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
        errors.append({"path": crash_dir, "code": "CRASH_DIR_UNSAFE",
                       "message": "crash 目录不得是符号链接或非目录"})
        return crashes, errors, False
    max_crashes = int((plan.get("limits") or {}).get("max_crashes")
                      or DEFAULT_MAX_CRASHES)
    max_bytes = int((plan.get("limits") or {}).get("max_crash_bytes")
                    or DEFAULT_MAX_CRASH_BYTES)
    names: List[str] = []
    truncated = False
    try:
        with os.scandir(crash_dir) as entries:
            for entry in entries:
                if not entry.name.startswith(("id:", "id_", "crash-")):
                    continue
                if len(names) >= max_crashes:
                    truncated = True
                    break
                names.append(entry.name)
    except OSError as exc:
        errors.append({"path": crash_dir, "code": "CRASH_DIR_UNREADABLE",
                       "message": str(exc)})
        return crashes, errors, False
    for name in sorted(names):
        path = os.path.join(crash_dir, name)
        try:
            digest, size = _hash_regular_file(path, max_bytes)
        except (OSError, ValueError) as exc:
            errors.append({"path": path, "code": "CRASH_ARTIFACT_UNSAFE",
                           "message": str(exc)})
            continue
        crashes.append({
            "crash_id": "FC-" + short_hash({
                "run": run_id, "name": name, "sha256": digest}),
            "path": os.path.abspath(path),
            "sha256": digest,
            "size": size,
        })
    return crashes, errors, truncated


def _evidence_target(plan: Dict[str, Any], target_path: str) -> Dict[str, Any]:
    return {
        "schema": "evidence/1.1",
        "evidence_id": "E-FZ-TGT-" + short_hash({
            "run": plan.get("run_id"),
            "sha": (plan.get("target") or {}).get("sha256")}),
        "run_id": plan.get("run_id"),
        "firmware_sha256": plan.get("firmware_sha256"),
        "type": "static", "observed_at": _mtime_iso(target_path),
        "status": "parsed",
        "source": {"type": "manual", "tool": TOOL, "path": target_path},
        "artifact": _artifact(target_path),
        "limitations": ["只证明目标文件字节；不证明 harness 或 fuzz campaign 可用。"],
    }


def _evidence_run(plan: Dict[str, Any], source_path: str,
                  artifact_path: Optional[str], status: str,
                  outcome: str, rc: Optional[int], timed_out: bool) -> Dict[str, Any]:
    src = {"type": "dynamic", "tool": "afl++", "path": os.path.abspath(source_path)}
    artifact = _artifact(artifact_path) \
        if artifact_path and os.path.isfile(artifact_path) else None
    ev_status = "parsed"
    limitations = ["运行证据只证明本次 runner 与沙箱执行链产生了这些结果。"]
    if status in ("FAILED", "BLOCKED", "TIMED_OUT"):
        ev_status = "failed"
        limitations.append("本次执行未完整完成，不能据此推断目标不存在崩溃。")
    elif status == "PARTIAL":
        ev_status = "partial"
        limitations.append("本次 campaign 未完整完成或产物不完整。")
    return {
        "schema": "evidence/1.1",
        "evidence_id": "E-FZ-RUN-" + short_hash({
            "run": plan.get("run_id"), "plan": plan.get("plan_id"),
            "outcome": outcome, "status": status,
            "artifact": (artifact or {}).get("sha256")}),
        "run_id": plan.get("run_id"),
        "firmware_sha256": plan.get("firmware_sha256"),
        "type": "fuzzing", "observed_at": _stable_mtime(source_path),
        "status": ev_status,
        "source": src, "artifact": artifact,
        "event": {"type": "run", "trigger": False,
                  "args": {"outcome": outcome, "status": status,
                           "exit_code": rc, "timed_out": timed_out}},
        "limitations": limitations,
    }


def _evidence_crash(plan: Dict[str, Any], crash: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "schema": "evidence/1.1",
        "evidence_id": "E-FZ-CRASH-" + short_hash({
            "run": plan.get("run_id"), "crash": crash.get("crash_id")}),
        "run_id": plan.get("run_id"),
        "firmware_sha256": plan.get("firmware_sha256"),
        "type": "fuzzing", "observed_at": _stable_mtime(crash.get("path")),
        "status": "parsed",
        "source": {"type": "dynamic", "tool": "afl++",
                   "path": crash.get("path")},
        "artifact": {
            "path": crash.get("path"),
            "sha256": crash.get("sha256"),
            "size": crash.get("size"),
        },
        "event": {"type": "crash", "trigger": True,
                  "args": {"crash_id": crash.get("crash_id"),
                           "sha256": crash.get("sha256"),
                           "size": crash.get("size")}},
        "limitations": [
            "crash 文件只证明该输入让目标或 harness 异常退出，不证明可利用或根因唯一。",
            "需要离线复现、最小化并与静态候选证据关联后才能形成漏洞结论。",
        ],
    }


def _evidence_failure(plan: Dict[str, Any], failure: Dict[str, Any],
                      source_path: Optional[str]) -> Dict[str, Any]:
    src = {"type": "dynamic", "tool": "afl++"}
    if source_path and os.path.isfile(source_path):
        src["path"] = os.path.abspath(source_path)
    return {
        "schema": "evidence/1.1",
        "evidence_id": "E-FZ-FAIL-" + short_hash({
            "run": plan.get("run_id"), "failure": failure}),
        "run_id": plan.get("run_id"),
        "firmware_sha256": plan.get("firmware_sha256"),
        "type": "fuzzing", "observed_at": _stable_mtime(source_path),
        "status": "parsed",
        "source": src,
        "artifact": _artifact(source_path)
        if source_path and os.path.isfile(source_path) else None,
        "event": {"type": "exception", "trigger": False,
                  "args": {"category": failure.get("category"),
                           "reason": failure.get("reason")}},
        "limitations": ["阻断/失败证据只描述本次执行环境；不能据此判断目标没有漏洞。"],
    }


def _fact_target(plan: Dict[str, Any], evidence_id: str) -> Dict[str, Any]:
    target = plan.get("target") or {}
    return {
        "schema": "fact/1.0",
        "fact_id": "F-FZ-TGT-" + short_hash({
            "run": plan.get("run_id"), "sha": target.get("sha256")}),
        "run_id": plan.get("run_id"),
        "firmware_sha256": plan.get("firmware_sha256"),
        "type": "file", "observed_at": _stable_mtime(target.get("host_path")),
        "value": {"path": target.get("host_path"),
                  "container_path": target.get("container_path"),
                  "sha256": target.get("sha256")},
        "evidence_refs": [evidence_id],
        "source": {"type": "manual", "tool": TOOL,
                   "path": target.get("host_path")},
    }


def _fact_run(plan: Dict[str, Any], evidence_refs: List[str], outcome: str,
              status: str, crash_count: int, rc: Optional[int],
              failure: Optional[Dict[str, Any]],
              observed_at: str) -> Dict[str, Any]:
    value: Dict[str, Any] = {
        "outcome": outcome, "status": status, "backend": "afl++",
        "crash_count": crash_count, "sandbox_exit_code": rc,
    }
    if failure:
        value["failure"] = failure
    return {
        "schema": "fact/1.0",
        "fact_id": "F-FZ-RUN-" + short_hash({
            "run": plan.get("run_id"), "plan": plan.get("plan_id"),
            "outcome": outcome, "status": status}),
        "run_id": plan.get("run_id"),
        "firmware_sha256": plan.get("firmware_sha256"),
        "type": "stage", "observed_at": observed_at, "value": value,
        "evidence_refs": evidence_refs,
        "source": {"type": "dynamic", "tool": "afl++",
                   "path": (plan.get("execution") or {}).get("target")},
    }


def _fact_crash(plan: Dict[str, Any], crash: Dict[str, Any],
                evidence_id: str, observed_at: str) -> Dict[str, Any]:
    return {
        "schema": "fact/1.0",
        "fact_id": "F-FZ-CRASH-" + short_hash({
            "run": plan.get("run_id"), "crash": crash.get("crash_id")}),
        "run_id": plan.get("run_id"),
        "firmware_sha256": plan.get("firmware_sha256"),
        "type": "other", "observed_at": observed_at,
        "value": {"observation": "fuzz-crash",
                  "crash_id": crash.get("crash_id"),
                  "sha256": crash.get("sha256"),
                  "size": crash.get("size")},
        "evidence_refs": [evidence_id],
        "source": {"type": "dynamic", "tool": "afl++",
                   "path": crash.get("path")},
    }


def _duration_seconds(started: Any, finished: Any) -> Optional[float]:
    try:
        first = datetime.fromisoformat(str(started).replace("Z", "+00:00"))
        last = datetime.fromisoformat(str(finished).replace("Z", "+00:00"))
        return round((last - first).total_seconds(), 3)
    except Exception:
        return None


def _failure(category: str, reason: str, retryable: bool) -> Dict[str, Any]:
    return {"category": category, "reason": reason, "retryable": retryable}


def build_import(plan: Dict[str, Any], runner: Dict[str, Any],
                 sandbox: Dict[str, Any], crash_dir: Optional[str],
                 mode: str, runner_path: Optional[str] = None,
                 sandbox_path: Optional[str] = None,
                 plan_path: Optional[str] = None,
                 artifact_root: Optional[str] = None,
                 plan_blockers: Optional[List[Dict[str, str]]] = None,
                 extra_errors: Optional[List[Dict[str, str]]] = None) -> Dict[str, Any]:
    errors = list(extra_errors or [])
    blockers = list(plan_blockers or [])
    warnings: List[str] = []
    rc = sandbox.get("exit_code") if isinstance(sandbox, dict) else None
    timed_out = bool(sandbox.get("timed_out")) or rc == EXIT_TIMEOUT \
        or bool(runner.get("timed_out"))
    actual_sandbox_mode = sandbox.get("mode") if isinstance(sandbox, dict) else None
    policy_blocked = bool(
        isinstance(sandbox, dict) and sandbox
        and (sandbox.get("host_fallback")
             or actual_sandbox_mode not in ("sandbox", "offline")
             or (mode == "sandbox" and actual_sandbox_mode == "offline")))
    sandbox_missing = mode == "sandbox" and not sandbox and not blockers
    runner_missing = not runner
    runner_schema_bad = bool(runner) and runner.get("schema") != "fuzz-runner/1.0"
    if runner_schema_bad:
        errors.append({"path": runner_path or "$", "code": "RUNNER_SCHEMA",
                       "message": "fuzz runner 报告 schema 不是 fuzz-runner/1.0"})
    runner_error = runner.get("error") if isinstance(runner.get("error"), dict) else {}
    runner_blocked = runner.get("status") == "blocked" \
        or runner_error.get("category") in ("tool-unavailable",
                                            "seeds-unavailable")
    pre_blocked = bool(blockers or policy_blocked or sandbox_missing
                       or rc in (EXIT_BLOCKED, EXIT_POLICY, EXIT_ADMISSION)
                       or runner_blocked)
    crashes: List[Dict[str, Any]] = []
    crash_errors: List[Dict[str, str]] = []
    crashes_truncated = False
    if not pre_blocked:
        crashes, crash_errors, crashes_truncated = scan_crashes(
            crash_dir, plan, str(plan.get("run_id") or ""),
            root=artifact_root)
        errors.extend(crash_errors)
    claimed = runner.get("crash_count")
    try:
        claimed_count = int(claimed) if claimed is not None else None
    except (TypeError, ValueError):
        claimed_count = None
        errors.append({"path": runner_path or "$", "code": "RUNNER_CRASH_COUNT",
                       "message": "runner.crash_count 不是整数"})
    if not pre_blocked and claimed_count is not None \
            and claimed_count != len(crashes):
        if claimed_count > 0 and not crashes:
            errors.append({
                "path": runner_path or "$",
                "code": "RUNNER_CRASH_WITHOUT_ARTIFACT",
                "message": "runner 声称发现 crash，但 crash 目录没有可复核文件"})
        else:
            warnings.append(
                "runner 报告的 crash_count=%d 与实际可复核文件数=%d 不一致；"
                "适配器只采用实际文件。" % (claimed_count, len(crashes)))
    if crashes and runner.get("status") not in (None, "completed"):
        warnings.append("runner 状态为 %r，但 crash 目录存在可复核文件；结果按 PARTIAL 处理。"
                        % runner.get("status"))
    if crashes_truncated:
        warnings.append("crash 文件数量超过 max_crashes，只取证了前 %d 个。"
                        % int((plan.get("limits") or {}).get("max_crashes")
                              or DEFAULT_MAX_CRASHES))

    failure: Optional[Dict[str, Any]] = None
    outcome = "incomplete"
    if policy_blocked:
        status = "BLOCKED"
        outcome = "blocked"
        failure = _failure("policy-blocked", "沙箱报告不是 sandbox 模式或 host_fallback=true",
                           False)
    elif sandbox_missing:
        status = "BLOCKED"
        outcome = "blocked"
        failure = _failure("sandbox-report-missing",
                           "sandbox_run.py 未产生可复核报告", True)
    elif blockers:
        status = "BLOCKED"
        outcome = "blocked"
        failure = _failure(
            "plan-blocked",
            "; ".join("%s: %s" % (b.get("code"), b.get("message"))
                      for b in blockers[:4]),
            False)
    elif rc in (EXIT_BLOCKED, EXIT_POLICY, EXIT_ADMISSION) or runner_blocked:
        status = "BLOCKED"
        outcome = "blocked"
        category = "sandbox-unavailable"
        if rc == EXIT_POLICY:
            category = "policy-blocked"
        elif runner_error.get("category") == "tool-unavailable":
            category = "tool-unavailable"
        elif runner_error.get("category") == "seeds-unavailable":
            category = "seeds-unavailable"
        failure = _failure(
            category,
            str(runner_error.get("message")
                or ("sandbox_run.py 未能提供隔离执行环境，退出码 %r" % rc)),
            bool(runner_error.get("retryable", rc in (EXIT_BLOCKED, EXIT_ADMISSION))))
    elif crashes:
        outcome = "crash"
        partial = bool(
            timed_out or crashes_truncated
            or rc not in (None, 0)
            or runner_schema_bad
            or runner.get("ok") is False
            or runner.get("status") not in (None, "completed")
            or runner.get("fuzz_exit_code") not in (None, 0)
            or crash_errors)
        status = "PARTIAL" if partial else "SUCCESS"
        if partial:
            failure = _failure(
                "campaign-incomplete" if timed_out else "runner-inconsistent",
                "已观察到可复核 crash，但 campaign 未完整完成或 runner 产物不一致",
                True)
    elif timed_out:
        outcome = "incomplete"
        status = "TIMED_OUT"
        failure = _failure("timeout", "fuzz campaign 在预算内未完成", True)
    elif claimed_count and not crashes:
        outcome = "incomplete"
        status = "FAILED"
        failure = _failure("runner-artifact-mismatch",
                           "runner 自报 crash 但缺少 crash 文件，拒绝升级", False)
    elif runner_missing:
        outcome = "incomplete"
        status = "FAILED"
        failure = _failure("runner-report-missing",
                           "fuzz runner 未写报告（rc=%r）" % rc, True)
    elif runner_schema_bad:
        outcome = "incomplete"
        status = "FAILED"
        failure = _failure("runner-report-invalid",
                           "fuzz runner 报告 schema 无法识别，拒绝当完整结果",
                           False)
    elif crash_errors:
        outcome = "incomplete"
        status = "PARTIAL"
        failure = _failure("artifact-incomplete",
                           "crash 目录存在无法安全复核的条目，不能判定为未发现", True)
    elif runner_error or runner.get("ok") is False \
            or runner.get("status") not in (None, "completed") \
            or rc not in (None, 0) \
            or runner.get("fuzz_exit_code") not in (None, 0):
        outcome = "incomplete"
        status = "FAILED"
        failure = _failure(
            str(runner_error.get("category") or "afl-error"),
            str(runner_error.get("message")
                or "runner 未正常完成（sandbox rc=%r, fuzz rc=%r）"
                % (rc, runner.get("fuzz_exit_code"))),
            bool(runner_error.get("retryable", False)))
    else:
        outcome = "no-crash-observed"
        status = "SUCCESS"

    fallback_time = _stable_mtime(runner_path or sandbox_path or crash_dir)
    started = (sandbox.get("started_at") or runner.get("started_at")
               or fallback_time)
    finished = (sandbox.get("finished_at") or runner.get("finished_at")
                or fallback_time)
    image = (sandbox.get("image")
             or (plan.get("runtime") or {}).get("image")
             or DEFAULT_IMAGE)
    sandbox_block = {
        "mode": actual_sandbox_mode if actual_sandbox_mode in ("sandbox", "offline")
        else ("offline" if mode == "offline" else None),
        "exit_code": rc,
        "timed_out": timed_out,
        "image": image,
    }
    execution_block = {
        "mode": mode,
        "host_fallback": False,
        "sandbox": sandbox_block,
    }
    target_path = (plan.get("target") or {}).get("host_path")
    evidence: List[Dict[str, Any]] = []
    facts: List[Dict[str, Any]] = []
    if isinstance(target_path, str) and os.path.isfile(target_path):
        target_ev = _evidence_target(plan, target_path)
        evidence.append(target_ev)
        facts.append(_fact_target(plan, target_ev["evidence_id"]))
    run_source = runner_path or crash_dir or ""
    run_ev = _evidence_run(plan, run_source, runner_path or sandbox_path,
                           status, outcome, rc, timed_out)
    evidence.append(run_ev)
    run_refs = [run_ev["evidence_id"]]
    for crash in crashes:
        crash_ev = _evidence_crash(plan, crash)
        evidence.append(crash_ev)
        facts.append(_fact_crash(plan, crash, crash_ev["evidence_id"],
                                 crash_ev["observed_at"]))
        run_refs.append(crash_ev["evidence_id"])
    if failure:
        failure_ev = _evidence_failure(plan, failure, runner_path or sandbox_path)
        evidence.append(failure_ev)
        run_refs.append(failure_ev["evidence_id"])
    facts.append(_fact_run(plan, run_refs, outcome, status, len(crashes),
                           rc, failure, run_ev["observed_at"]))

    limitations = list(plan.get("limitations") or [])
    limitations.extend([
        "未发现 crash 只表示本次语料、harness 与预算内没有可复核 crash，"
        "不证明漏洞不存在。",
        "crash 只证明目标或 harness 异常退出；可能是 harness/装载问题，"
        "不等于可利用漏洞或独立根因。",
        "覆盖率没有纳入本契约；no-crash-observed 不代表覆盖完整。",
        "容器设置 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 以适配 core_pattern；"
        "结论仍需离线复现与真实环境验证。",
    ])
    if warnings:
        limitations.extend(warnings)
    if errors:
        limitations.append("有 %d 条复核错误；结果不能伪装成完整成功。" % len(errors))
    limitations = list(dict.fromkeys(limitations))

    fuzz_id = "FR-" + short_hash({
        "run": plan.get("run_id"), "plan": plan.get("plan_id"),
        "started": started, "finished": finished, "status": status,
        "outcome": outcome, "crashes": [c.get("sha256") for c in crashes]})
    fuzz_result: Dict[str, Any] = {
        "schema": SCHEMA_RESULT,
        "fuzz_id": fuzz_id,
        "plan_id": plan.get("plan_id"),
        "run_id": plan.get("run_id"),
        "intent_id": plan.get("intent_id"),
        "firmware_sha256": plan.get("firmware_sha256"),
        "target_sha256": (plan.get("target") or {}).get("sha256"),
        "backend": {"name": "afl++", "version": "unverified", "image": image},
        "outcome": outcome,
        "execution": execution_block,
        "campaign": {
            "harness_argv": list((plan.get("execution") or {}).get("harness_argv") or []),
            "input_mode": (plan.get("execution") or {}).get("input_mode"),
            "corpus_tree_sha256": (plan.get("corpus") or {}).get("tree_sha256"),
            "seed_count": int((plan.get("corpus") or {}).get("file_count") or 0),
            "timeout_s": int((plan.get("budget") or {}).get("timeout_s") or 0),
            "runner_exit_code": runner.get("exit_code"),
            "fuzz_exit_code": runner.get("fuzz_exit_code"),
            "crashes_truncated": crashes_truncated,
        },
        "crashes": crashes,
        "started_at": started,
        "finished_at": finished,
        "limitations": limitations,
    }
    if failure:
        fuzz_result["failure"] = failure
    if _validate_fuzz_result is not None:
        errs = _validate_fuzz_result(fuzz_result)
        if errs:
            raise AdapterError(
                "FUZZ_RESULT_INVALID",
                _contract_summary(errs) if _contract_summary else str(errs))

    artifacts: List[Dict[str, Any]] = []
    seen_artifacts = set()
    for path in ([plan_path, runner_path, sandbox_path]
                 + [crash.get("path") for crash in crashes]
                 + [runner.get("stdout_path"), runner.get("stderr_path")]):
        if not isinstance(path, str) or not os.path.isfile(path):
            continue
        absolute = os.path.abspath(path)
        if absolute in seen_artifacts:
            continue
        seen_artifacts.add(absolute)
        artifacts.append(_artifact(absolute))
    result: Dict[str, Any] = {
        "schema": "emulation-result/1.0",
        "emulation_id": "FZ-" + short_hash({
            "run": plan.get("run_id"), "plan": plan.get("plan_id"),
            "fuzz": fuzz_id}),
        "run_id": plan.get("run_id"),
        "intent_id": plan.get("intent_id"),
        "firmware_sha256": plan.get("firmware_sha256"),
        "target_sha256": (plan.get("target") or {}).get("sha256"),
        "backend": "afl++",
        "backend_version": "unverified",
        "status": status,
        "environment": {
            "mode": mode, "host_fallback": False,
            "sandbox_mode": actual_sandbox_mode,
            "sandbox_exit_code": rc, "sandbox_timed_out": timed_out,
            "sandbox_image": image,
            "network": "none",
            "target": (plan.get("target") or {}).get("container_path"),
            "firmware_root": plan.get("firmware_root"),
            "harness": (plan.get("execution") or {}).get("harness_argv"),
        },
        "observations": [
            {"type": "fuzzing", "kind": "crash",
             "crash_id": crash.get("crash_id"),
             "sha256": crash.get("sha256"),
             "size": crash.get("size")} for crash in crashes
        ],
        "evidence_refs": [ev["evidence_id"] for ev in evidence],
        "artifacts": artifacts,
        "resource_usage": {
            "duration_s": _duration_seconds(started, finished),
            "timeout_s": (plan.get("budget") or {}).get("timeout_s"),
            "sandbox_exit_code": rc,
            "fuzz_exit_code": runner.get("fuzz_exit_code"),
            "seed_count": int((plan.get("corpus") or {}).get("file_count") or 0),
            "crash_count": len(crashes),
            "crashes_truncated": crashes_truncated,
        },
        "started_at": started,
        "finished_at": finished,
        "limitations": limitations,
    }
    if failure:
        result["failure"] = failure
    if not result["observations"]:
        result["observations"].append(
            {"type": "fuzzing", "kind": outcome})
    if _validate_emulation_result is not None:
        errs = _validate_emulation_result(result)
        if errs:
            raise AdapterError(
                "RESULT_INVALID",
                _contract_summary(errs) if _contract_summary else str(errs))

    doc_status = "failed" if status in ("FAILED", "BLOCKED", "TIMED_OUT") \
        else ("partial" if (status == "PARTIAL" or errors or warnings
                            or crashes_truncated) else "parsed")
    doc: Dict[str, Any] = {
        "schema": SCHEMA_IMPORT,
        "adapter": {"name": TOOL, "version": VERSION},
        "run_id": plan.get("run_id"),
        "intent_id": plan.get("intent_id"),
        "firmware_sha256": plan.get("firmware_sha256"),
        "status": doc_status,
        "plan_id": plan.get("plan_id"),
        "backend": {"name": "afl++", "version": "unverified", "image": image},
        "execution": execution_block,
        "result": result,
        "fuzz_result": fuzz_result,
        "evidence": evidence,
        "facts": facts,
        "errors": errors,
        "limitations": limitations,
        "counts": {
            "crashes": len(crashes),
            "evidence": len(evidence),
            "facts": len(facts),
        },
    }
    if _validate_fuzz_import is not None:
        errs = _validate_fuzz_import(doc)
        if errs:
            raise AdapterError(
                "IMPORT_INVALID",
                _contract_summary(errs) if _contract_summary else str(errs))
    return doc


def render_plan_md(plan: Dict[str, Any]) -> str:
    target = plan.get("target") or {}
    corpus = plan.get("corpus") or {}
    execution = plan.get("execution") or {}
    return "\n".join([
        "# Fuzz 计划",
        "",
        "- 计划 ID：%s" % plan.get("plan_id"),
        "- 目标：%s" % target.get("container_path"),
        "- 目标哈希：%s" % target.get("sha256"),
        "- 种子：%s 个 / %s 字节" % (corpus.get("file_count"),
                                 corpus.get("total_bytes")),
        "- 输入模式：%s" % execution.get("input_mode"),
        "- Harness：`%s`" % " ".join(execution.get("harness_argv") or []),
        "- 镜像：%s" % (plan.get("runtime") or {}).get("image"),
        "- 预算：%s 秒" % (plan.get("budget") or {}).get("timeout_s"),
        "",
    ])


def render_result_md(doc: Dict[str, Any]) -> str:
    result = doc.get("result") or {}
    fuzz_result = doc.get("fuzz_result") or {}
    return "\n".join([
        "# Fuzz 结果",
        "",
        "- Result：%s / %s" % (result.get("status"), fuzz_result.get("outcome")),
        "- Fuzz ID：%s" % fuzz_result.get("fuzz_id"),
        "- 可复核 crash：%s" % len(fuzz_result.get("crashes") or []),
        "- 错误：%s" % len(doc.get("errors") or []),
        "",
    ])


def _sandbox_argv(args: argparse.Namespace, plan: Dict[str, Any],
                  sandbox_out: str, sandbox_timeout: int) -> List[str]:
    image = getattr(args, "image", None) or (plan.get("runtime") or {}).get("image")
    cmd = "%s /out/fuzz_runner.py --plan /out/fuzz-plan.json --out /out" \
          % ((plan.get("runtime") or {}).get("python") or "python3")
    argv = [
        sys.executable, os.path.abspath(args.sandbox_script or SANDBOX_RUN),
        "--mode", "sandbox", "--firmware", plan.get("firmware_root"),
        "--out", sandbox_out, "--image", str(image or DEFAULT_IMAGE),
        "--timeout", str(sandbox_timeout), "--network", "none", "--cmd", cmd,
        "--json", os.path.join(sandbox_out, "sandbox-run.json"),
        "--md", os.path.join(sandbox_out, "sandbox-run.md"),
    ]
    if getattr(args, "policy", None):
        argv.extend(["--policy", args.policy])
    if getattr(args, "state_dir", None):
        argv.extend(["--state-dir", args.state_dir])
    if getattr(args, "queue_timeout", None) is not None:
        argv.extend(["--queue-timeout", str(args.queue_timeout)])
    return argv


def _run_adapter(args: argparse.Namespace) -> Dict[str, Any]:
    plan = _read_json(args.plan)
    validate_plan_doc(plan)
    out = os.path.abspath(args.out)
    if os.path.islink(out):
        raise AdapterError("OUT_SYMLINK", "--out 不得是符号链接", EXIT_USAGE)
    os.makedirs(out, exist_ok=True)
    plan_path = os.path.join(out, "fuzz-plan.json")
    _write_json(plan_path, plan)
    ensure = [(RUNNER, os.path.join(out, "fuzz_runner.py"))]
    for src, dest in ensure:
        if not os.path.isfile(src):
            raise AdapterError("RUNNER_MISSING", "缺少 runner：%s" % src,
                               EXIT_FAILED)
        with open(src, "rb") as fh:
            _write_bytes(dest, fh.read())
    for name in ("fuzz-seeds", "fuzz-out", "fuzz-runner.json",
                 "sandbox-run.json", "sandbox-run.md",
                 "sandbox-stdout.log", "sandbox-stderr.log",
                 "fuzz-stdout.log", "fuzz-stderr.log"):
        _safe_remove(os.path.join(out, name))
    blockers = verify_plan(plan)
    prepared_errors: List[Dict[str, str]] = []
    if not blockers:
        try:
            _copy_corpus_to_out(plan, os.path.join(out, "fuzz-seeds"))
        except AdapterError as exc:
            blockers.append(_blocker(exc.code, exc.message, "修复种子或输出目录后重试"))
            prepared_errors.append({"path": out, "code": exc.code,
                                    "message": exc.message})
    runner_path = os.path.join(out, "fuzz-runner.json")
    sandbox_path = os.path.join(out, "sandbox-run.json")
    crash_dir = os.path.join(out, "fuzz-out", "default", "crashes")
    if blockers:
        return build_import(
            plan, {}, {}, crash_dir, "sandbox",
            runner_path=runner_path, sandbox_path=sandbox_path,
            plan_path=plan_path, artifact_root=out, plan_blockers=blockers,
            extra_errors=prepared_errors)
    timeout_s = int((plan.get("budget") or {}).get("timeout_s") or DEFAULT_TIMEOUT)
    sandbox_timeout = timeout_s + SANDBOX_TIMEOUT_PAD
    argv = _sandbox_argv(args, plan, out, sandbox_timeout)
    timed_out = False
    rc: Optional[int] = None
    stdout = ""
    stderr = ""
    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=sandbox_timeout + PROCESS_TIMEOUT_PAD)
        rc = proc.returncode
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        rc = EXIT_TIMEOUT
        stdout = exc.stdout if isinstance(exc.stdout, str) else ""
        stderr = exc.stderr if isinstance(exc.stderr, str) else ""
    if stdout:
        _write_bytes(os.path.join(out, "sandbox-stdout.log"),
                     stdout.encode("utf-8"))
    if stderr:
        _write_bytes(os.path.join(out, "sandbox-stderr.log"),
                     stderr.encode("utf-8"))
    sandbox = _load_sandbox(sandbox_path)
    if timed_out:
        sandbox["timed_out"] = True
        sandbox["exit_code"] = EXIT_TIMEOUT
    elif rc is not None and "exit_code" not in sandbox:
        sandbox["exit_code"] = rc
    runner = _load_runner(runner_path)
    return build_import(
        plan, runner, sandbox, crash_dir, "sandbox",
        runner_path=runner_path, sandbox_path=sandbox_path,
        plan_path=plan_path, artifact_root=out)


def _cmd_parse(args: argparse.Namespace) -> Dict[str, Any]:
    plan = _read_json(args.plan)
    validate_plan_doc(plan)
    if not os.path.isfile(args.runner):
        raise AdapterError("RUNNER_REPORT_MISSING",
                           "runner 报告不存在：%s" % args.runner, EXIT_FAILED)
    runner = _load_runner(args.runner)
    sandbox = _load_sandbox(args.sandbox)
    if not sandbox:
        sandbox = {
            "mode": "offline", "host_fallback": False,
            "exit_code": runner.get("exit_code"),
            "timed_out": bool(runner.get("timed_out")),
        }
    if args.crash_dir:
        crash_dir = os.path.abspath(args.crash_dir)
    elif args.out_dir:
        crash_dir = os.path.join(os.path.abspath(args.out_dir),
                                 "fuzz-out", "default", "crashes")
    else:
        crash_dir = os.path.join(os.path.dirname(os.path.abspath(args.runner)),
                                 "fuzz-out", "default", "crashes")
    artifact_root = None
    if args.out_dir:
        artifact_root = os.path.abspath(args.out_dir)
    elif crash_dir.endswith(os.path.join("fuzz-out", "default", "crashes")):
        artifact_root = os.path.dirname(os.path.dirname(os.path.dirname(crash_dir)))
    return build_import(
        plan, runner, sandbox, crash_dir, "offline",
        runner_path=os.path.abspath(args.runner),
        sandbox_path=os.path.abspath(args.sandbox) if args.sandbox else None,
        plan_path=os.path.abspath(args.plan), artifact_root=artifact_root)


def _write_outputs(doc: Dict[str, Any], json_path: Optional[str],
                   md_path: Optional[str], as_json: bool, quiet: bool) -> None:
    if json_path:
        _write_json(json_path, doc)
    if md_path:
        _write_bytes(md_path, render_result_md(doc).encode("utf-8"))
    if as_json:
        print(json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=2))
    elif not quiet:
        print(render_result_md(doc), end="")


def _exit_for(doc: Dict[str, Any]) -> int:
    status = (doc.get("result") or {}).get("status")
    if status == "SUCCESS":
        return EXIT_OK
    if status == "BLOCKED":
        return EXIT_BLOCKED
    if status == "TIMED_OUT":
        return EXIT_TIMEOUT
    return EXIT_FAILED


def main(argv: Optional[List[str]] = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass
    ap = argparse.ArgumentParser(
        description="AFL++ fuzz：计划、沙箱执行、结果归一化与黑板导入")
    ap.add_argument("--version", action="version", version="adapter_fuzz " + VERSION)
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("plan", help="生成 fuzz-plan/1.0")
    p.add_argument("--target", required=True)
    p.add_argument("--firmware-root", required=True)
    p.add_argument("--corpus", required=True)
    p.add_argument("--run-id", required=True)
    p.add_argument("--intent-id", required=True)
    p.add_argument("--firmware-sha256", required=True)
    p.add_argument("--target-sha256")
    p.add_argument("--harness-cmd", required=True,
                   help="容器内 harness 命令；文件输入用 @@ 占位符")
    p.add_argument("--image", default=DEFAULT_IMAGE)
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    p.add_argument("--max-crashes", type=int, default=DEFAULT_MAX_CRASHES)
    p.add_argument("--max-crash-bytes", type=int, default=DEFAULT_MAX_CRASH_BYTES)
    p.add_argument("--max-corpus-files", type=int, default=DEFAULT_MAX_CORPUS_FILES)
    p.add_argument("--max-corpus-bytes", type=int, default=DEFAULT_MAX_CORPUS_BYTES)
    p.add_argument("--json", dest="json_out")
    p.add_argument("--md")
    p.add_argument("--json-stdout", action="store_true")
    p.add_argument("--quiet", action="store_true")

    p = sub.add_parser("run", help="经 sandbox_run.py 执行并归一化结果")
    p.add_argument("--plan", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--sandbox-script", default="")
    p.add_argument("--image")
    p.add_argument("--policy")
    p.add_argument("--state-dir")
    p.add_argument("--queue-timeout", type=int)
    p.add_argument("--json", dest="json_out")
    p.add_argument("--md")
    p.add_argument("--json-stdout", action="store_true")
    p.add_argument("--quiet", action="store_true")

    p = sub.add_parser("parse", help="离线解析现有产物，不执行目标")
    p.add_argument("--plan", required=True)
    p.add_argument("--runner", required=True)
    p.add_argument("--sandbox")
    p.add_argument("--crash-dir")
    p.add_argument("--out-dir")
    p.add_argument("--json", dest="json_out")
    p.add_argument("--md")
    p.add_argument("--json-stdout", action="store_true")
    p.add_argument("--quiet", action="store_true")

    args = ap.parse_args(argv)
    if not args.cmd:
        ap.print_help()
        return EXIT_USAGE
    try:
        if args.cmd == "plan":
            plan = build_plan(
                args.target, args.firmware_root, args.corpus,
                args.run_id, args.intent_id, args.firmware_sha256,
                args.harness_cmd, args.image, args.timeout,
                args.max_crashes, args.max_crash_bytes,
                args.max_corpus_files, args.max_corpus_bytes,
                args.target_sha256)
            if args.json_out:
                _write_json(args.json_out, plan)
            if args.md:
                _write_bytes(args.md, render_plan_md(plan).encode("utf-8"))
            if args.json_stdout:
                print(json.dumps(plan, ensure_ascii=False, indent=2))
            elif not args.quiet:
                print(render_plan_md(plan), end="")
            return EXIT_OK
        doc = _run_adapter(args) if args.cmd == "run" else _cmd_parse(args)
        _write_outputs(doc, args.json_out, args.md,
                       args.json_stdout, args.quiet)
        return _exit_for(doc)
    except AdapterError as exc:
        print("adapter_fuzz: %s: %s" % (exc.code, exc.message), file=sys.stderr)
        return exc.exit_code
    except (OSError, ValueError, KeyError) as exc:
        print("adapter_fuzz: %s: %s" % (type(exc).__name__, exc),
              file=sys.stderr)
        return EXIT_FAILED


if __name__ == "__main__":
    raise SystemExit(main())
