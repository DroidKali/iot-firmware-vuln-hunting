#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""emu_service.py — 在 QEMU 沙箱中运行真实服务并生成可回写运行记录。

本工具只通过 sandbox_run.py 启动 QEMU，不提供宿主机执行回退。guest 侧命令经
QEMU 串口控制台发送，用于调用固件自带的 init/service 启动脚本、发起受控请求
并采集监听、响应与服务 Access Log。输出 `emulation-run-record/1.0`，随后由
`emulation_record.py` 物化 EmulationResult 与 Evidence。

边界：
  * 串口控制台是受控操作通道；不把 shell prompt 本身当作服务成功。
  * 监听、请求、响应、服务处理 Trace 必须同时出现才声明 L4。
  * L5（NVRAM）、L6（多进程/IPC 完整矩阵）、L7（端到端 PoC）不由本工具自动证明。
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import emu_run
import emulation_record
import contracts

VERSION = "1.0"
TOOL = "emu_service.py"
RECORD_SCHEMA = "emulation-run-record/1.0"
EXEC_SCHEMA = "service-execution-plan/1.0"
DEFAULT_IMAGE = "iot-fw/qemu:latest"
DEFAULT_BOOT_WAIT = 8
DEFAULT_SETTLE = 4
DEFAULT_TIMEOUT = 45

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_BLOCKED = 3
EXIT_TIMEOUT = 124

M_START_BEGIN = "__IOT_EMU_SERVICE_START_BEGIN__"
M_START_RC = "__IOT_EMU_SERVICE_START_RC__="
M_LISTEN_BEGIN = "__IOT_EMU_LISTEN_BEGIN__"
M_LISTEN_END = "__IOT_EMU_LISTEN_END__"
M_PROCESS_BEGIN = "__IOT_EMU_PROCESS_BEGIN__"
M_PROCESS_END = "__IOT_EMU_PROCESS_END__"
M_PID = "__IOT_EMU_PID__="
M_PROC = "__IOT_EMU_PROC__="
M_SOCKET = "__IOT_EMU_SOCKET__="
M_REQUEST_BEGIN = "__IOT_EMU_REQUEST_BEGIN__"
M_REQUEST_RC = "__IOT_EMU_REQUEST_RC__="
M_HEADERS_BEGIN = "__IOT_EMU_RESPONSE_HEADERS_BEGIN__"
M_HEADERS_END = "__IOT_EMU_RESPONSE_HEADERS_END__"
M_BODY_BEGIN = "__IOT_EMU_RESPONSE_BODY_BEGIN__"
M_BODY_END = "__IOT_EMU_RESPONSE_BODY_END__"
M_ACCESS_BEGIN = "__IOT_EMU_ACCESS_LOG_BEGIN__"
M_ACCESS_END = "__IOT_EMU_ACCESS_LOG_END__"
M_DONE = "__IOT_EMU_DONE__"
SERIAL_INPUT_EOF = "__IOT_EMU_SERIAL_INPUT_EOF__"

STATUS_RE = re.compile(r"HTTP/\d(?:\.\d)?\s+(\d{3})\b")
ACCESS_RE = re.compile(
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[^"]+"\s+(?P<status>\d{3})\b')


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z")


def _write_json(path: str, obj: Any) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=2)
        fh.write("\n")


def _write_text(path: str, text: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: str) -> Optional[str]:
    return emu_run.sha256_file(path)


def _artifact(path: str, rel: str) -> Optional[Dict[str, Any]]:
    digest = _sha256_file(path)
    if digest is None:
        return None
    return {"path": rel.replace(os.sep, "/"), "sha256": digest,
            "size": os.path.getsize(path)}


def _inside(path: str, root: str) -> bool:
    child = os.path.normcase(os.path.realpath(os.path.abspath(path)))
    base = os.path.normcase(os.path.realpath(os.path.abspath(root)))
    return child == base or child.startswith(base + os.sep)


def load_json(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    if not isinstance(doc, dict):
        raise ValueError("顶层必须是 JSON 对象")
    return doc


def validate_case(case: Dict[str, Any]) -> List[str]:
    return [
        "%s：%s" % (row.get("code"), row.get("message"))
        for row in contracts.validate_service_emulation_case(case)
    ]


def build_guest_commands(case: Dict[str, Any]) -> str:
    target = case["target"]
    request = case["request"]
    trace = case["trace"]
    settle = int(case.get("settle_seconds") or DEFAULT_SETTLE)
    lines: List[str] = []
    lines.extend(str(x) for x in case.get("setup_commands") or [])
    lines += [
        "echo %s" % M_START_BEGIN,
        str(target["start_command"]),
        "echo %s$?" % M_START_RC,
        "sleep %d" % max(0, settle),
        "echo %s" % M_LISTEN_BEGIN,
        "cat /proc/net/tcp",
        "echo %s" % M_LISTEN_END,
        "echo %s" % M_PROCESS_BEGIN,
    ]
    process = target.get("process")
    if process:
        quoted_process = shlex.quote(str(process))
        lines += [
            "pids=\"$(pidof %s 2>/dev/null || true)\"" % quoted_process,
            "echo %s$pids" % M_PID,
            "for pid in $pids; do",
            "  cmd=\"$(tr '\\000' ' ' < /proc/$pid/cmdline 2>/dev/null "
            "|| true)\"",
            "  echo \"%s$pid $cmd\"" % M_PROC,
            "done",
            "for pid in $pids; do",
            "  for fd in /proc/$pid/fd/*; do",
            "    target=\"$(readlink \"$fd\" 2>/dev/null || true)\"",
            "    case \"$target\" in socket:*)",
            "      echo \"%s$pid $target\"" % M_SOCKET,
            "      ;;",
            "    esac",
            "  done",
            "done",
        ]
    lines += [
        "echo %s" % M_PROCESS_END,
        "echo %s" % M_REQUEST_BEGIN,
    ]
    client = [str(request["client"])]
    client += [str(x) for x in request.get("args") or []]
    command = shlex.join(client)
    headers_path = request.get("headers_path")
    body_path = request.get("body_path")
    if headers_path:
        command += " 2>" + shlex.quote(str(headers_path))
    else:
        command += " 2>&1"
    lines += [
        command,
        "echo %s$?" % M_REQUEST_RC,
        "echo %s" % M_HEADERS_BEGIN,
    ]
    if headers_path:
        lines.append("cat " + shlex.quote(str(headers_path)))
    lines += [
        "echo %s" % M_HEADERS_END,
        "echo %s" % M_BODY_BEGIN,
    ]
    if body_path:
        lines.append("cat " + shlex.quote(str(body_path)))
    lines += [
        "echo %s" % M_BODY_END,
        "echo %s" % M_ACCESS_BEGIN,
        "cat " + shlex.quote(str(trace["access_log"])) + " 2>/dev/null || true",
        "echo %s" % M_ACCESS_END,
        "echo %s" % M_DONE,
    ]
    return "\n".join(lines) + "\n"


def _qemu_stdio_argv(plan: Dict[str, Any]) -> List[str]:
    argv = list((plan.get("qemu") or {}).get("argv") or [])
    if "-serial" in argv:
        index = argv.index("-serial")
        if index + 1 < len(argv):
            argv[index + 1] = "stdio"
        else:
            argv += ["stdio"]
    else:
        argv += ["-serial", "stdio"]
    return argv


def build_sandbox_argv(plan: Dict[str, Any], case: Dict[str, Any],
                       out_dir: str, image: str, timeout: int,
                       boot_wait: int, sandbox_script: str,
                       sandbox_json: str, sandbox_md: str,
                       policy: Optional[str], state_dir: Optional[str],
                       queue_timeout: Optional[float]) -> Tuple[List[str], List[str]]:
    qargv = _qemu_stdio_argv(plan)
    guest_commands = build_guest_commands(case)
    if SERIAL_INPUT_EOF in guest_commands:
        raise ValueError("guest 命令不得包含串口输入分隔符")
    inner_timeout = max(5, timeout - 2)
    command = (
        "(sleep %d\n"
        "while IFS= read -r line; do\n"
        "  printf '%%s\\n' \"$line\"\n"
        "  sleep 0.1\n"
        "done <<'%s'\n"
        "%s"
        "%s\n"
        "sleep 2) | timeout %d %s "
        "> /out/serial.log 2> /out/qemu.stderr"
        % (boot_wait, SERIAL_INPUT_EOF, guest_commands, SERIAL_INPUT_EOF,
           inner_timeout, shlex.join(qargv)))
    budget = plan.get("budget") or {}
    argv = [
        sys.executable, sandbox_script,
        "--mode", "sandbox",
        "--firmware", str(plan.get("firmware_root")),
        "--out", out_dir,
        "--image", image,
        "--timeout", str(timeout),
        "--memory", str(budget.get("memory") or "512m"),
        "--cpus", str(budget.get("cpus") or "1"),
        "--network", "none",
        "--cmd", command,
        "--json", sandbox_json,
        "--md", sandbox_md,
    ]
    if policy:
        argv += ["--policy", policy]
    if state_dir:
        argv += ["--state-dir", state_dir]
    if queue_timeout is not None:
        argv += ["--queue-timeout", str(queue_timeout)]
    return argv, qargv


def _clean_lines(serial: str) -> List[str]:
    text = emu_run.ANSI_RE.sub("", serial or "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return [line.rstrip() for line in text.splitlines()]


def _find_line(lines: List[str], marker: str, start: int = 0) -> int:
    needle = marker.strip()
    for index in range(max(0, start), len(lines)):
        if lines[index].strip() == needle:
            return index
    return -1


def _block(lines: List[str], begin: str, end: str) -> List[str]:
    start = _find_line(lines, begin)
    if start < 0:
        return []
    stop = _find_line(lines, end, start + 1)
    if stop < 0:
        return lines[start + 1:]
    return lines[start + 1:stop]


def _block_until_prefix(lines: List[str], begin: str,
                        end_prefix: str) -> List[str]:
    start = _find_line(lines, begin)
    if start < 0:
        return []
    stop = len(lines)
    for index in range(start + 1, len(lines)):
        if lines[index].strip().startswith(end_prefix):
            stop = index
            break
    return lines[start + 1:stop]


_PROMPT_RE = re.compile(r"^(?:/[^\s]*)?\s*[#$](?:\s+|$)(.*)$")
_CONTINUATION_PROMPT_RE = re.compile(r"^>\s?(.*)$")


def _transport_commands(case: Dict[str, Any]) -> List[str]:
    return [line.strip() for line in build_guest_commands(case).splitlines()
            if line.strip()]


def _without_transport(lines: List[str],
                       commands: List[str]) -> List[str]:
    """去掉串口 tty 回显的输入命令，只保留 guest 实际输出。"""
    command_set = set(commands)
    cleaned: List[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            cleaned.append(line)
            continue
        match = _PROMPT_RE.match(stripped)
        if match:
            command = (match.group(1) or "").strip()
            if not command or command in command_set \
                    or command.startswith("echo __IOT_EMU_"):
                continue
        continuation = _CONTINUATION_PROMPT_RE.match(stripped)
        if continuation:
            command = (continuation.group(1) or "").strip()
            if not command or command in command_set \
                    or command.startswith("echo __IOT_EMU_"):
                continue
        if stripped in command_set:
            continue
        cleaned.append(line)
    return cleaned


def _http_headers(lines: List[str]) -> List[str]:
    """从 wget 进度输出中截出 HTTP 状态行和 header，排除传输噪声。"""
    start = -1
    for index, line in enumerate(lines):
        if STATUS_RE.search(line):
            start = index
            break
    if start < 0:
        return []
    status_line = lines[start]
    indent = status_line[:len(status_line) - len(status_line.lstrip())]
    headers = [status_line.strip()]
    for line in lines[start + 1:]:
        if not line.strip():
            break
        clean = line.strip()
        if re.match(r"^(?:Length|Saving to|Connecting to|HTTP request sent)\b",
                    clean):
            break
        if indent and not line.startswith(indent):
            break
        if re.match(r"^[A-Za-z0-9-]+:\s", clean):
            headers.append(line.strip())
            continue
        break
    return headers


def _process_candidates(lines: List[str]) -> List[Tuple[int, str]]:
    rows: List[Tuple[int, str]] = []
    for line in lines:
        clean = line.strip()
        if not clean.startswith(M_PROC):
            continue
        match = re.match(r"^(\d+)\s*(.*)$", clean[len(M_PROC):].strip())
        if match:
            rows.append((int(match.group(1)), match.group(2).strip()))
    return rows


def _service_pid(lines: List[str], service: str,
                 legacy_pid_text: str) -> Optional[int]:
    candidates = _process_candidates(lines)
    for pid, command in candidates:
        if "master process" in command.lower():
            return pid
    for pid, command in candidates:
        if service and service.lower() in command.lower():
            return pid
    if candidates:
        return candidates[0][0]
    pids = [int(x) for x in re.findall(r"\d+", legacy_pid_text)]
    return pids[0] if pids else None


def _prefixed_int(lines: List[str], prefix: str) -> Optional[int]:
    for line in lines:
        clean = line.strip()
        if clean.startswith(prefix):
            value = clean[len(prefix):].strip()
            if re.fullmatch(r"-?\d+", value):
                return int(value)
    return None


def _prefixed_value(lines: List[str], prefix: str) -> Optional[str]:
    for line in lines:
        clean = line.strip()
        if clean.startswith(prefix):
            return clean[len(prefix):].strip()
    return None


def _listening_inodes(lines: List[str], port: int) -> List[int]:
    inodes: List[int] = []
    for line in lines:
        parts = line.split()
        if len(parts) < 10:
            continue
        local = parts[1].rsplit(":", 1)
        if len(local) != 2 or parts[3].upper() != "0A":
            continue
        try:
            local_port = int(local[1], 16)
            inode = int(parts[9])
        except ValueError:
            continue
        if local_port == port and inode > 0 and inode not in inodes:
            inodes.append(inode)
    return inodes


def _socket_owner_pids(lines: List[str],
                       listen_inodes: List[int]) -> List[int]:
    wanted = set(listen_inodes)
    owners: List[int] = []
    for line in lines:
        clean = line.strip()
        if not clean.startswith(M_SOCKET):
            continue
        match = re.match(
            r"^(\d+)\s+socket:\[(\d+)\]$",
            clean[len(M_SOCKET):].strip())
        if not match or int(match.group(2)) not in wanted:
            continue
        pid = int(match.group(1))
        if pid not in owners:
            owners.append(pid)
    return owners


def _short_id(seed: str, n: int = 12) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:n]


def _extract_trace(record_seed: str, service: str, port: int,
                   listen_ok: bool, request_id: str,
                   status_code: Optional[int], access_lines: List[str],
                   service_start_rc: Optional[int], pid: Optional[int],
                   start_command: str, request_observed: bool,
                   request_method: Optional[str],
                   request_path: Optional[str],
                   listen_owners: List[int]) -> Tuple[
                       List[Dict[str, Any]], List[str], Optional[Dict[str, Any]]]:
    events: List[Dict[str, Any]] = []

    def event(kind: str, **fields: Any) -> str:
        event_id = "TRACE-" + _short_id(
            record_seed + "|" + kind + "|" + str(len(events)))
        row = {"schema": "emulation-trace/1.0", "event_id": event_id,
               "kind": kind, **fields}
        events.append(row)
        return event_id

    event("service-start", service=service, command=start_command,
          rc=service_start_rc, pid=pid)
    if listen_ok:
        event("network-listen", service=service, protocol="tcp", port=port,
              owner_pids=list(listen_owners))
    if request_observed and request_id:
        event("request", request_id=request_id)
    if request_observed and status_code is not None:
        event("response", request_id=request_id, status_code=status_code)
    sink_ids: List[str] = []
    handler: Optional[Dict[str, Any]] = None
    for line in access_lines:
        match = ACCESS_RE.search(line)
        if not match:
            continue
        if request_method and match.group("method") != request_method.upper():
            continue
        if request_path and match.group("path").split("?", 1)[0] != request_path:
            continue
        if status_code is not None and int(match.group("status")) != status_code:
            continue
        handler = {"method": match.group("method"),
                   "path": match.group("path"),
                   "status_code": int(match.group("status")),
                   "raw": line[:1000]}
        sink_ids.append(event(
            "service-handler", request_id=request_id,
            method=handler["method"], path=handler["path"],
            status_code=handler["status_code"], raw=line[:1000]))
        break
    return events, sink_ids, handler


def _jsonl(rows: List[Dict[str, Any]]) -> str:
    return "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n"
                   for row in rows)


def _copy_input(src: str, out_dir: str, name: str) -> None:
    dst = os.path.join(out_dir, name)
    if os.path.abspath(src) == os.path.abspath(dst):
        return
    shutil.copyfile(src, dst)


def _sandbox_blocker(sb: Optional[Dict[str, Any]], rc: int) -> Optional[Tuple[str, str]]:
    if sb is None:
        if rc in (EXIT_USAGE,):
            return ("sandbox-unavailable", "sandbox_run 没有产出执行报告")
        if rc in (EXIT_OK, 1, EXIT_TIMEOUT):
            return None
        return ("sandbox-unavailable", "sandbox_run 失败且没有执行报告")
    admission = sb.get("admission") or {}
    if sb.get("mode") == "fail-closed":
        return ("sandbox-unavailable", "沙箱不可用，工具未回退宿主机")
    if admission.get("decision") == "rejected" \
            and admission.get("code") == "POLICY_INVALID":
        return ("sandbox-policy", "沙箱资源策略拒绝执行")
    if admission.get("decision") in ("queue-timeout", "budget-exhausted"):
        return ("admission-rejected", "沙箱资源准入拒绝执行")
    return None


def _build_record(plan: Dict[str, Any], case: Dict[str, Any], out_dir: str,
                  args: argparse.Namespace, started_at: str, finished_at: str,
                  duration_s: float, rc: int, sb: Optional[Dict[str, Any]],
                  serial: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    lines = _clean_lines(serial)
    commands = _transport_commands(case)
    start_blocks = _without_transport(
        _block_until_prefix(lines, M_START_BEGIN, M_START_RC), commands)
    service_start_rc = _prefixed_int(lines, M_START_RC)
    listen_lines = _without_transport(
        _block(lines, M_LISTEN_BEGIN, M_LISTEN_END), commands)
    process_lines = _without_transport(
        _block(lines, M_PROCESS_BEGIN, M_PROCESS_END), commands)
    header_lines = _http_headers(_without_transport(
        _block(lines, M_HEADERS_BEGIN, M_HEADERS_END), commands))
    body_lines = _without_transport(
        _block(lines, M_BODY_BEGIN, M_BODY_END), commands)
    access_lines = _without_transport(
        _block(lines, M_ACCESS_BEGIN, M_ACCESS_END), commands)
    done = _find_line(lines, M_DONE) >= 0
    request_rc = _prefixed_int(lines, M_REQUEST_RC)
    pid_text = _prefixed_value(lines, M_PID) or ""
    service = str(case["target"]["service"])
    process_observed = bool(_process_candidates(process_lines))
    pid = _service_pid(
        process_lines, str(case["target"].get("process") or service), pid_text)
    expected_port = int(case["expected"]["port"])
    listen_inodes = _listening_inodes(listen_lines, expected_port)
    listen_owners = _socket_owner_pids(process_lines, listen_inodes)
    listen_ok = bool(listen_owners)
    status_code: Optional[int] = None
    for line in header_lines:
        match = STATUS_RE.search(line)
        if match:
            status_code = int(match.group(1))
            break
    expected_status = int(case["expected"]["status_code"])
    request_id = str(case["request"]["request_id"])
    request_observed = request_rc is not None
    seed = "|".join([str(plan.get("run_id")), str(plan.get("intent_id")),
                     str(plan.get("firmware_sha256")), service, request_id])
    trace_events, sink_ids, handler = _extract_trace(
        seed, service, expected_port, listen_ok, request_id, status_code,
        access_lines, service_start_rc, pid,
        str(case["target"]["start_command"]), request_observed,
        case["request"].get("method"), case["request"].get("path"),
        listen_owners)
    trace_text = _jsonl(trace_events)
    _write_text(os.path.join(out_dir, "service-trace.jsonl"), trace_text)
    _write_text(os.path.join(out_dir, "service-start.log"),
                "\n".join(start_blocks[:200]) + "\n")
    _write_text(os.path.join(out_dir, "listen.txt"),
                "\n".join(listen_lines) + "\n")
    _write_text(os.path.join(out_dir, "process.txt"),
                "\n".join(process_lines) + "\n")
    _write_text(os.path.join(out_dir, "response.headers"),
                "\n".join(header_lines) + "\n")
    _write_text(os.path.join(out_dir, "response.body"),
                "\n".join(body_lines) + ("\n" if body_lines else ""))
    _write_text(os.path.join(out_dir, "service-access.log"),
                "\n".join(access_lines) + ("\n" if access_lines else ""))
    request_body = b""
    try:
        request_body = base64.b64decode(
            str(case["request"].get("body_base64") or ""), validate=True)
    except (ValueError, TypeError):
        request_body = b""
    if request_body:
        with open(os.path.join(out_dir, "request.body"), "wb") as fh:
            fh.write(request_body)

    network_mode = str((plan.get("network") or {}).get("mode") or "none")
    listen = [{"proto": "tcp", "port": expected_port,
               "process": service}] if listen_ok else []
    failure_category: Optional[str] = None
    failure_reason = ""
    status = "FAILED"
    capability_by_run: List[int] = []
    extra_limitations: List[str] = []
    blocker = _sandbox_blocker(sb, rc)
    timed_out = bool((sb or {}).get("timed_out"))
    if blocker:
        status = "BLOCKED"
        failure_category = blocker[0]
        failure_reason = blocker[1]
    elif service_start_rc is None:
        classified = emu_run.classify_serial(
            serial, timed_out, rc,
            str((sb or {}).get("stderr_head") or ""))
        if timed_out:
            status = "TIMED_OUT"
            failure_category = "timeout"
            failure_reason = "观察窗口耗尽，仍未观察到服务启动标记"
        else:
            status = "FAILED"
            failure_category = "service-not-started"
            failure_reason = ("未观察到服务启动标记；串口分类=%s/%s"
                              % (classified.get("status"),
                                 classified.get("reason")))
    elif service_start_rc != 0:
        status = "FAILED"
        failure_category = "service-not-started"
        failure_reason = "服务启动脚本返回 %s" % service_start_rc
    elif not process_observed:
        status = "FAILED"
        failure_category = "service-not-started"
        failure_reason = "服务启动脚本返回 0，但未观察到目标进程及完整启动命令"
    elif not listen_inodes:
        status = "PARTIAL"
        capability_by_run = [3]
        failure_category = "network-unavailable"
        failure_reason = "服务启动脚本返回 0，但 guest 内未观察到 TCP/%d 监听" % expected_port
        extra_limitations.append(failure_reason)
    elif not listen_ok:
        status = "PARTIAL"
        capability_by_run = [3]
        failure_category = "listener-unattributed"
        failure_reason = "TCP/%d 有监听，但无法从目标进程 fd 绑定到该 socket" % expected_port
        extra_limitations.append(failure_reason)
    else:
        capability_by_run = [3]
        if request_rc == 0 and status_code == expected_status \
                and sink_ids and handler:
            status = "SUCCESS"
            capability_by_run = [3, 4]
        else:
            status = "PARTIAL"
            failure_category = "trigger-not-observed"
            if request_rc is None:
                failure_reason = "未观察到受控请求返回码"
            elif request_rc != 0:
                failure_reason = "受控请求客户端返回 %s" % request_rc
            elif status_code != expected_status:
                failure_reason = ("响应状态 %s 与预期 %s 不一致"
                                  % (status_code, expected_status))
            else:
                failure_reason = "响应已返回，但未从服务 Access Log 绑定处理 Trace"
            extra_limitations.append(failure_reason)
    if timed_out and status == "SUCCESS":
        extra_limitations.append(
            "QEMU 在观察窗口结束时被沙箱终止；成功只覆盖窗口内已观察到的服务行为")

    firmware = case["firmware"]
    plan_rootfs = plan.get("rootfs") or {}
    plan_kernel = plan.get("kernel") or {}
    plan_qemu = plan.get("qemu") or {}
    target = case["target"]
    case_limits = [str(x) for x in case.get("limitations") or []]
    plan_limits = [str(x) for x in plan.get("limitations") or []]
    if network_mode == "user":
        extra_limitations.append(
            "QEMU user-mode 网络位于 sandbox_run 的 --network none 容器内；"
            "请求只访问 guest loopback，不允许外网")
    if status not in ("SUCCESS",):
        extra_limitations.append("本次未达到 L4 服务级验证")
    limitations = list(dict.fromkeys(case_limits + plan_limits + extra_limitations))

    artifacts: List[Dict[str, Any]] = []
    for rel in ("serial.log", "qemu.stderr", "service-start.log",
                "listen.txt", "process.txt", "response.headers",
                "response.body", "service-access.log",
                "service-trace.jsonl", "sandbox-run.json",
                "sandbox-run.md", "service-case.json",
                "source-plan.json", "service-execution-plan.json"):
        row = _artifact(os.path.join(out_dir, rel), rel)
        if row:
            artifacts.append(row)
    if request_body:
        row = _artifact(os.path.join(out_dir, "request.body"), "request.body")
        if row:
            artifacts.append(row)

    prior = [x for x in ((case.get("capability") or {}).get("prior_verified") or [])
             if isinstance(x, int) and 1 <= x <= 7]
    verified_union = sorted(set(prior + capability_by_run))
    assessment = {
        "target": int((case.get("capability") or {}).get("target") or 4),
        "verified_before": sorted(set(prior)),
        "verified_by_run": capability_by_run,
        "not_verified": [x for x in range(1, 8) if x not in verified_union],
        "basis": (
            "L3: 固件服务启动脚本经 procd 拉起目标进程；"
            "L4: guest 监听 + 受控请求 + 响应 + 服务处理 Access Log Trace；"
            "L5-L7 未在本记录内验证"
            if capability_by_run == [3, 4]
            else (
                "L3: 固件服务启动脚本拉起目标进程并观察到完整启动命令；"
                "L4 未满足"
                if capability_by_run == [3]
                else "本次未证明任何能力级别"
            )
        ),
    }
    record: Dict[str, Any] = {
        "schema": RECORD_SCHEMA,
        "tool": TOOL,
        "version": VERSION,
        "run_id": str(plan.get("run_id") or ""),
        "intent_id": str(plan.get("intent_id") or ""),
        "status": status,
        "capability_level": max(capability_by_run or [0]),
        "capability_assessment": assessment,
        "started_at": started_at,
        "finished_at": finished_at,
        "firmware": {
            "vendor": str(firmware["vendor"]),
            "model": str(firmware["model"]),
            "version": str(firmware["version"]),
            "sha256": str(plan.get("firmware_sha256") or firmware.get("sha256") or ""),
            "source": str(firmware["source"]),
            "authorization": str(firmware["authorization"]),
        },
        "backend": {
            "name": str(plan_qemu.get("binary") or "qemu-system"),
            "version": str(plan_qemu.get("version") or "unverified"),
            "sandbox": "sandbox_run.py",
            "sandbox_image": args.image,
            "policy_sha256": (
                ((sb or {}).get("admission") or {}).get("policy_sha256")
                if isinstance(sb, dict) else None),
        },
        "rootfs": {
            "path": str(plan_rootfs.get("path") or ""),
            "sha256": str(plan_rootfs.get("sha256") or ""),
            "distribution": str(case.get("rootfs_distribution")
                                or case.get("os") or "OpenWrt"),
            "architecture": str(plan_rootfs.get("arch") or "unknown"),
            "endianness": str(plan_rootfs.get("endian") or "unknown"),
        },
        "target": {
            "service": str(target["service"]),
            "binary": str(target["binary"]),
            "sha256": str(target["sha256"]).lower(),
            "init_script": target.get("init_script"),
            "process": target.get("process"),
        },
        "boot": {
            "kernel": str(plan_kernel.get("mount_path")
                          or plan_kernel.get("path") or ""),
            "kernel_sha256": str(plan_kernel.get("sha256") or ""),
            "cmdline": str(plan_qemu.get("cmdline") or ""),
            "init": str(plan_rootfs.get("selected_init") or ""),
            "patches": list(case.get("patches") or ["none"]),
        },
        "network": {
            "mode": network_mode,
            "guest_ip": (plan.get("network") or {}).get("guest_ip"),
            "host_port": None,
            "listen": listen,
        },
        "service_start": {
            "command": str(target["start_command"]),
            "pid": pid,
            "observed_at": finished_at,
            "rc": service_start_rc,
            "stdout_sha256": _sha256_file(
                os.path.join(out_dir, "service-start.log")),
        },
        "request": {
            "client": shlex.join(
                [str(case["request"]["client"])]
                + [str(x) for x in case["request"].get("args") or []]),
            "request_id": request_id,
            "payload_sha256": _sha256_bytes(request_body),
            "method": case["request"].get("method"),
            "path": case["request"].get("path"),
        },
        "response": {
            "status_code": status_code,
            "body_sha256": _sha256_file(os.path.join(out_dir, "response.body")),
            "headers_sha256": _sha256_file(
                os.path.join(out_dir, "response.headers")),
        },
        "trace": {
            "path": "service-trace.jsonl",
            "sha256": _sha256_bytes(trace_text.encode("utf-8")),
            "sink_event_ids": sink_ids,
        },
        "observations": {
            "expected": (
                "%s 经启动脚本常驻；guest 内监听 TCP/%d；受控请求 %s "
                "返回 HTTP %d"
                % (service, expected_port, request_id, expected_status)),
            "actual": (
                "start_rc=%s listen=%s request_rc=%s status=%s "
                "handler_trace=%s"
                % (service_start_rc, listen_ok, request_rc, status_code,
                   bool(sink_ids))),
        },
        "failure_category": failure_category,
        "failure_reason": failure_reason or None,
        "artifacts": artifacts,
        "reproduction": [
            shlex.join([
                "python3", "scripts/emu_service.py",
                "--plan", args.plan,
                "--case", args.case,
                "--out", args.out,
                "--image", args.image,
                "--timeout", str(args.timeout),
                "--boot-wait", str(args.boot_wait),
            ])
        ],
        "limitations": limitations,
        "resource_usage": {
            "duration_s": round(duration_s, 3),
            "timeout_s": args.timeout,
            "exit_code": rc,
            "timed_out": timed_out,
            "serial_bytes": len(serial.encode("utf-8", "replace")),
            "serial_truncated": False,
            "retryable": bool(status in ("FAILED", "TIMED_OUT")),
        },
    }
    return record, {
        "listen_ok": listen_ok,
        "status_code": status_code,
        "request_rc": request_rc,
        "service_start_rc": service_start_rc,
        "handler": handler,
        "done": done,
    }


def render_md(record: Dict[str, Any]) -> str:
    icon = {"SUCCESS": "✅", "PARTIAL": "⚠️", "FAILED": "❌",
            "BLOCKED": "⛔", "TIMED_OUT": "⏱️"}.get(
                record.get("status"), "?")
    lines = [
        "# 服务级仿真运行记录（%s）" % record.get("run_id"),
        "",
        "%s **%s**　·　L%s" % (
            icon, record.get("status"), record.get("capability_level")),
        "",
        "| 项 | 值 |",
        "|---|---|",
        "| service | %s |" % (record.get("target") or {}).get("service"),
        "| capability | L%s |" % record.get("capability_level"),
        "| network | %s |" % (record.get("network") or {}).get("mode"),
        "| listen | %s |" % (record.get("network") or {}).get("listen"),
        "| request | %s |" % (record.get("request") or {}).get("request_id"),
        "| response | %s |" % (record.get("response") or {}).get("status_code"),
        "| failure | %s |" % record.get("failure_category"),
        "",
        "## 观察",
        "",
        "- 预期：%s" % (record.get("observations") or {}).get("expected"),
        "- 实际：%s" % (record.get("observations") or {}).get("actual"),
        "",
    ]
    if record.get("limitations"):
        lines += ["## 限制", ""]
        lines += ["- %s" % x for x in record["limitations"]]
        lines.append("")
    lines += [
        "---",
        "",
        "监听与 HTTP 响应只证明服务可达；不证明输入到达危险 sink，也不证明漏洞成立。",
    ]
    return "\n".join(lines) + "\n"


def _write_materialized(record: Dict[str, Any], record_path: str,
                        out_dir: str) -> Dict[str, Any]:
    bundle = emulation_record.write_import(
        record, record_path, os.path.join(out_dir, "service-import.json"))
    _write_json(os.path.join(out_dir, "emulation-result.json"), bundle["result"])
    return bundle


def _run_sandbox(argv: List[str], timeout: int) -> Tuple[int, bool]:
    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout + emu_run.DEFAULT_SANDBOX_TIMEOUT_PAD,
            check=False)
        return proc.returncode, False
    except subprocess.TimeoutExpired:
        return EXIT_TIMEOUT, True
    except OSError:
        return EXIT_USAGE, False


def _clear_container_outputs(out_dir: str) -> None:
    """移除容器直接写入的旧产物，避免 root 属主文件挡住无根容器重跑。"""
    for name in ("serial.log", "qemu.stderr"):
        path = os.path.join(out_dir, name)
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def _case_copy(case: Dict[str, Any], out_dir: str) -> None:
    _write_json(os.path.join(out_dir, "service-case.json"), case)


def _sanitize_record_artifacts(record: Dict[str, Any], out_dir: str) -> None:
    rows: List[Dict[str, Any]] = []
    for row in record.get("artifacts") or []:
        rel = row.get("path")
        path = rel if os.path.isabs(str(rel)) else os.path.join(out_dir, str(rel))
        art = _artifact(path, str(rel))
        if art:
            rows.append(art)
    record["artifacts"] = rows


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="经 sandbox_run 在 QEMU 中运行真实服务并输出运行记录")
    ap.add_argument("--plan", required=True, help="emu_plan.py 生成的计划 JSON")
    ap.add_argument("--case", required=True, help="service-emulation-case/1.0")
    ap.add_argument("--out", help="输出目录（仅在 --check 时可省略）")
    ap.add_argument("--image", default=os.environ.get("IOT_QEMU_IMAGE", DEFAULT_IMAGE))
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    ap.add_argument("--boot-wait", type=int, default=None,
                    help="串口命令注入等待秒数；默认读取 case.boot_wait_seconds")
    ap.add_argument("--sandbox-script",
                    default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                         "sandbox_run.py"))
    ap.add_argument("--policy")
    ap.add_argument("--state-dir")
    ap.add_argument("--queue-timeout", type=float)
    ap.add_argument("--json", dest="json_out",
                    help="运行记录输出路径（默认 <out>/emulation-run-record.json）")
    ap.add_argument("--md", dest="md_out",
                    help="中文 Markdown 输出路径（默认 <out>/emulation-run-record.md）")
    ap.add_argument("--check", action="store_true",
                    help="只校验计划与 case，不执行 QEMU")
    ap.add_argument("--quiet", action="store_true")
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    emu_run._force_utf8_io()
    args = build_parser().parse_args(argv)
    if not args.check and not args.out:
        emu_run._say("[error] 非 --check 模式必须提供 --out", sys.stderr)
        return EXIT_USAGE
    if args.timeout <= 0:
        emu_run._say("[error] --timeout 必须大于 0", sys.stderr)
        return EXIT_USAGE
    try:
        plan = emu_run.load_plan(args.plan)
    except (OSError, ValueError) as exc:
        emu_run._say("[error] 读取计划失败：%s" % exc, sys.stderr)
        return EXIT_USAGE
    plan_errors = emu_run.validate_plan(plan)
    if plan_errors:
        for row in plan_errors[:8]:
            emu_run._say("[error] %s: %s" % (
                row.get("path"), row.get("message")), sys.stderr)
        return EXIT_USAGE
    try:
        case = load_json(args.case)
    except (OSError, ValueError) as exc:
        emu_run._say("[error] 读取服务 case 失败：%s" % exc, sys.stderr)
        return EXIT_USAGE
    case_errors = validate_case(case)
    if case_errors:
        for err in case_errors[:8]:
            emu_run._say("[error] " + err, sys.stderr)
        return EXIT_USAGE
    if args.boot_wait is None:
        try:
            args.boot_wait = int(case.get("boot_wait_seconds") or
                                 DEFAULT_BOOT_WAIT)
        except (TypeError, ValueError):
            emu_run._say("[error] case.boot_wait_seconds 必须是非负整数",
                         sys.stderr)
            return EXIT_USAGE
    if args.boot_wait < 0:
        emu_run._say("[error] --boot-wait 不得为负", sys.stderr)
        return EXIT_USAGE
    run_id, intent_id, fw, blockers = emu_run.verify_plan(
        plan, None, None, None, args.timeout)
    if args.check:
        if blockers:
            emu_run._say("[blocked] " + "；".join(blockers), sys.stderr)
            return EXIT_BLOCKED
        emu_run._say("[ready] run=%s intent=%s service=%s capability_target=L%s"
                     % (run_id, intent_id, (case.get("target") or {}).get("service"),
                        (case.get("capability") or {}).get("target", 4)))
        return EXIT_OK

    out_dir = os.path.abspath(args.out)
    os.makedirs(out_dir, exist_ok=True)
    record_path = os.path.abspath(
        args.json_out or os.path.join(out_dir, "emulation-run-record.json"))
    md_path = os.path.abspath(
        args.md_out or os.path.join(out_dir, "emulation-run-record.md"))
    if not _inside(record_path, out_dir) or not _inside(md_path, out_dir):
        emu_run._say("[error] --json / --md 必须位于 --out 目录内", sys.stderr)
        return EXIT_USAGE
    _copy_input(args.plan, out_dir, "source-plan.json")
    _case_copy(case, out_dir)

    sandbox_json = os.path.join(out_dir, "sandbox-run.json")
    sandbox_md = os.path.join(out_dir, "sandbox-run.md")
    if blockers:
        started_at = utc_now()
        record, _ = _build_record(
            plan, case, out_dir, args, started_at, utc_now(), 0.0,
            EXIT_BLOCKED, None, "")
        record["status"] = "BLOCKED"
        record["capability_level"] = 0
        record["failure_category"] = "plan-blocked"
        record["failure_reason"] = "；".join(blockers)
        record["observations"]["actual"] = "执行前计划复核失败"
        record["limitations"] = list(dict.fromkeys(
            record["limitations"] + ["计划未通过启动前复核，未执行 QEMU"]))
        _sanitize_record_artifacts(record, out_dir)
        _write_json(record_path, record)
        _write_text(md_path, render_md(record))
        _write_materialized(record, record_path, out_dir)
        return EXIT_BLOCKED

    qargv = _qemu_stdio_argv(plan)
    execution_plan = {
        "schema": EXEC_SCHEMA,
        "tool": TOOL,
        "version": VERSION,
        "run_id": run_id,
        "intent_id": intent_id,
        "image": args.image,
        "timeout_s": args.timeout,
        "boot_wait_s": args.boot_wait,
        "qemu_argv": qargv,
        "guest_commands": build_guest_commands(case),
        "expected": case["expected"],
        "request": case["request"],
        "sandbox": "sandbox_run.py",
        "host_fallback": False,
    }
    _write_json(os.path.join(out_dir, "service-execution-plan.json"),
                execution_plan)
    argv_sb, _ = build_sandbox_argv(
        plan, case, out_dir, args.image, args.timeout, args.boot_wait,
        args.sandbox_script, sandbox_json, sandbox_md,
        args.policy, args.state_dir, args.queue_timeout)
    _clear_container_outputs(out_dir)
    started_at = utc_now()
    t0 = time.monotonic()
    rc, wait_timeout = _run_sandbox(argv_sb, args.timeout)
    duration = time.monotonic() - t0
    finished_at = utc_now()
    sb = emu_run._load_sandbox_json(sandbox_json)
    serial, _truncated, _bytes = emu_run.read_serial(
        os.path.join(out_dir, "serial.log"))
    if wait_timeout and sb is None:
        sb = {
            "schema": "sandbox-run/1.1", "mode": "sandbox",
            "timed_out": True, "exit_code": rc, "ok": False,
            "admission": {"decision": "unknown"},
        }
    record, _parsed = _build_record(
        plan, case, out_dir, args, started_at, finished_at, duration,
        rc, sb, serial)

    if record["status"] == "BLOCKED":
        record["capability_level"] = 0
    if record["status"] == "TIMED_OUT" and not record.get("failure_category"):
        record["failure_category"] = "timeout"
    _write_json(record_path, record)
    _write_text(md_path, render_md(record))
    _write_materialized(record, record_path, out_dir)
    if not args.quiet:
        emu_run._say("[%s] %s L%s -> %s"
                     % (record["status"], record["run_id"],
                        record["capability_level"], record_path))
    if record["status"] == "SUCCESS":
        return EXIT_OK
    if record["status"] == "TIMED_OUT":
        return EXIT_TIMEOUT
    if record["status"] == "BLOCKED":
        return EXIT_BLOCKED
    return EXIT_FAILED


if __name__ == "__main__":
    raise SystemExit(main())
