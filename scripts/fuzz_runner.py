#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AFL++ fuzz runner（在 sandbox_run.py 启动的容器内运行）。

职责边界
--------
* 只读 /out/fuzz-plan.json，在 /out 内调用 afl-fuzz 与 harness；
* 把工具缺失、种子缺失、超时和进程退出码写成 /out/fuzz-runner.json；
* crash 是否成立由 adapter_fuzz.py 扫描真实 crash 文件后重新计算，runner
  的 crash_count 只是提示，不能直接升级为漏洞或证据；
* 没有宿主执行模式；缺少 afl-fuzz 时写 BLOCKED 并以 3 退出。

依赖：AFL++（容器镜像提供）。零外部 Python 依赖。
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

VERSION = "1.0"
SCHEMA_REPORT = "fuzz-runner/1.0"
MAX_CAPTURE_BYTES = 65536
PROCESS_PAD_SECONDS = 30
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_BLOCKED = 3
EXIT_TIMEOUT = 124


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _read_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _write_json(path: str, obj: Any) -> None:
    data = (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    _write_bytes(path, data)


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


def _remove_tree(path: str) -> None:
    if not os.path.lexists(path):
        return
    mode = os.lstat(path).st_mode
    if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
        raise ValueError("输出路径不是普通目录：%s" % path)
    shutil.rmtree(path)


def _drain(stream: Any, limit: int) -> Tuple[bytes, bool]:
    head = bytearray()
    truncated = False
    while True:
        chunk = stream.read(4096)
        if not chunk:
            break
        room = limit - len(head)
        if room > 0:
            head.extend(chunk[:room])
        if len(chunk) > room:
            truncated = True
    return bytes(head), truncated


def _run_bounded(argv: List[str], env: Dict[str, str],
                 timeout_s: int) -> Dict[str, Any]:
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=env)
    result: Dict[str, Any] = {}

    def capture(name: str, stream: Any) -> None:
        result[name] = _drain(stream, MAX_CAPTURE_BYTES)

    threads = [
        threading.Thread(target=capture, args=("stdout", proc.stdout), daemon=True),
        threading.Thread(target=capture, args=("stderr", proc.stderr), daemon=True),
    ]
    for thread in threads:
        thread.start()
    timed_out = False
    try:
        rc = proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        rc = EXIT_TIMEOUT
    for thread in threads:
        thread.join(timeout=5)
    stdout = result.get("stdout", (b"", False))
    stderr = result.get("stderr", (b"", False))
    return {
        "returncode": rc, "timed_out": timed_out,
        "stdout": stdout[0], "stdout_truncated": stdout[1],
        "stderr": stderr[0], "stderr_truncated": stderr[1],
    }


def _write_log(path: str, data: bytes) -> None:
    _write_bytes(path, data)


def _is_crash_name(name: str) -> bool:
    return name.startswith(("id:", "id_", "crash-"))


def _stage_crashes(source: str, dest: str, limit: int,
                   max_bytes: int) -> Tuple[int, bool]:
    os.makedirs(dest, exist_ok=True)
    if not os.path.isdir(source) or os.path.islink(source):
        return 0, False
    names: List[str] = []
    truncated = False
    with os.scandir(source) as entries:
        for entry in entries:
            if not _is_crash_name(entry.name):
                continue
            if len(names) >= limit:
                truncated = True
                break
            names.append(entry.name)
    copied = 0
    for name in sorted(names):
        src_path = os.path.join(source, name)
        try:
            st = os.lstat(src_path)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            continue
        dst_path = os.path.join(dest, "crash-%06d" % copied)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) \
            | getattr(os, "O_BINARY", 0)
        fd = os.open(src_path, flags)
        try:
            with os.fdopen(fd, "rb") as src_fh:
                fd = -1
                dst_flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | getattr(os, "O_NOFOLLOW", 0)
                             | getattr(os, "O_BINARY", 0))
                dst_fd = os.open(dst_path, dst_flags, 0o600)
                with os.fdopen(dst_fd, "wb") as dst_fh:
                    while True:
                        chunk = src_fh.read(1024 * 1024)
                        if not chunk:
                            break
                        dst_fh.write(chunk)
        finally:
            if fd >= 0:
                os.close(fd)
        copied += 1
    return copied, truncated


def _write_report(path: str, report: Dict[str, Any], exit_code: int) -> int:
    report["exit_code"] = exit_code
    report["finished_at"] = report.get("finished_at") or utc_now()
    _write_json(path, report)
    return exit_code


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="在沙箱内运行 AFL++ 并记录原始结果")
    ap.add_argument("--plan", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--report", default="")
    ap.add_argument("--version", action="version", version="fuzz_runner " + VERSION)
    args = ap.parse_args(argv)

    out_dir = os.path.abspath(args.out)
    os.makedirs(out_dir, exist_ok=True)
    report_path = args.report or os.path.join(out_dir, "fuzz-runner.json")
    started = utc_now()
    report: Dict[str, Any] = {
        "schema": SCHEMA_REPORT,
        "tool": "fuzz_runner.py",
        "version": VERSION,
        "ok": False,
        "status": "failed",
        "outcome_hint": "incomplete",
        "backend": "afl++",
        "afl_path": None,
        "started_at": started,
        "finished_at": None,
        "target": None,
        "seeds": None,
        "output": None,
        "crash_dir": None,
        "command": [],
        "timeout_s": None,
        "exit_code": None,
        "fuzz_exit_code": None,
        "timed_out": False,
        "crash_count": 0,
        "crashes_truncated": False,
        "stdout_path": None,
        "stderr_path": None,
        "stdout_truncated": False,
        "stderr_truncated": False,
        "error": None,
        "python": sys.version.split()[0],
    }
    try:
        plan = _read_json(args.plan)
        execution = plan.get("execution") or {}
        limits = plan.get("limits") or {}
        budget = plan.get("budget") or {}
        target = execution.get("target")
        seeds = execution.get("seeds")
        output = execution.get("output")
        timeout_s = int(budget.get("timeout_s") or 0)
        harness_argv = [str(x) for x in (execution.get("harness_argv") or [])]
        report.update({
            "target": target, "seeds": seeds, "output": output,
            "timeout_s": timeout_s,
        })
        afl_path = shutil.which("afl-fuzz")
        report["afl_path"] = afl_path
        if not afl_path:
            report["status"] = "blocked"
            report["error"] = {
                "category": "tool-unavailable",
                "message": "容器镜像缺少 afl-fuzz",
                "retryable": True,
            }
            return _write_report(report_path, report, EXIT_BLOCKED)
        if not isinstance(seeds, str) or not os.path.isdir(seeds) \
                or os.path.islink(seeds):
            report["status"] = "blocked"
            report["error"] = {
                "category": "seeds-unavailable",
                "message": "种子目录不存在或不是普通目录",
                "retryable": False,
            }
            return _write_report(report_path, report, EXIT_BLOCKED)
        if not harness_argv or timeout_s <= 0 \
                or not isinstance(output, str) or not output:
            report["status"] = "failed"
            report["error"] = {
                "category": "plan-invalid",
                "message": "计划缺少 harness_argv、timeout_s 或 output",
                "retryable": False,
            }
            return _write_report(report_path, report, EXIT_FAILED)
        _remove_tree(output)
        scratch = tempfile.mkdtemp(prefix="iot-fuzz-campaign-")
        scratch_output = os.path.join(scratch, "out")
        command = [
            afl_path, "-i", seeds, "-o", scratch_output, "-V", str(timeout_s),
            "-m", "none", "--",
        ] + harness_argv
        report["command"] = command
        env = dict(os.environ)
        env.update({
            "AFL_NO_UI": "1",
            "AFL_SKIP_CPUFREQ": "1",
            "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1",
        })
        proc = _run_bounded(command, env, timeout_s + PROCESS_PAD_SECONDS)
        stdout_path = os.path.join(out_dir, "fuzz-stdout.log")
        stderr_path = os.path.join(out_dir, "fuzz-stderr.log")
        _write_log(stdout_path, proc["stdout"])
        _write_log(stderr_path, proc["stderr"])
        _remove_tree(output)
        os.makedirs(output, exist_ok=True)
        crash_dir = os.path.join(output, "default", "crashes")
        os.makedirs(crash_dir, exist_ok=True)
        report["crash_dir"] = crash_dir
        crash_count, truncated = _stage_crashes(
            os.path.join(scratch_output, "default", "crashes"),
            crash_dir,
            int(limits.get("max_crashes") or 64),
            int(limits.get("max_crash_bytes") or 8 * 1024 * 1024))
        shutil.rmtree(scratch, ignore_errors=True)
        report.update({
            "stdout_path": stdout_path,
            "stderr_path": stderr_path,
            "stdout_truncated": bool(proc["stdout_truncated"]),
            "stderr_truncated": bool(proc["stderr_truncated"]),
            "fuzz_exit_code": proc["returncode"],
            "timed_out": bool(proc["timed_out"]),
            "crash_count": crash_count,
            "crashes_truncated": truncated,
        })
        if proc["timed_out"]:
            report["status"] = "incomplete"
            report["outcome_hint"] = "incomplete"
            report["error"] = {
                "category": "timeout",
                "message": "AFL++ 超出运行预算",
                "retryable": True,
            }
            return _write_report(report_path, report, EXIT_TIMEOUT)
        if crash_count or int(proc["returncode"]) == 0:
            report["ok"] = True
            report["status"] = "completed"
            report["outcome_hint"] = (
                "crash" if crash_count else "no-crash-observed")
            return _write_report(report_path, report, EXIT_OK)
        report["status"] = "failed"
        report["outcome_hint"] = "incomplete"
        report["error"] = {
            "category": "afl-failed",
            "message": "afl-fuzz 以 %s 退出且未产生 crash 文件"
                       % proc["returncode"],
            "retryable": False,
        }
        return _write_report(report_path, report, EXIT_FAILED)
    except BaseException as exc:
        report["status"] = "failed"
        report["outcome_hint"] = "incomplete"
        report["error"] = {
            "category": "runner-error",
            "message": "%s: %s" % (type(exc).__name__, exc),
            "retryable": False,
        }
        return _write_report(report_path, report, EXIT_FAILED)


if __name__ == "__main__":
    raise SystemExit(main())
