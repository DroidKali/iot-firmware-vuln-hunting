#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase 5 正式执行入口：生成报告后先跑 Report Lint，再跑 Coverage 与 Delivery Gate。

为什么需要它
------------
coverage_gate.py 只做覆盖判定，delivery_gate.py 只做最终综合判定；两者都不会在
Phase 5 开始时自动触发 Report Lint。只给文档命令、让 Agent 自己决定是否调用，等于
没有把 Lint 接入正式执行路径。

本脚本把三件事固定成一个入口，顺序不可交换：

1. 冻结报告字节与 SHA256，立即以 strict 运行 report_lint.py；
2. 把 Lint 运行记录写成 report-lint-run/1.0（独立于 Coverage 与 Delivery）；
3. Lint 通过后才运行 coverage_gate.py，最后运行 delivery_gate.py。

Lint 失败时不跑 Coverage，但仍运行 Delivery Gate，生成 BLOCKED 记录并保留现场。
本脚本不重新实现任何 Lint / Coverage / Evidence 规则，只负责编排与绑定。

用法
----
    python scripts/phase5_gate.py --report fw-audit/T/report.md --out-dir fw-audit/T \
      -- --plan fw-audit/T/plan.md --verified fw-audit/T/verified.md \
         --candidates fw-audit/T/09-candidates.jsonl --review-list fw-audit/T/25-review-list.md

    python scripts/phase5_gate.py --report fw-audit/T/report.md --out-dir fw-audit/T \
      --evidence fw-audit/T/evidence/E-001.json --artifact-root fw-audit/T/evidence \
      --require-evidence -- --plan ... --verified ... --candidates ... --review-list ...

分隔符 -- 之后原样透传给 coverage_gate.py；--report / --out / --gate-config /
--profile 由本脚本统一注入，禁止透传，避免覆盖绑定关系。

退出码：0 全部通过；1 任一门禁阻断；2 用法或报告不可读。纯标准库，Python 3.10+。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

TOOL = "phase5-gate"
VERSION = "1.0"
LINT_RECORD_SCHEMA = "report-lint-run/1.0"
EXIT_PASS = 0
EXIT_BLOCKED = 1
EXIT_USAGE = 2

HERE = Path(__file__).resolve().parent
DEFAULT_LINT = HERE / "report_lint.py"
DEFAULT_COVERAGE = HERE / "coverage_gate.py"
DEFAULT_DELIVERY = HERE / "delivery_gate.py"

FORBIDDEN_COVERAGE_FLAGS = ("--report", "--out", "--gate-config", "--profile")


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _canonical_sha256(obj: Any) -> str:
    text = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _display_path(path: str) -> str:
    try:
        return os.path.relpath(os.path.abspath(path), os.getcwd())
    except ValueError:
        return os.path.abspath(path)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _child_env() -> Dict[str, str]:
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    return env


def _run(argv: List[str], timeout: int) -> Dict[str, Any]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, env=_child_env())
        return {
            "exit_code": proc.returncode,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
            "timed_out": False,
            "error": None,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "exit_code": None,
            "stdout": _as_text(exc.stdout),
            "stderr": _as_text(exc.stderr),
            "timed_out": True,
            "error": "TIMEOUT",
        }
    except FileNotFoundError as exc:
        return {
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "error": "NOT_FOUND: " + str(exc),
        }
    except OSError as exc:
        return {
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "error": "OS_ERROR: " + str(exc),
        }


def _parse_json(text: str) -> tuple:
    try:
        return json.loads(text), None
    except (ValueError, TypeError) as exc:
        return None, str(exc)


def _write_json(path: str, obj: Any) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _issues(result: Any, severity: str) -> List[Dict[str, Any]]:
    if not isinstance(result, dict):
        return []
    items = result.get("issues")
    if not isinstance(items, list):
        return []
    return [item for item in items
            if isinstance(item, dict) and item.get("severity") == severity]


def _lint_once(report: str, report_sha: str, report_size: int,
               lint_script: str, timeout: int) -> Dict[str, Any]:
    command = [sys.executable, lint_script, "--report", report,
               "--format", "json", "--strict"]
    if not os.path.isfile(lint_script):
        run = {"exit_code": None, "stdout": "", "stderr": "",
               "timed_out": False,
               "error": "NOT_FOUND: Lint 程序不存在：" + _display_path(lint_script)}
    else:
        run = _run(command, timeout)
    result = None
    parse_error = None
    if run["error"] is None and run["exit_code"] in (0, 1):
        result, parse_error = _parse_json(run["stdout"])
    elif run["error"] is None:
        result, parse_error = _parse_json(run["stdout"])

    result_ok = isinstance(result, dict) and result.get("passed") is True
    passed = run["exit_code"] == 0 and result_ok and parse_error is None

    tool = "report-lint"
    tool_version = "unknown"
    if isinstance(result, dict):
        tool = str(result.get("tool") or tool)
        tool_version = str(result.get("tool_version") or tool_version)

    record: Dict[str, Any] = {
        "schema_version": LINT_RECORD_SCHEMA,
        "tool": tool,
        "tool_version": tool_version,
        "run_at": _now(),
        "report": {
            "path": _display_path(report),
            "sha256": report_sha,
            "size": report_size,
        },
        "strict": True,
        "command": command,
        "passed": passed,
        "result": result,
        "errors": _issues(result, "error"),
        "warnings": _issues(result, "warning"),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cwd": os.getcwd(),
        },
    }
    if run["exit_code"] is not None:
        record["exit_code"] = run["exit_code"]
    if isinstance(result, dict):
        record["result_sha256"] = _canonical_sha256(result)

    reason = None
    if run["error"]:
        reason = "LINT_UNAVAILABLE: " + str(run["error"])
    elif run["timed_out"]:
        reason = "LINT_TIMEOUT: 超过 %d 秒" % timeout
    elif parse_error:
        reason = "LINT_JSON_INVALID: " + parse_error
    elif run["exit_code"] not in (0, 1):
        reason = "LINT_EXIT_INVALID: exit_code=%r" % (run["exit_code"],)
    elif not passed:
        reason = "LINT_FAILED: strict Lint 未通过"
    return {
        "record": record,
        "passed": passed,
        "reason": reason,
        "stdout": run["stdout"],
        "stderr": run["stderr"],
    }


def _validate_record(record: Dict[str, Any]) -> List[Dict[str, str]]:
    try:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        import contracts  # noqa: WPS433
    except Exception as exc:  # pragma: no cover - 只在模块损坏时触发
        return [{"path": "lint_run", "code": "CONTRACT_UNAVAILABLE",
                 "message": "无法导入 contracts.py：" + str(exc)}]
    try:
        return contracts.validate("report-lint-run", record)
    except Exception as exc:  # pragma: no cover
        return [{"path": "lint_run", "code": "CONTRACT_ERROR",
                 "message": "契约校验异常：" + str(exc)}]


def _forbidden_coverage_arg(token: str) -> Optional[str]:
    for flag in FORBIDDEN_COVERAGE_FLAGS:
        if token == flag or token.startswith(flag + "="):
            return flag
    return None


def _add_evidence_args(cmd: List[str], args: argparse.Namespace) -> None:
    for item in args.evidence or []:
        cmd.extend(["--evidence", item])
    for key, flag in (("artifact_root", "--artifact-root"),
                      ("vuln_type", "--vuln-type"),
                      ("specs", "--specs"),
                      ("firmware_sha256", "--firmware-sha256"),
                      ("target_sha256", "--target-sha256")):
        value = getattr(args, key, None)
        if value:
            cmd.extend([flag, value])
    for item in args.criterion or []:
        cmd.extend(["--criterion", item])
    if args.require_evidence:
        cmd.append("--require-evidence")


def _build_coverage_command(report: str, coverage_out: str, gate_config: str,
                            coverage_script: str, passthrough: List[str]) -> List[str]:
    return [
        sys.executable, coverage_script,
        "--report", report,
        "--out", coverage_out,
        "--gate-config", gate_config,
        "--profile", "strict",
    ] + passthrough


def _build_delivery_command(report: str, report_sha256: str, gate_config: str,
                            delivery_out: str, delivery_script: str,
                            lint_script: str, args: argparse.Namespace) -> List[str]:
    cmd = [
        sys.executable, delivery_script,
        "--report", report,
        "--coverage-config", gate_config,
        "--out", delivery_out,
        "--timeout", str(args.timeout),
        "--lint-script", lint_script,
        "--expected-report-sha256", report_sha256,
    ]
    _add_evidence_args(cmd, args)
    return cmd


def _read_delivery_status(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return None
    if isinstance(doc, dict) and isinstance(doc.get("status"), str):
        return doc["status"]
    return None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phase5_gate.py",
        description="Phase 5 正式入口：报告生成后自动 strict Lint，再 Coverage 与 Delivery Gate",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "分隔符 -- 之后的参数原样传给 coverage_gate.py。\n"
            "--report / --out / --gate-config / --profile 由本脚本注入，禁止透传。\n"
            "退出码：0 全部通过 / 1 任一门禁阻断 / 2 用法或报告不可读。"
        ),
    )
    parser.add_argument("--report", required=True, help="最终审计报告（UTF-8）")
    parser.add_argument("--out-dir", help="输出目录；默认报告所在目录")
    parser.add_argument("--evidence", action="append", default=None,
                        help="evidence/1.1 JSON；可重复，交给 Delivery Gate 复核")
    parser.add_argument("--artifact-root", help="证据产物根目录")
    parser.add_argument("--vuln-type", help="按漏洞类型加载判据矩阵")
    parser.add_argument("--criterion", action="append", default=None,
                        help="只验证指定判据；可重复")
    parser.add_argument("--specs", help="criterion_specs JSON")
    parser.add_argument("--firmware-sha256", help="期望固件 SHA256")
    parser.add_argument("--target-sha256", help="期望目标二进制 SHA256")
    parser.add_argument("--require-evidence", action="store_true",
                        help="要求至少一条证据通过")
    parser.add_argument("--timeout", type=int, default=300,
                        help="每个子进程超时秒数（默认 300）")
    parser.add_argument("--lint-script", default=str(DEFAULT_LINT),
                        help=argparse.SUPPRESS)
    parser.add_argument("--coverage-script", default=str(DEFAULT_COVERAGE),
                        help=argparse.SUPPRESS)
    parser.add_argument("--delivery-script", default=str(DEFAULT_DELIVERY),
                        help=argparse.SUPPRESS)
    parser.add_argument("coverage_args", nargs=argparse.REMAINDER,
                        metavar="COVERAGE_ARGS",
                        help="传给 coverage_gate.py 的参数，必须放在 -- 之后")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.timeout < 1:
        print("[error] --timeout 必须 >= 1", file=sys.stderr)
        return EXIT_USAGE

    passthrough = list(args.coverage_args or [])
    if not passthrough or passthrough[0] != "--":
        print("[error] 缺少分隔符 --；Coverage 参数必须放在 -- 之后", file=sys.stderr)
        return EXIT_USAGE
    passthrough = passthrough[1:]
    if not passthrough:
        print("[error] -- 之后没有 Coverage 参数", file=sys.stderr)
        return EXIT_USAGE
    for token in passthrough:
        forbidden = _forbidden_coverage_arg(token)
        if forbidden:
            print("[error] 禁止透传 " + forbidden + "；该参数由 phase5_gate.py 统一注入",
                  file=sys.stderr)
            return EXIT_USAGE

    report = os.path.abspath(args.report)
    if not os.path.isfile(report):
        print("[error] 报告不存在：" + _display_path(report), file=sys.stderr)
        return EXIT_USAGE
    try:
        raw = Path(report).read_bytes()
    except OSError as exc:
        print("[error] 无法读取报告：" + str(exc), file=sys.stderr)
        return EXIT_USAGE
    report_sha = _sha256_bytes(raw)
    report_size = len(raw)

    out_dir = os.path.abspath(args.out_dir or os.path.dirname(report))
    try:
        os.makedirs(out_dir, exist_ok=True)
    except OSError as exc:
        print("[error] 无法创建输出目录：" + str(exc), file=sys.stderr)
        return EXIT_USAGE

    lint_out = os.path.join(out_dir, "40-report-lint.json")
    coverage_out = os.path.join(out_dir, "40-coverage.md")
    gate_config = os.path.join(out_dir, "40-coverage.gate-config.json")
    delivery_out = os.path.join(out_dir, "41-delivery.json")

    lint_script = os.path.abspath(args.lint_script)
    coverage_script = os.path.abspath(args.coverage_script)
    delivery_script = os.path.abspath(args.delivery_script)

    lint = _lint_once(report, report_sha, report_size, lint_script, args.timeout)
    record = lint["record"]
    record_errors = _validate_record(record)
    record["contract_errors"] = record_errors
    try:
        _write_json(lint_out, record)
    except OSError as exc:
        print("[error] 无法写 Lint 运行记录：" + str(exc), file=sys.stderr)
        return EXIT_BLOCKED

    if lint["stderr"].strip() and not lint["passed"]:
        print("[lint] " + lint["stderr"].strip(), file=sys.stderr)

    coverage_rc = None
    coverage_note = "SKIPPED（Lint 未通过）"
    if lint["passed"]:
        coverage_cmd = _build_coverage_command(report, coverage_out, gate_config,
                                               coverage_script, passthrough)
        coverage = _run(coverage_cmd, args.timeout)
        coverage_rc = coverage["exit_code"]
        if coverage["error"]:
            coverage_note = "ERROR " + str(coverage["error"])
        elif coverage["timed_out"]:
            coverage_note = "TIMEOUT"
        else:
            coverage_note = "exit=" + str(coverage_rc)
        if coverage["stderr"].strip():
            print("[coverage] " + coverage["stderr"].strip(), file=sys.stderr)

    delivery_cmd = _build_delivery_command(report, report_sha, gate_config, delivery_out,
                                           delivery_script, lint_script, args)
    delivery = _run(delivery_cmd, args.timeout)
    delivery_rc = delivery["exit_code"]
    delivery_status = _read_delivery_status(delivery_out)
    if delivery["stderr"].strip():
        print("[delivery] " + delivery["stderr"].strip(), file=sys.stderr)

    ok = (lint["passed"] and not record_errors and coverage_rc == 0
          and delivery_rc == 0 and delivery_status == "PASS")

    print(TOOL + " " + VERSION + " — " + ("PASS" if ok else "BLOCKED"))
    print("report: " + _display_path(report) + " sha256=" + report_sha)
    print("lint: " + ("PASS" if lint["passed"] else "FAIL")
          + " exit=" + str(record.get("exit_code")) + " record=" + _display_path(lint_out))
    if record_errors:
        for item in record_errors:
            print("LINT_RECORD_INVALID " + str(item.get("code")) + ": "
                  + str(item.get("message")))
    print("coverage: " + coverage_note)
    if coverage_rc is not None and os.path.isfile(gate_config):
        print("gate-config: " + _display_path(gate_config))
    print("delivery: " + str(delivery_status) + " exit=" + str(delivery_rc)
          + " record=" + _display_path(delivery_out))
    if not ok:
        if lint["reason"]:
            print("BLOCKED " + str(lint["reason"]))
        if coverage_rc not in (0, None):
            print("BLOCKED COVERAGE_FAILED: coverage_gate.py exit=" + str(coverage_rc))
        if delivery_rc != 0:
            print("BLOCKED DELIVERY_FAILED: delivery_gate.py exit=" + str(delivery_rc))
    return EXIT_PASS if ok else EXIT_BLOCKED


if __name__ == "__main__":
    sys.exit(main())
