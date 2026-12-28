#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""delivery_gate.py — Phase 5 最终交付门禁（Report Lint + Coverage + Evidence）。

用途
----
把三个独立判定合成为一个可审计的交付结论：

  report_lint_result   报告结构 / 状态词 / 证据定位（strict）
  coverage_result      coverage_gate.py 产生的 gate-config/1.1
  evidence_result      evidence_verify.py 对 evidence/1.1 的独立复核
  delivery_result      本工具输出 delivery-record/1.0

本工具不重新实现任何一条上游规则，只消费它们的结构化结果并做绑定校验。
任何缺失、异常、格式错误、哈希不匹配或未通过都 fail-closed 为 BLOCKED。

关键约束
--------
  - 报告在 Lint 前冻结 SHA256；Lint 结果必须回写同一个 report_sha256。
  - Lint 由本工具直接以子进程执行，不读取 Agent 手写的「Lint passed」。
  - Coverage 结果必须绑定同一份报告哈希，且 profile=strict、result=pass、
    blocked 为空、所有 required 检查为 PASS。
  - Evidence 由本工具调用 evidence_verify.py 复核；未要求且未提供时记
    NOT_APPLICABLE，并在记录里写明理由。
  - 报告在 Lint 期间发生变化时拒绝交付。
  - 交付记录与被检查报告分离，避免报告引用自身最终哈希的循环依赖。

用法
----
    python scripts/delivery_gate.py \
        --report fw-audit/TARGET/report.md \
        --coverage-config fw-audit/TARGET/40-coverage.gate-config.json \
        --out fw-audit/TARGET/50-delivery.json

    python scripts/delivery_gate.py --report report.md \
        --coverage-config gate-config.json \
        --evidence evidence/E-001.json --artifact-root evidence/ \
        --require-evidence

退出码
------
  0  PASS
  1  BLOCKED
  2  用法 / 输入不可读（未产生 PASS 记录）

依赖：仅 Python 3.10+ 标准库。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCHEMA = "delivery-record/1.0"
VERSION = "1.0.0"
TOOL = "delivery-gate"

EXIT_PASS = 0
EXIT_BLOCKED = 1
EXIT_USAGE = 2

COVERAGE_SCHEMA = "gate-config/1.1"
LINT_SCHEMA_PREFIX = "report-lint/"
EVIDENCE_SCHEMA_PREFIX = "evidence-verify/"
REPORT_EVIDENCE_ID_RE = re.compile(r"\[E\d+\]|\bE-[A-Z0-9][A-Za-z0-9_-]*")

STATUS_PASS = "PASS"
STATUS_BLOCKED = "BLOCKED"


class GateInputError(Exception):
    """输入不可读 / 用法错误；不产生 PASS 记录。"""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _canonical_sha256(value: Any) -> str:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))
    return _sha256_bytes(text.encode("utf-8"))


def _display_path(path: str) -> str:
    absolute = Path(path).resolve()
    try:
        relative = absolute.relative_to(Path.cwd().resolve())
        return relative.as_posix()
    except ValueError:
        return absolute.as_posix()


def _read_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _write_atomic(path: str, payload: Dict[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=2) + chr(10)
    temporary = target.with_name(target.name + ".tmp-" + str(os.getpid()))
    with open(temporary, "w", encoding="utf-8", newline=chr(10)) as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(temporary, target)
    if os.name != "nt":
        directory = os.open(str(target.parent), os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def _reason(code: str, message: str, **extra: Any) -> Dict[str, Any]:
    item = {"code": code, "message": message}
    item.update(extra)
    return item


def _run_command(argv: List[str], timeout: int) -> Dict[str, Any]:
    """执行子进程并返回结构；不在异常时伪造成功。"""
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return {"ok": False, "code": "TOOL_NOT_FOUND",
                "message": "找不到可执行文件：" + argv[0]}
    except subprocess.TimeoutExpired:
        return {"ok": False, "code": "TOOL_TIMEOUT",
                "message": "子进程超时（" + str(timeout) + " 秒）"}
    except OSError as exc:
        return {"ok": False, "code": "TOOL_LAUNCH_ERROR",
                "message": "无法启动子进程：" + str(exc)}
    return {
        "ok": True,
        "exit_code": proc.returncode,
        "stdout": proc.stdout or "",
        "stderr": proc.stderr or "",
    }


def _parse_json_stdout(run: Dict[str, Any], code: str) -> Tuple[Optional[Any], Optional[Dict[str, Any]]]:
    text = (run.get("stdout") or "").strip()
    if not text:
        return None, _reason(code, "子进程没有输出 JSON", exit_code=run.get("exit_code"))
    try:
        return json.loads(text), None
    except json.JSONDecodeError as exc:
        return None, _reason(code, "子进程输出不是合法 JSON：" + str(exc),
                             exit_code=run.get("exit_code"))


def _lint_script(args: argparse.Namespace) -> str:
    if args.lint_script:
        return os.path.abspath(args.lint_script)
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "report_lint.py")


def _run_lint(report: str, report_sha256: str, args: argparse.Namespace) -> Dict[str, Any]:
    """以 strict 运行 report_lint.py，并验证结果确实绑定当前报告。"""
    script = _lint_script(args)
    info: Dict[str, Any] = {
        "tool": "report-lint",
        "tool_version": None,
        "script": _display_path(script),
        "strict": True,
        "argv": [],
        "exit_code": None,
        "passed": False,
        "status": STATUS_BLOCKED,
        "result_sha256": None,
        "result": None,
    }
    reasons: List[Dict[str, Any]] = []
    if not os.path.isfile(script):
        reasons.append(_reason("LINT_UNAVAILABLE",
                               "Report Lint 程序不存在：" + _display_path(script)))
        return {"info": info, "reasons": reasons}

    argv = [sys.executable, script, "--report", report,
            "--format", "json", "--strict"]
    info["argv"] = [_display_path(part) if os.path.isabs(part) else part
                    for part in argv]
    run = _run_command(argv, args.timeout)
    if not run.get("ok"):
        reasons.append(_reason(run["code"], run["message"]))
        return {"info": info, "reasons": reasons}

    info["exit_code"] = run["exit_code"]
    info["stderr_head"] = (run["stderr"] or "")[:2000]
    result, parse_error = _parse_json_stdout(run, "LINT_JSON_INVALID")
    if parse_error:
        reasons.append(parse_error)
        return {"info": info, "reasons": reasons}

    info["result"] = result
    info["result_sha256"] = _canonical_sha256(result)
    if not isinstance(result, dict):
        reasons.append(_reason("LINT_JSON_INVALID", "Lint 结果必须是 JSON 对象"))
        return {"info": info, "reasons": reasons}

    info["tool"] = result.get("tool") or "report-lint"
    info["tool_version"] = result.get("tool_version")
    schema = result.get("schema_version")
    if not isinstance(schema, str) or not schema.startswith(LINT_SCHEMA_PREFIX):
        reasons.append(_reason("LINT_SCHEMA_INVALID",
                               "Lint schema_version 不是 " + LINT_SCHEMA_PREFIX + "x"))
    if result.get("report_sha256") != report_sha256:
        reasons.append(_reason(
            "LINT_REPORT_HASH_MISSING" if not result.get("report_sha256")
            else "LINT_REPORT_HASH_MISMATCH",
            "Lint 结果没有绑定当前报告哈希，或绑定值不一致"))
    summary = result.get("summary")
    if not isinstance(summary, dict) or summary.get("strict") is not True:
        reasons.append(_reason("LINT_NOT_STRICT", "Lint 结果未以 strict 模式运行"))
    if run["exit_code"] != 0:
        reasons.append(_reason("LINT_FAILED",
                               "Report Lint 退出码 " + str(run["exit_code"])
                               + "（strict 模式）"))
    if result.get("passed") is not True:
        reasons.append(_reason("LINT_FAILED", "Report Lint 结果 passed=false"))

    info["passed"] = not reasons
    if info["passed"]:
        info["status"] = STATUS_PASS
    return {"info": info, "reasons": reasons}


def _check_coverage(path: str, report_sha256: str) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "path": _display_path(path),
        "sha256": None,
        "schema_version": None,
        "gate_version": None,
        "profile": None,
        "strict": None,
        "result": None,
        "blocked": None,
        "summary": None,
        "checks": None,
        "status": STATUS_BLOCKED,
    }
    reasons: List[Dict[str, Any]] = []
    if not os.path.isfile(path):
        reasons.append(_reason("COVERAGE_MISSING",
                               "Coverage Gate 结果不存在：" + _display_path(path)))
        return {"info": info, "reasons": reasons}
    try:
        info["sha256"] = _sha256_file(path)
        config = _read_json(path)
    except (OSError, ValueError) as exc:
        reasons.append(_reason("COVERAGE_CORRUPT",
                               "无法读取 Coverage Gate 结果：" + str(exc)))
        return {"info": info, "reasons": reasons}
    if not isinstance(config, dict):
        reasons.append(_reason("COVERAGE_CORRUPT", "Coverage 结果必须是 JSON 对象"))
        return {"info": info, "reasons": reasons}

    info["schema_version"] = config.get("schema_version")
    info["gate_version"] = config.get("gate_version")
    info["profile"] = config.get("profile")
    info["strict"] = config.get("strict")
    info["result"] = config.get("result")
    info["blocked"] = config.get("blocked")
    info["summary"] = config.get("summary")
    info["checks"] = config.get("checks")

    if info["schema_version"] != COVERAGE_SCHEMA:
        reasons.append(_reason("COVERAGE_SCHEMA",
                               "Coverage schema 必须是 " + COVERAGE_SCHEMA))
    if info["profile"] != "strict" or info["strict"] is not True:
        reasons.append(_reason("COVERAGE_NOT_STRICT",
                               "Coverage Gate 必须以 strict 档位运行"))
    if info["result"] != "pass":
        reasons.append(_reason("COVERAGE_FAILED",
                               "Coverage Gate result 不是 pass"))
    if not isinstance(info["blocked"], list) or info["blocked"]:
        reasons.append(_reason("COVERAGE_BLOCKED",
                               "Coverage Gate 的 blocked 列表非空或格式错误"))
    summary = info["summary"]
    if not isinstance(summary, dict):
        reasons.append(_reason("COVERAGE_CORRUPT", "Coverage summary 缺失"))
    else:
        if summary.get("fail") != 0 or summary.get("error") != 0:
            reasons.append(_reason("COVERAGE_FAILED",
                                   "Coverage summary 含失败或错误检查"))
    checks = info["checks"]
    if not isinstance(checks, list) or not checks:
        reasons.append(_reason("COVERAGE_CORRUPT", "Coverage checks 缺失或为空"))
    else:
        for check in checks:
            if not isinstance(check, dict):
                reasons.append(_reason("COVERAGE_CORRUPT", "Coverage checks 含非对象项"))
                break
            if check.get("required") is True and check.get("status") != "PASS":
                reasons.append(_reason(
                    "COVERAGE_REQUIRED_NOT_PASS",
                    "必需检查未通过：" + str(check.get("name")),
                    check=check.get("name"), status=check.get("status")))
    inputs = config.get("inputs")
    report_input = inputs.get("report") if isinstance(inputs, dict) else None
    bound = report_input.get("sha256") if isinstance(report_input, dict) else None
    top_bound = config.get("report_sha256")
    if bound != report_sha256:
        reasons.append(_reason("COVERAGE_REPORT_MISMATCH",
                               "Coverage 结果绑定的报告哈希与当前报告不一致"))
    if top_bound is not None and top_bound != report_sha256:
        reasons.append(_reason("COVERAGE_REPORT_MISMATCH",
                               "Coverage 顶层 report_sha256 与当前报告不一致"))

    info["status"] = STATUS_PASS if not reasons else STATUS_BLOCKED
    return {"info": info, "reasons": reasons}


def _evidence_argv(evidence: str, args: argparse.Namespace) -> List[str]:
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "evidence_verify.py")
    argv = [sys.executable, script, "--evidence", evidence]
    if args.artifact_root:
        argv += ["--artifact-root", args.artifact_root]
    if args.vuln_type:
        argv += ["--vuln-type", args.vuln_type]
    if args.specs:
        argv += ["--specs", args.specs]
    if args.firmware_sha256:
        argv += ["--firmware-sha256", args.firmware_sha256]
    if args.target_sha256:
        argv += ["--target-sha256", args.target_sha256]
    for criterion in args.criterion or []:
        argv += ["--criterion", criterion]
    return argv


def _run_evidence(paths: List[str], args: argparse.Namespace) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "required": bool(args.require_evidence),
        "status": "NOT_APPLICABLE",
        "reason": "未提供 --evidence，且未要求证据门禁",
        "results": [],
    }
    reasons: List[Dict[str, Any]] = []
    if not paths:
        if args.require_evidence:
            info["status"] = STATUS_BLOCKED
            info["reason"] = "要求证据门禁但未提供 --evidence"
            reasons.append(_reason("EVIDENCE_REQUIRED",
                                   "要求证据门禁但未提供 --evidence"))
        return {"info": info, "reasons": reasons}

    info["status"] = STATUS_PASS
    info["reason"] = None
    for path in paths:
        item: Dict[str, Any] = {
            "evidence": _display_path(path),
            "sha256": None,
            "exit_code": None,
            "ok": False,
            "status": STATUS_BLOCKED,
            "result_sha256": None,
            "result": None,
        }
        if not os.path.isfile(path):
            reasons.append(_reason("EVIDENCE_MISSING", "证据文件不存在：" + _display_path(path)))
            item["result"] = _reason("EVIDENCE_MISSING", "证据文件不存在")
            info["results"].append(item)
            continue
        try:
            item["sha256"] = _sha256_file(path)
        except OSError as exc:
            reasons.append(_reason("EVIDENCE_CORRUPT", "无法读取证据：" + str(exc)))
            info["results"].append(item)
            continue
        argv = _evidence_argv(path, args)
        run = _run_command(argv, args.timeout)
        if not run.get("ok"):
            reasons.append(_reason(run["code"], run["message"]))
            item["result"] = _reason(run["code"], run["message"])
            info["results"].append(item)
            continue
        item["exit_code"] = run["exit_code"]
        result, parse_error = _parse_json_stdout(run, "EVIDENCE_JSON_INVALID")
        if parse_error:
            reasons.append(parse_error)
            item["result"] = parse_error
            info["results"].append(item)
            continue
        item["result"] = result
        if isinstance(result, dict):
            item["result_sha256"] = _canonical_sha256(result)
            verifier = result.get("verifier")
            if not isinstance(verifier, str) or not verifier.startswith(EVIDENCE_SCHEMA_PREFIX):
                reasons.append(_reason("EVIDENCE_VERIFIER_INVALID",
                                       "证据结果不是 evidence-verify 契约"))
            if result.get("ok") is not True or result.get("status") != "ok":
                reasons.append(_reason("EVIDENCE_FAILED",
                                       "证据未通过三层验证：" + str(result.get("code"))))
            else:
                item["status"] = STATUS_PASS
                item["ok"] = True
        else:
            reasons.append(_reason("EVIDENCE_JSON_INVALID", "证据结果必须是 JSON 对象"))
        if item["status"] != STATUS_PASS:
            info["status"] = STATUS_BLOCKED
        info["results"].append(item)

    if reasons:
        info["status"] = STATUS_BLOCKED
        if info["reason"] is None:
            info["reason"] = "至少一条证据未通过"
    return {"info": info, "reasons": reasons}


def _norm_evidence_id(value: str) -> str:
    return value.strip().strip("[]").replace(" ", "").upper().replace("-", "")


def _report_evidence_ids(text: str) -> List[str]:
    out: List[str] = []
    for match in REPORT_EVIDENCE_ID_RE.finditer(text or ""):
        raw = match.group(0).strip("[]")
        if raw not in out:
            out.append(raw)
    return out


def _check_report_evidence_refs(report_text: str, evidence_paths: List[str],
                                evidence_info: Dict[str, Any]) -> List[Dict[str, Any]]:
    """报告引用的 Evidence ID 必须解析到通过 evidence_verify 的记录。"""
    if not evidence_paths:
        return []
    cited = _report_evidence_ids(report_text)
    if not cited:
        return []
    verified = set()
    for item in evidence_info.get("results") or []:
        result = item.get("result") if isinstance(item, dict) else None
        if item.get("ok") is True and isinstance(result, dict):
            eid = result.get("evidence_id")
            if isinstance(eid, str) and eid:
                verified.add(_norm_evidence_id(eid))
    missing = [cid for cid in cited if _norm_evidence_id(cid) not in verified]
    if not missing:
        return []
    return [_reason("REPORT_EVIDENCE_UNVERIFIED",
                    "报告引用的 Evidence ID 没有通过 evidence_verify 的记录："
                    + "、".join(missing[:5]))]


def _build_record(report: str, report_sha256: str, report_size: int,
                  lint: Dict[str, Any], coverage: Dict[str, Any],
                  evidence: Dict[str, Any], reasons: List[Dict[str, Any]]) -> Dict[str, Any]:
    status = STATUS_PASS if not reasons else STATUS_BLOCKED
    record: Dict[str, Any] = {
        "schema_version": SCHEMA,
        "tool": TOOL,
        "tool_version": VERSION,
        "run_at": _now(),
        "status": status,
        "passed": status == STATUS_PASS,
        "report": {
            "path": _display_path(report),
            "sha256": report_sha256,
            "size": report_size,
            "frozen": "before-lint",
        },
        "report_lint": lint,
        "coverage": coverage,
        "evidence": evidence,
        "blocked_reasons": reasons,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cwd": Path.cwd().as_posix(),
        },
    }
    body = dict(record)
    record["record_sha256"] = _canonical_sha256(body)
    return record


def _print_summary(record: Dict[str, Any], out: str) -> None:
    lint = record["report_lint"]
    coverage = record["coverage"]
    evidence = record["evidence"]
    print(TOOL + " " + VERSION + " — " + record["status"])
    print("report: " + record["report"]["path"] + " sha256=" + record["report"]["sha256"])
    print("lint: " + str(lint.get("status")) + " exit=" + str(lint.get("exit_code")))
    print("coverage: " + str(coverage.get("status")) + " result=" + str(coverage.get("result")))
    print("evidence: " + str(evidence.get("status")) + " required=" + str(evidence.get("required")))
    for reason in record["blocked_reasons"]:
        print("BLOCKED " + str(reason.get("code")) + ": " + str(reason.get("message")))
    print("delivery record: " + out)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="delivery_gate.py",
        description="Phase 5 最终交付门禁：Report Lint strict + Coverage Gate + Evidence Gate -> delivery-record/1.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "边界：本工具不重新实现 Coverage / Evidence / Lint 规则，只消费并绑定它们的结果。\n"
            "Report Lint 由本工具直接以 --strict 执行，不信任报告正文中的自报 PASS。\n"
            "退出码：0 PASS / 1 BLOCKED / 2 用法或输入不可读。"
        ),
    )
    parser.add_argument("--report", required=True, help="最终审计报告（UTF-8）")
    parser.add_argument("--coverage-config", required=True,
                        help="coverage_gate.py 输出的 gate-config/1.1 JSON")
    parser.add_argument("--out", help="交付记录输出路径；默认 <report>.delivery.json")
    parser.add_argument("--evidence", action="append", default=None,
                        help="evidence/1.1 JSON；可重复。由 evidence_verify.py 复核")
    parser.add_argument("--artifact-root", help="证据产物根目录")
    parser.add_argument("--vuln-type", help="按漏洞类型加载判据矩阵")
    parser.add_argument("--criterion", action="append", default=None,
                        help="只验证指定判据；可重复")
    parser.add_argument("--specs", help="criterion_specs JSON")
    parser.add_argument("--firmware-sha256", help="期望固件 SHA256")
    parser.add_argument("--target-sha256", help="期望目标二进制 SHA256")
    parser.add_argument("--require-evidence", action="store_true",
                        help="要求至少一条证据通过；未提供即 BLOCKED")
    parser.add_argument("--timeout", type=int, default=120,
                        help="每个子进程超时秒数（默认 120）")
    parser.add_argument("--lint-script", help=argparse.SUPPRESS)
    parser.add_argument("--expected-report-sha256",
                        help="Phase 5 入口冻结的报告 SHA256；出现时必须与当前报告一致，否则 BLOCKED")
    parser.add_argument("--quiet", action="store_true", help="只输出最终状态")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout < 1:
        print("[error] --timeout 必须 >= 1", file=sys.stderr)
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
    report_sha256 = _sha256_bytes(raw)
    report_size = len(raw)
    expected_sha256 = (args.expected_report_sha256 or "").strip().lower()
    entry_mismatch = bool(expected_sha256 and expected_sha256 != report_sha256)

    lint = _run_lint(report, report_sha256, args)
    reasons: List[Dict[str, Any]] = list(lint["reasons"])
    if entry_mismatch:
        reasons.append(_reason(
            "REPORT_CHANGED_DURING_PHASE5",
            "报告与 Phase 5 入口冻结的哈希不一致（入口 " + expected_sha256
            + "，当前 " + report_sha256 + "）；不得用新报告复用入口判定"))

    try:
        current_sha256 = _sha256_file(report)
    except OSError as exc:
        current_sha256 = None
        reasons.append(_reason("REPORT_READ_ERROR", "Lint 后无法重读报告：" + str(exc)))
    if current_sha256 != report_sha256:
        reasons.append(_reason("REPORT_CHANGED_DURING_LINT",
                               "报告在 Lint 期间发生变化；旧结果不得复用"))

    coverage = _check_coverage(os.path.abspath(args.coverage_config), report_sha256)
    reasons.extend(coverage["reasons"])

    evidence = _run_evidence([os.path.abspath(p) for p in (args.evidence or [])], args)
    reasons.extend(evidence["reasons"])
    reasons.extend(_check_report_evidence_refs(
        raw.decode("utf-8", errors="replace"),
        [os.path.abspath(p) for p in (args.evidence or [])],
        evidence["info"]))

    record = _build_record(report, report_sha256, report_size,
                           lint["info"], coverage["info"], evidence["info"], reasons)
    out = os.path.abspath(args.out or (report + ".delivery.json"))
    try:
        _write_atomic(out, record)
    except OSError as exc:
        print("[error] 无法写交付记录：" + str(exc), file=sys.stderr)
        return EXIT_BLOCKED

    if args.quiet:
        print(record["status"])
    else:
        _print_summary(record, _display_path(out))
    return EXIT_PASS if record["passed"] else EXIT_BLOCKED


if __name__ == "__main__":
    sys.exit(main())
