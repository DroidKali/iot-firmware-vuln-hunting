#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""delivery_gate_selftest.py — Delivery Gate 独立回归测试。

覆盖计划要求的 15 类场景：正常 PASS、Lint 失败、strict warning、Lint 程序缺失、
Lint 异常退出、JSON malformed、缺报告哈希、哈希不匹配、Lint 期间报告变化、
Coverage 失败、Coverage 报告绑定错误、Evidence 必需但缺失、Evidence 失败、
报告伪造 PASS 文本、重复运行，以及输入缺失、契约常量与 --help。

用法：python scripts/delivery_gate_selftest.py
退出码：0 全部通过；1 有失败。
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
GATE = HERE / "delivery_gate.py"
CONTRACTS = HERE / "contracts.py"
SAMPLE = HERE.parent / "assets" / "report-lint-sample.md"
EVIDENCE_SAMPLE = (HERE.parent / "assets" / "qiling" / "real-run-busybox-sink"
                   / "inputs" / "evidence-busybox.json")
PY = sys.executable
TOTAL = 0
FAILED: List[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    global TOTAL
    TOTAL += 1
    if ok:
        print("  PASS  " + name)
    else:
        print("  FAIL  " + name + ("  [" + detail + "]" if detail else ""))
        FAILED.append(name)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline=chr(10))


def run(argv: List[str], cwd: Path) -> Tuple[int, str, str]:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run(
        [PY] + argv,
        cwd=str(cwd),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        env=env,
        timeout=180,
    )
    return proc.returncode, proc.stdout, proc.stderr


def run_gate(args: List[str]) -> Tuple[int, str, str]:
    return run([str(GATE)] + args, HERE)


def read_json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def coverage_config(report: Path, report_sha: str, **overrides: Any) -> Dict[str, Any]:
    cfg: Dict[str, Any] = {
        "schema_version": "gate-config/1.1",
        "profile": "strict",
        "gate_version": "1.6",
        "strict": True,
        "generated_at": "2026-11-23T00:00:00Z",
        "report_sha256": report_sha,
        "thresholds": {},
        "flags": {},
        "inputs": {"report": {"path": str(report), "sha256": report_sha}},
        "blocked": [],
        "candidate_input": None,
        "scan_integrity": None,
        "stages": None,
        "manifest": None,
        "audit_task": None,
        "checks": [{"name": "报告格式", "status": "PASS", "required": True, "detail": "fixture"}],
        "summary": {"pass": 1, "fail": 0, "warn": 0, "skipped": 0, "error": 0, "executed": 1, "total": 1},
        "result": "pass",
    }
    cfg.update(overrides)
    return cfg


def fixture(root: Path, report_text: Optional[str] = None) -> Tuple[Path, Path, str]:
    text = report_text if report_text is not None else SAMPLE.read_text(encoding="utf-8")
    report = root / "report.md"
    write_text(report, text)
    report_sha = sha256(text.encode("utf-8"))
    cfg = root / "gate-config.json"
    cfg.write_text(json.dumps(coverage_config(report, report_sha), ensure_ascii=False, indent=2), encoding="utf-8")
    return report, cfg, report_sha


def fake_lint(root: Path, mode: str) -> Path:
    lines = [
        "import argparse",
        "import hashlib",
        "import json",
        "import sys",
        "p = argparse.ArgumentParser()",
        "p.add_argument('--report', required=True)",
        "p.add_argument('--format', default='text')",
        "p.add_argument('--strict', action='store_true')",
        "a = p.parse_args()",
        "data = open(a.report, 'rb').read()",
        "sha = hashlib.sha256(data).hexdigest()",
        "result = {",
        "  'schema_version': 'report-lint/1.0',",
        "  'tool': 'report-lint',",
        "  'tool_version': 'fake-1.0',",
        "  'report': a.report,",
        "  'report_sha256': sha,",
        "  'passed': True,",
        "  'summary': {'strict': True, 'errors': 0, 'warnings': 0, 'infos': 0, 'total': 0},",
        "}",
    ]
    if mode == "missing_hash":
        lines.append("del result['report_sha256']")
    elif mode == "wrong_hash":
        lines.append("result['report_sha256'] = '0' * 64")
    if mode == "malformed":
        lines.append("print('not json')")
    elif mode == "crash":
        lines.append("print('boom', file=sys.stderr)")
        lines.append("sys.exit(7)")
    else:
        lines.append("print(json.dumps(result))")
        if mode == "modify":
            lines.append("open(a.report, 'ab').write(b'changed after lint')")
        lines.append("sys.exit(0)")
    path = root / ("fake-lint-" + mode + ".py")
    write_text(path, chr(10).join(lines) + chr(10))
    return path


def gate_args(report: Path, cfg: Path, out: Path, extra: Optional[List[str]] = None) -> List[str]:
    args = [str(GATE), "--report", str(report), "--coverage-config", str(cfg), "--out", str(out)]
    if extra:
        args.extend(extra)
    return args


def contract_ok(record: Path) -> bool:
    rc, stdout, stderr = run([str(CONTRACTS), "--kind", "delivery-record", "--file", str(record)], HERE)
    return rc == 0 and stderr.strip() == ""


def status_and_record(root: Path, extra: Optional[List[str]] = None,
                      lint_script: Optional[Path] = None) -> Tuple[int, str, str, Optional[Dict[str, Any]], Path]:
    report, cfg, report_sha = fixture(root)
    out = root / "delivery.json"
    args = ["--report", str(report), "--coverage-config", str(cfg), "--out", str(out)]
    if lint_script is not None:
        args += ["--lint-script", str(lint_script)]
    if extra:
        args += extra
    rc, stdout, stderr = run_gate(args)
    record = read_json(out) if out.is_file() else None
    return rc, stdout, stderr, record, out


def has_reason(record: Optional[Dict[str, Any]], code: str) -> bool:
    if not isinstance(record, dict):
        return False
    for item in record.get("blocked_reasons") or []:
        if isinstance(item, dict) and item.get("code") == code:
            return True
    return False


def case_pass() -> None:
    print("[1] 正常路径 PASS")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        rc, stdout, stderr, record, out = status_and_record(root)
        check("rc=0", rc == 0, stderr)
        check("record exists", out.is_file())
        check("status PASS", (record or {}).get("status") == "PASS", repr(record))
        check("passed true", (record or {}).get("passed") is True)
        check("lint binds report", ((record or {}).get("report_lint") or {}).get("result", {}).get("report_sha256")
              == ((record or {}).get("report") or {}).get("sha256"))
        check("coverage PASS", ((record or {}).get("coverage") or {}).get("status") == "PASS")
        check("evidence N/A", ((record or {}).get("evidence") or {}).get("status") == "NOT_APPLICABLE")
        check("no reasons", (record or {}).get("blocked_reasons") == [])
        check("contract PASS", contract_ok(out))


def case_lint_fail() -> None:
    print("[2] Lint 失败阻断")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        report, cfg, report_sha = fixture(root, "# 坏报告" + chr(10) * 2 + "全部通过。")
        out = root / "delivery.json"
        rc, stdout, stderr = run_gate(["--report", str(report), "--coverage-config", str(cfg), "--out", str(out)])
        record = read_json(out)
        check("rc=1", rc == 1, stderr)
        check("status BLOCKED", record.get("status") == "BLOCKED")
        check("passed false", record.get("passed") is False)
        check("reason LINT_FAILED", has_reason(record, "LINT_FAILED"), repr(record.get("blocked_reasons")))
        check("contract PASS", contract_ok(out))


def case_strict_warning() -> None:
    print("[3] strict warning 阻断")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        text = SAMPLE.read_text(encoding="utf-8")
        marker = "| F-001 | usr/sbin/httpd:0x2A30 | command-injection | P0 | CONFIRMED | Verified |"
        extra = [marker]
        for index in range(2, 7):
            extra.append("| F-00" + str(index) + " | usr/sbin/httpd:0x2A3" + str(index)
                         + " | command-injection | P1 | CONFIRMED | Verified |")
        text = text.replace(marker, chr(10).join(extra))
        report, cfg, report_sha = fixture(root, text)
        out = root / "delivery.json"
        rc, stdout, stderr = run_gate(["--report", str(report), "--coverage-config", str(cfg), "--out", str(out)])
        record = read_json(out)
        check("rc=1", rc == 1, stderr)
        check("lint exit=1", (record.get("report_lint") or {}).get("exit_code") == 1,
              repr((record.get("report_lint") or {}).get("exit_code")))
        check("status BLOCKED", record.get("status") == "BLOCKED")
        check("reason LINT_FAILED", has_reason(record, "LINT_FAILED"))
        check("contract PASS", contract_ok(out))


def case_missing_lint() -> None:
    print("[4] Lint 程序缺失")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        report, cfg, report_sha = fixture(root)
        out = root / "delivery.json"
        missing = root / "no-such-lint.py"
        rc, stdout, stderr = run_gate(["--report", str(report), "--coverage-config", str(cfg),
                                       "--out", str(out), "--lint-script", str(missing)])
        record = read_json(out)
        check("rc=1", rc == 1)
        check("reason LINT_UNAVAILABLE", has_reason(record, "LINT_UNAVAILABLE"))
        check("status BLOCKED", record.get("status") == "BLOCKED")
        check("contract PASS", contract_ok(out))


def case_lint_crash() -> None:
    print("[5] Lint 异常退出")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        lint = fake_lint(root, "crash")
        rc, stdout, stderr, record, out = status_and_record(root, lint_script=lint)
        check("rc=1", rc == 1)
        check("exit_code 7", (record or {}).get("report_lint", {}).get("exit_code") == 7)
        check("reason JSON", has_reason(record, "LINT_JSON_INVALID"))
        check("contract PASS", contract_ok(out))


def case_lint_malformed() -> None:
    print("[6] Lint JSON malformed")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        lint = fake_lint(root, "malformed")
        rc, stdout, stderr, record, out = status_and_record(root, lint_script=lint)
        check("rc=1", rc == 1)
        check("reason JSON", has_reason(record, "LINT_JSON_INVALID"))
        check("contract PASS", contract_ok(out))


def case_missing_hash() -> None:
    print("[7] Lint 缺报告哈希")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        lint = fake_lint(root, "missing_hash")
        rc, stdout, stderr, record, out = status_and_record(root, lint_script=lint)
        check("rc=1", rc == 1)
        check("reason MISSING", has_reason(record, "LINT_REPORT_HASH_MISSING"))
        check("contract PASS", contract_ok(out))


def case_wrong_hash() -> None:
    print("[8] Lint 报告哈希不匹配")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        lint = fake_lint(root, "wrong_hash")
        rc, stdout, stderr, record, out = status_and_record(root, lint_script=lint)
        check("rc=1", rc == 1)
        check("reason MISMATCH", has_reason(record, "LINT_REPORT_HASH_MISMATCH"))
        check("contract PASS", contract_ok(out))


def case_changed_during_lint() -> None:
    print("[9] Lint 期间报告变化")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        lint = fake_lint(root, "modify")
        rc, stdout, stderr, record, out = status_and_record(root, lint_script=lint)
        check("rc=1", rc == 1)
        check("reason CHANGED", has_reason(record, "REPORT_CHANGED_DURING_LINT"), repr(record.get("blocked_reasons")))
        check("contract PASS", contract_ok(out))


def case_coverage_fail() -> None:
    print("[10] Coverage 失败")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        report, cfg, report_sha = fixture(root)
        data = read_json(cfg)
        data["result"] = "fail"
        data["summary"]["fail"] = 1
        data["blocked"] = ["CHECK_FAILED"]
        data["checks"][0]["status"] = "FAIL"
        cfg.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        out = root / "delivery.json"
        rc, stdout, stderr = run_gate(["--report", str(report), "--coverage-config", str(cfg), "--out", str(out)])
        record = read_json(out)
        check("rc=1", rc == 1)
        check("reason COVERAGE_FAILED", has_reason(record, "COVERAGE_FAILED"))
        check("status BLOCKED", record.get("status") == "BLOCKED")
        check("contract PASS", contract_ok(out))


def case_coverage_mismatch() -> None:
    print("[11] Coverage 报告绑定错误")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        report, cfg, report_sha = fixture(root)
        data = read_json(cfg)
        data["inputs"]["report"]["sha256"] = "0" * 64
        data["report_sha256"] = "0" * 64
        cfg.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        out = root / "delivery.json"
        rc, stdout, stderr = run_gate(["--report", str(report), "--coverage-config", str(cfg), "--out", str(out)])
        record = read_json(out)
        check("rc=1", rc == 1)
        check("reason MISMATCH", has_reason(record, "COVERAGE_REPORT_MISMATCH"))
        check("contract PASS", contract_ok(out))


def case_coverage_missing() -> None:
    print("[12] Coverage 文件缺失")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        report, cfg, report_sha = fixture(root)
        out = root / "delivery.json"
        missing = root / "no-such-gate-config.json"
        rc, stdout, stderr = run_gate(["--report", str(report), "--coverage-config", str(missing), "--out", str(out)])
        record = read_json(out)
        check("rc=1", rc == 1)
        check("reason COVERAGE_MISSING", has_reason(record, "COVERAGE_MISSING"))
        check("contract PASS", contract_ok(out))


def case_evidence_required() -> None:
    print("[13] 要求 Evidence 但未提供")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        rc, stdout, stderr, record, out = status_and_record(root, extra=["--require-evidence"])
        check("rc=1", rc == 1)
        check("reason EVIDENCE_REQUIRED", has_reason(record, "EVIDENCE_REQUIRED"))
        check("evidence BLOCKED", ((record or {}).get("evidence") or {}).get("status") == "BLOCKED")
        check("contract PASS", contract_ok(out))


def case_evidence_fail() -> None:
    print("[14] Evidence 验证失败")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        report, cfg, report_sha = fixture(root)
        bad = root / "bad-evidence.json"
        bad.write_text("{}", encoding="utf-8")
        out = root / "delivery.json"
        rc, stdout, stderr = run_gate(["--report", str(report), "--coverage-config", str(cfg),
                                       "--out", str(out), "--evidence", str(bad), "--require-evidence"])
        record = read_json(out)
        check("rc=1", rc == 1)
        check("reason EVIDENCE_FAILED", has_reason(record, "EVIDENCE_FAILED"))
        check("evidence BLOCKED", (record.get("evidence") or {}).get("status") == "BLOCKED")
        check("contract PASS", contract_ok(out))


def case_report_evidence_refs() -> None:
    print("[14b] 报告 Evidence ID 必须绑定到通过验证的记录")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        # 负例：样例报告引用 E-001，给出的证据记录 ID 是 E-BUSYBOX-STATIC-001
        report, cfg, report_sha = fixture(root)
        out = root / "delivery.json"
        rc, stdout, stderr = run_gate(["--report", str(report), "--coverage-config", str(cfg),
                                       "--out", str(out), "--evidence", str(EVIDENCE_SAMPLE)])
        record = read_json(out)
        check("rc=1", rc == 1, stderr)
        check("reason REPORT_EVIDENCE_UNVERIFIED",
              has_reason(record, "REPORT_EVIDENCE_UNVERIFIED"))

        # 正例：报告引用与证据记录一致的 ID
        text = SAMPLE.read_text(encoding="utf-8").replace(
            "E-001", "E-BUSYBOX-STATIC-001")
        report2, cfg2, _ = fixture(root / "ok", text)
        out2 = root / "ok" / "delivery.json"
        rc, stdout, stderr = run_gate(["--report", str(report2), "--coverage-config", str(cfg2),
                                       "--out", str(out2), "--evidence", str(EVIDENCE_SAMPLE)])
        record2 = read_json(out2)
        check("rc=0", rc == 0, (stdout + stderr)[-300:])
        check("status PASS", record2.get("status") == "PASS")
        check("no reasons", record2.get("blocked_reasons") == [])


def case_forged_pass() -> None:
    print("[15] 报告伪造 PASS 文本")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        text = "# 报告" + chr(10) * 2 + "PASS 全部通过 已完成 已验证" + chr(10)
        report, cfg, report_sha = fixture(root, text)
        out = root / "delivery.json"
        rc, stdout, stderr = run_gate(["--report", str(report), "--coverage-config", str(cfg), "--out", str(out)])
        record = read_json(out)
        check("rc=1", rc == 1)
        check("status BLOCKED", record.get("status") == "BLOCKED")
        check("not passed", record.get("passed") is False)
        check("contract PASS", contract_ok(out))


def case_repeat() -> None:
    print("[16] 重复运行")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        report, cfg, report_sha = fixture(root)
        out = root / "delivery.json"
        args = ["--report", str(report), "--coverage-config", str(cfg), "--out", str(out)]
        rc1, out1, err1 = run_gate(args)
        first = read_json(out)
        rc2, out2, err2 = run_gate(args)
        second = read_json(out)
        check("first rc=0", rc1 == 0, err1)
        check("second rc=0", rc2 == 0, err2)
        check("both PASS", first.get("status") == "PASS" and second.get("status") == "PASS")
        check("same report hash", first.get("report", {}).get("sha256") == second.get("report", {}).get("sha256"))
        check("contract PASS", contract_ok(out))


def case_input_missing() -> None:
    print("[17] 输入报告缺失")
    with tempfile.TemporaryDirectory(prefix="dg-selftest-") as raw:
        root = Path(raw)
        report, cfg, report_sha = fixture(root)
        out = root / "delivery.json"
        rc, stdout, stderr = run_gate(["--report", str(root / "no-such-report.md"),
                                       "--coverage-config", str(cfg), "--out", str(out)])
        check("rc=2", rc == 2, stderr)
        check("no record", not out.exists())


def case_help() -> None:
    print("[18] --help")
    rc, stdout, stderr = run([str(GATE), "--help"], HERE)
    check("rc=0", rc == 0, stderr)
    check("usage", "usage:" in stdout)


def main() -> int:
    print("[delivery_gate_selftest] 开始")
    if not SAMPLE.is_file():
        print("  FAIL  缺少样例报告：" + str(SAMPLE))
        return 1
    for fn in (case_pass, case_lint_fail, case_strict_warning, case_missing_lint,
               case_lint_crash, case_lint_malformed, case_missing_hash, case_wrong_hash,
               case_changed_during_lint, case_coverage_fail, case_coverage_mismatch,
               case_coverage_missing, case_evidence_required, case_evidence_fail,
               case_report_evidence_refs, case_forged_pass, case_repeat,
               case_input_missing, case_help):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            print("  FAIL  异常: " + repr(exc))
            FAILED.append(fn.__name__)
    passed = TOTAL - len(FAILED)
    print("[delivery_gate_selftest] 通过: " + str(passed) + "   失败: " + str(len(FAILED))
          + "   总断言: " + str(TOTAL))
    return 0 if not FAILED else 1


if __name__ == "__main__":
    sys.exit(main())
