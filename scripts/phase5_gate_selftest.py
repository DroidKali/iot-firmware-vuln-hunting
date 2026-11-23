#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phase5_gate.py 的独立回归测试。

覆盖计划 §3.6 中可在本机验证的场景：正常 PASS、Lint 失败、Lint 程序缺失、
Lint JSON 损坏、Coverage 失败、Coverage 结果缺失、报告哈希不匹配、Lint 后
报告被改、Evidence 必需但缺失、用法错误、重复运行。

测试使用临时目录与假 Coverage 脚本，不修改仓库文件，不联网。
退出码：0 全部通过；1 有断言失败。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY = sys.executable
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import contracts  # noqa: E402  与本目录契约校验器共用同一规则
PHASE5 = ROOT / "phase5_gate.py"
SAMPLE = ROOT.parent / "assets" / "report-lint-sample.md"

PASSED = 0
FAILED = 0


def check(condition, message):
    global PASSED, FAILED
    if condition:
        PASSED += 1
        print("PASS  " + message)
    else:
        FAILED += 1
        print("FAIL  " + message)


def write_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def run(args, timeout=180):
    return subprocess.run(
        [PY, str(PHASE5)] + args,
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout, cwd=str(ROOT.parent),
    )


def sample_report(tmp):
    target = tmp / "report.md"
    target.write_bytes(SAMPLE.read_bytes())
    return target


def bad_report(tmp):
    target = tmp / "bad-report.md"
    write_text(target, "# 报告\n\n全部完成，没有问题。\n")
    return target


FAKE_COVERAGE = '''import argparse
import hashlib
import json
import sys

parser = argparse.ArgumentParser()
parser.add_argument("--report")
parser.add_argument("--out")
parser.add_argument("--gate-config")
parser.add_argument("--profile")
args, _ = parser.parse_known_args()

raw = open(args.report, "rb").read()
sha = hashlib.sha256(raw).hexdigest()
mode = %r
if mode == "wrong-hash":
    sha = "0" * 64
if mode == "tamper":
    with open(args.report, "ab") as fh:
        fh.write(b" changed after lint ")
if mode == "tamper-before":
    with open(args.report, "ab") as fh:
        fh.write(b" changed before coverage hash ")
    raw = open(args.report, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
if mode == "no-config":
    sys.exit(2)
result = "fail" if mode == "fail" else "pass"
checks = [{"name": "fixture", "required": True, "status": "PASS" if result == "pass" else "FAIL"}]
config = {
    "schema_version": "gate-config/1.1",
    "gate_version": "1.6",
    "profile": "strict",
    "strict": True,
    "result": result,
    "blocked": [],
    "summary": {"pass": 1 if result == "pass" else 0, "fail": 0 if result == "pass" else 1,
                "error": 0, "warn": 0, "skipped": 0},
    "checks": checks,
    "inputs": {"report": {"sha256": sha}},
    "report_sha256": sha,
}
open(args.gate_config, "w", encoding="utf-8").write(json.dumps(config))
open(args.out, "w", encoding="utf-8").write("# coverage")
sys.exit(0 if result == "pass" else 1)
'''


FAKE_LINT_BAD_JSON = '''import sys
print("not json")
sys.exit(0)
'''


def coverage_script(tmp, mode):
    path = tmp / ("coverage-" + mode + ".py")
    write_text(path, FAKE_COVERAGE % mode)
    return path


def lint_record(out_dir):
    path = out_dir / "40-report-lint.json"
    if not path.is_file():
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def delivery_record(out_dir):
    path = out_dir / "41-delivery.json"
    if not path.is_file():
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def test_pass(tmp):
    out = tmp / "pass"
    report = sample_report(tmp)
    cov = coverage_script(tmp, "pass")
    proc = run(["--report", str(report), "--out-dir", str(out),
                "--coverage-script", str(cov), "--", "--plan", "p"])
    if proc.returncode != 0:
        print("DEBUG stdout:\n" + proc.stdout)
        print("DEBUG stderr:\n" + proc.stderr)
    check(proc.returncode == 0, "正常路径退出 0")
    lint = lint_record(out)
    check(isinstance(lint, dict) and lint.get("schema_version") == "report-lint-run/1.0",
          "生成 report-lint-run/1.0")
    check(isinstance(lint, dict) and lint.get("passed") is True, "Lint 记录 passed=true")
    check(isinstance(lint, dict) and lint.get("contract_errors") == [],
          "Lint 记录通过契约校验")
    tampered = json.loads(json.dumps(lint))
    tampered["result_sha256"] = "0" * 64
    errors = contracts.validate("report-lint-run", tampered)
    check(any(item.get("path") == "lint_run.result_sha256" and item.get("code") == "MISMATCH"
              for item in errors), "契约拒绝被篡改的 result_sha256")
    check((out / "40-coverage.gate-config.json").is_file(), "生成 gate-config")
    record = delivery_record(out)
    check(isinstance(record, dict) and record.get("status") == "PASS",
          "Delivery 记录 PASS")
    check("phase5-gate 1.0 — PASS" in proc.stdout, "stdout 报告 PASS")


def test_lint_fail(tmp):
    out = tmp / "lint-fail"
    report = bad_report(tmp)
    cov = coverage_script(tmp, "pass")
    proc = run(["--report", str(report), "--out-dir", str(out),
                "--coverage-script", str(cov), "--", "--plan", "p"])
    check(proc.returncode == 1, "Lint 失败退出 1")
    lint = lint_record(out)
    check(isinstance(lint, dict) and lint.get("passed") is False,
          "Lint 记录 passed=false")
    check(not (out / "40-coverage.gate-config.json").exists(),
          "Lint 失败时不运行 Coverage")
    record = delivery_record(out)
    check(isinstance(record, dict) and record.get("status") == "BLOCKED",
          "Lint 失败仍生成 BLOCKED Delivery 记录")


def test_lint_missing(tmp):
    out = tmp / "lint-missing"
    report = sample_report(tmp)
    cov = coverage_script(tmp, "pass")
    proc = run(["--report", str(report), "--out-dir", str(out),
                "--lint-script", str(tmp / "no-such-lint.py"),
                "--coverage-script", str(cov), "--", "--plan", "p"])
    check(proc.returncode == 1, "Lint 程序缺失退出 1")
    lint = lint_record(out)
    check(isinstance(lint, dict) and lint.get("passed") is False,
          "Lint 程序缺失记录 passed=false")
    record = delivery_record(out)
    check(isinstance(record, dict) and record.get("status") == "BLOCKED",
          "Lint 程序缺失时 Delivery BLOCKED")


def test_lint_bad_json(tmp):
    out = tmp / "lint-json"
    report = sample_report(tmp)
    fake = tmp / "fake-lint.py"
    write_text(fake, FAKE_LINT_BAD_JSON)
    proc = run(["--report", str(report), "--out-dir", str(out),
                "--lint-script", str(fake),
                "--coverage-script", str(coverage_script(tmp, "pass")),
                "--", "--plan", "p"])
    check(proc.returncode == 1, "Lint JSON 损坏退出 1")
    lint = lint_record(out)
    check(isinstance(lint, dict) and lint.get("result") is None,
          "Lint JSON 损坏时 result=null")
    check(isinstance(lint, dict) and lint.get("passed") is False,
          "Lint JSON 损坏时 passed=false")


def test_coverage_fail(tmp):
    out = tmp / "coverage-fail"
    report = sample_report(tmp)
    proc = run(["--report", str(report), "--out-dir", str(out),
                "--coverage-script", str(coverage_script(tmp, "fail")),
                "--", "--plan", "p"])
    check(proc.returncode == 1, "Coverage 失败退出 1")
    lint = lint_record(out)
    check(isinstance(lint, dict) and lint.get("passed") is True,
          "Coverage 失败前 Lint 仍为 PASS")
    record = delivery_record(out)
    check(isinstance(record, dict) and record.get("status") == "BLOCKED",
          "Coverage 失败时 Delivery BLOCKED")


def test_coverage_missing(tmp):
    out = tmp / "coverage-missing"
    report = sample_report(tmp)
    proc = run(["--report", str(report), "--out-dir", str(out),
                "--coverage-script", str(coverage_script(tmp, "no-config")),
                "--", "--plan", "p"])
    check(proc.returncode == 1, "Coverage 结果缺失退出 1")
    check(not (out / "40-coverage.gate-config.json").exists(),
          "Coverage 结果缺失时没有 gate-config")
    record = delivery_record(out)
    check(isinstance(record, dict) and record.get("status") == "BLOCKED",
          "Coverage 结果缺失时 Delivery BLOCKED")


def test_wrong_hash(tmp):
    out = tmp / "wrong-hash"
    report = sample_report(tmp)
    proc = run(["--report", str(report), "--out-dir", str(out),
                "--coverage-script", str(coverage_script(tmp, "wrong-hash")),
                "--", "--plan", "p"])
    check(proc.returncode == 1, "Coverage 报告哈希不匹配退出 1")
    record = delivery_record(out)
    check(isinstance(record, dict) and record.get("status") == "BLOCKED",
          "报告哈希不匹配时 Delivery BLOCKED")
    codes = [item.get("code") for item in (record or {}).get("blocked_reasons", [])]
    check("COVERAGE_REPORT_MISMATCH" in codes, "记录 COVERAGE_REPORT_MISMATCH 原因")


def test_tamper(tmp):
    out = tmp / "tamper"
    report = sample_report(tmp)
    proc = run(["--report", str(report), "--out-dir", str(out),
                "--coverage-script", str(coverage_script(tmp, "tamper")),
                "--", "--plan", "p"])
    check(proc.returncode == 1, "Lint 后报告被改退出 1")
    record = delivery_record(out)
    check(isinstance(record, dict) and record.get("status") == "BLOCKED",
          "报告被改时 Delivery BLOCKED")
    codes = [item.get("code") for item in (record or {}).get("blocked_reasons", [])]
    check(any(code in ("COVERAGE_REPORT_MISMATCH", "REPORT_CHANGED_DURING_LINT")
              for code in codes), "报告被改时记录哈希不匹配原因")


def test_tamper_before(tmp):
    out = tmp / "tamper-before"
    report = sample_report(tmp)
    proc = run(["--report", str(report), "--out-dir", str(out),
                "--coverage-script", str(coverage_script(tmp, "tamper-before")),
                "--", "--plan", "p"])
    check(proc.returncode == 1, "覆盖前报告被替换时 Phase 5 退出 1")
    record = delivery_record(out)
    check(isinstance(record, dict) and record.get("status") == "BLOCKED",
          "覆盖前报告被替换时 Delivery BLOCKED")
    codes = [item.get("code") for item in (record or {}).get("blocked_reasons", [])]
    check("REPORT_CHANGED_DURING_PHASE5" in codes,
          "记录 Phase 5 入口哈希不一致原因")

def test_evidence_required(tmp):
    out = tmp / "evidence"
    report = sample_report(tmp)
    proc = run(["--report", str(report), "--out-dir", str(out),
                "--coverage-script", str(coverage_script(tmp, "pass")),
                "--require-evidence", "--", "--plan", "p"])
    check(proc.returncode == 1, "Evidence 必需但缺失退出 1")
    lint = lint_record(out)
    check(isinstance(lint, dict) and lint.get("passed") is True,
          "Evidence 缺失前 Lint 仍为 PASS")
    record = delivery_record(out)
    codes = [item.get("code") for item in (record or {}).get("blocked_reasons", [])]
    check("EVIDENCE_REQUIRED" in codes, "记录 EVIDENCE_REQUIRED 原因")


def test_usage(tmp):
    report = sample_report(tmp)
    proc = run(["--report", str(report)])
    check(proc.returncode == 2, "缺少 -- 分隔符退出 2")
    proc = run(["--report", str(report), "--", "--profile", "strict"])
    check(proc.returncode == 2, "禁止透传 --profile 退出 2")
    proc = run(["--report", str(tmp / "missing.md"), "--", "--plan", "p"])
    check(proc.returncode == 2, "报告不存在退出 2")


def test_repeat(tmp):
    out = tmp / "repeat"
    report = sample_report(tmp)
    cov = coverage_script(tmp, "pass")
    first = run(["--report", str(report), "--out-dir", str(out),
                 "--coverage-script", str(cov), "--", "--plan", "p"])
    first_lint = lint_record(out)
    second = run(["--report", str(report), "--out-dir", str(out),
                  "--coverage-script", str(cov), "--", "--plan", "p"])
    second_lint = lint_record(out)
    check(first.returncode == 0 and second.returncode == 0, "重复运行两次都 PASS")
    check(first_lint.get("result_sha256") == second_lint.get("result_sha256"),
          "重复运行 Lint 结果哈希稳定")


def main():
    if not SAMPLE.is_file():
        print("[phase5_gate_selftest] 缺少样例报告：" + str(SAMPLE))
        return 1
    with tempfile.TemporaryDirectory(prefix="phase5-selftest-") as raw:
        tmp = Path(raw)
        test_pass(tmp)
        test_lint_fail(tmp)
        test_lint_missing(tmp)
        test_lint_bad_json(tmp)
        test_coverage_fail(tmp)
        test_coverage_missing(tmp)
        test_wrong_hash(tmp)
        test_tamper(tmp)
        test_tamper_before(tmp)
        test_evidence_required(tmp)
        test_usage(tmp)
        test_repeat(tmp)
    print("[phase5_gate_selftest] 通过: %d 失败: %d 总断言: %d"
          % (PASSED, FAILED, PASSED + FAILED))
    if FAILED:
        print("[phase5_gate_selftest] 失败")
        return 1
    print("[phase5_gate_selftest] 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
