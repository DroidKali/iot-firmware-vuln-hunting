#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fuzz 计划、runner、adapter 与黑板回写的独立测试。

只使用临时合成文件与假 sandbox/AFL++，不启动真实固件或 Docker。
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
ADAPTER = os.path.join(HERE, "adapter_fuzz.py")
RUNNER = os.path.join(HERE, "fuzz_runner.py")
CONTRACTS = os.path.join(HERE, "contracts.py")
BOARD = os.path.join(HERE, "board_store.py")

PASS = 0
FAIL = 0
FAILURES = []


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASS, FAIL
    if ok:
        PASS += 1
        print("PASS  " + name)
    else:
        FAIL += 1
        FAILURES.append(name)
        print("FAIL  " + name + (("  [" + detail + "]") if detail else ""))


def run(args, env=None):
    return subprocess.run([PY] + args, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env)


def write_json(path: str, obj) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=2)
        fh.write("\n")


def read_json(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def read_text(path: str):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


FAKE_SANDBOX = r'''import argparse, json, os, sys
from datetime import datetime, timezone

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

def write(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=2)
        fh.write("\n")

ap = argparse.ArgumentParser()
ap.add_argument("--out", required=True)
ap.add_argument("--json", required=True)
ap.add_argument("--image", default="")
ap.add_argument("--cmd", default="")
ap.add_argument("--timeout", default="0")
args, _ = ap.parse_known_args()
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "mode.txt"), encoding="utf-8") as fh:
    mode = fh.read().strip()
out = os.path.abspath(args.out)
os.makedirs(out, exist_ok=True)
report = {
    "schema": "sandbox-run/1.1", "tool": "sandbox_run.py", "version": "1.1",
    "mode": "sandbox", "host_fallback": False, "ok": mode in ("crash", "no-crash", "false-crash"),
    "exit_code": 0, "timed_out": False, "image": args.image,
    "started_at": "2026-12-29T00:00:00Z", "finished_at": "2026-12-29T00:00:01Z",
}
runner_path = os.path.join(out, "fuzz-runner.json")
runner = {
    "schema": "fuzz-runner/1.0", "tool": "fuzz_runner.py", "version": "1.0",
    "ok": True, "status": "completed", "outcome_hint": "no-crash-observed",
    "started_at": "2026-12-29T00:00:00Z", "finished_at": "2026-12-29T00:00:01Z",
    "exit_code": 0, "fuzz_exit_code": 0, "timed_out": False,
    "crash_count": 0, "crashes_truncated": False, "error": None,
}

if mode == "host-fallback":
    report.update({"mode": "host", "host_fallback": True, "ok": True})
    runner["crash_count"] = 1
    write(runner_path, runner)
    rc = 0
elif mode == "image-missing":
    report.update({"ok": False, "exit_code": 3})
    rc = 3
elif mode == "timeout":
    report.update({"ok": False, "exit_code": 124, "timed_out": True})
    write(runner_path, dict(runner, status="incomplete", ok=False,
                            exit_code=124, timed_out=True,
                            fuzz_exit_code=124,
                            error={"category": "timeout", "message": "budget",
                                   "retryable": True}))
    rc = 124
elif mode == "missing-tool":
    report.update({"ok": False, "exit_code": 3})
    write(runner_path, dict(runner, status="blocked", ok=False,
                            outcome_hint="incomplete", exit_code=3,
                            fuzz_exit_code=None,
                            error={"category": "tool-unavailable",
                                   "message": "missing afl-fuzz",
                                   "retryable": True}))
    rc = 3
elif mode == "no-runner":
    report.update({"ok": True, "exit_code": 0})
    rc = 0
else:
    if mode in ("crash", "false-crash"):
        runner["crash_count"] = 1
        runner["outcome_hint"] = "crash"
    if mode == "crash":
        crash_dir = os.path.join(out, "fuzz-out", "default", "crashes")
        os.makedirs(crash_dir, exist_ok=True)
        with open(os.path.join(crash_dir, "crash-000000"), "wb") as fh:
            fh.write(b"boom")
    write(runner_path, runner)
    rc = 0
write(args.json, report)
sys.exit(rc)
'''


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="fuzz-selftest-") as base:
        fw = os.path.join(base, "fw")
        rootfs = os.path.join(fw, "rootfs")
        target_dir = os.path.join(rootfs, "usr", "sbin")
        seeds = os.path.join(base, "seeds")
        os.makedirs(target_dir, exist_ok=True)
        os.makedirs(seeds, exist_ok=True)
        target = os.path.join(target_dir, "parser")
        with open(target, "wb") as fh:
            fh.write(b"SYNTHETIC")
        os.utime(target, (1700000000, 1700000000))
        with open(os.path.join(seeds, "a"), "wb") as fh:
            fh.write(b"seed-a")
        with open(os.path.join(seeds, "b"), "wb") as fh:
            fh.write(b"seed-b")
        run_id = "RUN-FZ-SELFTEST"
        intent_id = "INTENT-FZ-SELFTEST"
        fw_sha = "c" * 64
        plan_path = os.path.join(base, "plan.json")

        plan_cmd = [
            ADAPTER, "plan", "--target", target, "--firmware-root", fw,
            "--corpus", seeds, "--run-id", run_id, "--intent-id", intent_id,
            "--firmware-sha256", fw_sha,
            "--harness-cmd", "/firmware/rootfs/usr/sbin/parser @@",
            "--timeout", "5", "--json", plan_path, "--quiet",
        ]
        rr_plan = run(plan_cmd)
        plan = read_text(plan_path)
        check("adapter_fuzz：生成绑定 run/Intent/固件/种子树的 ready 计划",
              rr_plan.returncode == 0
              and str(plan.get("plan_id") or "").startswith("FPL-")
              and (plan.get("corpus") or {}).get("file_count") == 2
              and (plan.get("execution") or {}).get("input_mode") == "file",
              f"rc={rr_plan.returncode} plan={plan.get('plan_id')}")
        check("contracts.py：fuzz-plan 通过契约校验",
              run([CONTRACTS, "--kind", "fuzz-plan",
                   "--file", plan_path]).returncode == 0)

        bad_plan = run([
            ADAPTER, "plan", "--target", os.path.join(base, "missing"),
            "--firmware-root", fw, "--corpus", seeds,
            "--run-id", run_id, "--intent-id", intent_id,
            "--firmware-sha256", fw_sha, "--harness-cmd", "app"],)
        check("adapter_fuzz：目标缺失直接用法失败，不生成伪 ready 计划",
              bad_plan.returncode == 2, f"rc={bad_plan.returncode}")

        def runner_report(name: str, **overrides):
            doc = {
                "schema": "fuzz-runner/1.0", "tool": "fuzz_runner.py",
                "version": "1.0", "ok": True, "status": "completed",
                "outcome_hint": "no-crash-observed",
                "started_at": "2026-12-29T00:00:00Z",
                "finished_at": "2026-12-29T00:00:01Z",
                "exit_code": 0, "fuzz_exit_code": 0, "timed_out": False,
                "crash_count": 0, "crashes_truncated": False, "error": None,
            }
            doc.update(overrides)
            path = os.path.join(base, name)
            write_json(path, doc)
            return path

        no_crash_runner = runner_report("runner-no-crash.json")
        no_crash_import = os.path.join(base, "import-no-crash.json")
        rr_nc = run([
            ADAPTER, "parse", "--plan", plan_path, "--runner", no_crash_runner,
            "--json", no_crash_import, "--quiet",
        ])
        import_nc = read_text(no_crash_import)
        check("adapter_fuzz：无 crash 明确写为 no-crash-observed / SUCCESS",
              rr_nc.returncode == 0
              and (import_nc.get("fuzz_result") or {}).get("outcome")
              == "no-crash-observed"
              and (import_nc.get("result") or {}).get("status") == "SUCCESS",
              f"rc={rr_nc.returncode} doc={import_nc.get('status')}")
        check("contracts.py：fuzz-import 通过契约校验",
              run([CONTRACTS, "--kind", "fuzz-import",
                   "--file", no_crash_import]).returncode == 0)

        crash_dir = os.path.join(base, "crashes")
        os.makedirs(crash_dir, exist_ok=True)
        crash_file = os.path.join(crash_dir, "crash-000000")
        with open(crash_file, "wb") as fh:
            fh.write(b"boom-input")
        crash_import = os.path.join(base, "import-crash.json")
        rr_cr = run([
            ADAPTER, "parse", "--plan", plan_path,
            "--runner", runner_report("runner-crash.json",
                                      crash_count=1, outcome_hint="crash"),
            "--crash-dir", crash_dir, "--json", crash_import, "--quiet",
        ])
        import_cr = read_text(crash_import)
        crashes = (import_cr.get("fuzz_result") or {}).get("crashes") or []
        check("adapter_fuzz：crash 文件由适配器重新哈希后才形成 crash 结果",
              rr_cr.returncode == 0
              and (import_cr.get("fuzz_result") or {}).get("outcome") == "crash"
              and len(crashes) == 1
              and str(crashes[0].get("crash_id") or "").startswith("FC-")
              and len(crashes[0].get("sha256") or "") == 64,
              f"rc={rr_cr.returncode} crashes={crashes}")

        lie_runner = runner_report("runner-lie.json", crash_count=1,
                                   outcome_hint="crash")
        lie_import = os.path.join(base, "import-lie.json")
        rr_lie = run([
            ADAPTER, "parse", "--plan", plan_path, "--runner", lie_runner,
            "--crash-dir", os.path.join(base, "empty-crashes"),
            "--json", lie_import, "--quiet",
        ])
        import_lie = read_text(lie_import)
        lie_codes = [row.get("code") for row in import_lie.get("errors") or []]
        check("adapter_fuzz：runner 自报 crash 但无文件 → incomplete，拒绝升级",
              rr_lie.returncode == 1
              and (import_lie.get("fuzz_result") or {}).get("outcome") == "incomplete"
              and "RUNNER_CRASH_WITHOUT_ARTIFACT" in lie_codes,
              f"rc={rr_lie.returncode} codes={lie_codes}")

        if os.name != "nt":
            evil = os.path.join(base, "evil-artifacts")
            evil_crashes = os.path.join(evil, "default", "crashes")
            os.makedirs(evil_crashes, exist_ok=True)
            with open(os.path.join(evil_crashes, "crash-000000"), "wb") as fh:
                fh.write(b"forged")
            link_root = os.path.join(base, "symlink-root")
            os.makedirs(link_root, exist_ok=True)
            os.symlink(evil, os.path.join(link_root, "fuzz-out"),
                       target_is_directory=True)
            link_import = os.path.join(base, "import-symlink.json")
            rr_link = run([
                ADAPTER, "parse", "--plan", plan_path,
                "--runner", no_crash_runner,
                "--out-dir", link_root,
                "--crash-dir", os.path.join(
                    link_root, "fuzz-out", "default", "crashes"),
                "--json", link_import, "--quiet",
            ])
            link_doc = read_text(link_import)
            link_codes = [row.get("code") for row in link_doc.get("errors") or []]
            check("adapter_fuzz：crash 父级符号链接不得逃出产物根",
                  rr_link.returncode == 1
                  and (link_doc.get("fuzz_result") or {}).get("outcome")
                  == "incomplete"
                  and "CRASH_DIR_SYMLINK" in link_codes,
                  f"rc={rr_link.returncode} codes={link_codes}")

        blocked_runner = runner_report(
            "runner-blocked.json", ok=False, status="blocked",
            outcome_hint="incomplete", exit_code=3, fuzz_exit_code=None,
            error={"category": "tool-unavailable",
                   "message": "missing afl-fuzz", "retryable": True})
        blocked_import = os.path.join(base, "import-blocked.json")
        rr_bl = run([
            ADAPTER, "parse", "--plan", plan_path, "--runner", blocked_runner,
            "--json", blocked_import, "--quiet",
        ])
        import_bl = read_text(blocked_import)
        check("adapter_fuzz：缺少 afl-fuzz → BLOCKED / tool-unavailable",
              rr_bl.returncode == 3
              and (import_bl.get("result") or {}).get("status") == "BLOCKED"
              and (import_bl.get("fuzz_result") or {}).get("outcome") == "blocked"
              and ((import_bl.get("result") or {}).get("failure") or {}).get("category")
              == "tool-unavailable",
              f"rc={rr_bl.returncode} doc={import_bl.get('status')}")
        target_ev = next(
            (row for row in import_bl.get("evidence") or []
             if str(row.get("evidence_id") or "").startswith("E-FZ-TGT-")),
            {})
        target_fact = next(
            (row for row in import_bl.get("facts") or []
             if str(row.get("fact_id") or "").startswith("F-FZ-TGT-")),
            {})
        check("adapter_fuzz：静态目标 Fact 取文件 mtime，重复解析不漂移",
              target_ev.get("observed_at") == "2023-11-14T22:13:20Z"
              and target_fact.get("observed_at") == "2023-11-14T22:13:20Z",
              f"ev={target_ev.get('observed_at')} "
              f"fact={target_fact.get('observed_at')}")

        timeout_sandbox = os.path.join(base, "sandbox-timeout.json")
        write_json(timeout_sandbox, {
            "schema": "sandbox-run/1.1", "mode": "sandbox",
            "host_fallback": False, "exit_code": 124, "timed_out": True,
            "image": "image", "started_at": "2026-12-29T00:00:00Z",
            "finished_at": "2026-12-29T00:00:05Z",
        })
        timeout_import = os.path.join(base, "import-timeout.json")
        rr_to = run([
            ADAPTER, "parse", "--plan", plan_path, "--runner",
            runner_report("runner-timeout.json", ok=False, status="incomplete",
                          exit_code=124, timed_out=True, fuzz_exit_code=124,
                          error={"category": "timeout", "message": "budget",
                                 "retryable": True}),
            "--sandbox", timeout_sandbox, "--json", timeout_import, "--quiet",
        ])
        import_to = read_text(timeout_import)
        check("adapter_fuzz：超时 → TIMED_OUT，和未发现 crash 区分",
              rr_to.returncode == 124
              and (import_to.get("result") or {}).get("status") == "TIMED_OUT"
              and (import_to.get("fuzz_result") or {}).get("outcome") == "incomplete",
              f"rc={rr_to.returncode}")

        fake_sandbox = os.path.join(base, "fake_sandbox.py")
        with open(fake_sandbox, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(FAKE_SANDBOX)
        mode_path = os.path.join(base, "mode.txt")

        def run_fake(mode: str, name: str):
            with open(mode_path, "w", encoding="utf-8") as fh:
                fh.write(mode)
            out = os.path.join(base, name)
            path = os.path.join(out, "import.json")
            rr = run([
                ADAPTER, "run", "--plan", plan_path, "--out", out,
                "--sandbox-script", fake_sandbox, "--json", path, "--quiet",
            ])
            return rr, read_text(path)

        rr_host, host_doc = run_fake("host-fallback", "out-host")
        check("adapter_fuzz：sandbox host_fallback → BLOCKED，拒绝宿主结果",
              rr_host.returncode == 3
              and (host_doc.get("result") or {}).get("status") == "BLOCKED"
              and ((host_doc.get("result") or {}).get("failure") or {}).get("category")
              == "policy-blocked",
              f"rc={rr_host.returncode}")

        rr_img, img_doc = run_fake("image-missing", "out-image")
        check("adapter_fuzz：镜像/运行时不可用且无 runner 报告 → BLOCKED",
              rr_img.returncode == 3
              and (img_doc.get("result") or {}).get("status") == "BLOCKED"
              and (img_doc.get("fuzz_result") or {}).get("outcome") == "blocked",
              f"rc={rr_img.returncode} status={(img_doc.get('result') or {}).get('status')}")

        rr_fake_crash, fake_crash_doc = run_fake("crash", "out-crash")
        check("adapter_fuzz run：只通过假 sandbox 路径执行并读取实际 crash 文件",
              rr_fake_crash.returncode == 0
              and (fake_crash_doc.get("fuzz_result") or {}).get("outcome") == "crash"
              and (fake_crash_doc.get("counts") or {}).get("crashes") == 1,
              f"rc={rr_fake_crash.returncode}")

        rr_false, false_doc = run_fake("false-crash", "out-false")
        check("adapter_fuzz run：runner 自报 crash 无文件时导入为 failed",
              rr_false.returncode == 1
              and (false_doc.get("fuzz_result") or {}).get("outcome") == "incomplete",
              f"rc={rr_false.returncode}")

        run_fake("no-crash", "out-reuse")
        rr_gap, gap_doc = run_fake("no-runner", "out-reuse")
        check("adapter_fuzz run：复用输出目录不会读取上一次 runner 报告",
              rr_gap.returncode == 1
              and (gap_doc.get("result") or {}).get("status") == "FAILED"
              and ((gap_doc.get("result") or {}).get("failure") or {}).get("category")
              == "runner-report-missing",
              f"rc={rr_gap.returncode} "
              f"status={(gap_doc.get('result') or {}).get('status')}")

        missing_env = dict(os.environ)
        missing_env["PATH"] = ""
        runner_out = os.path.join(base, "runner-missing-out")
        rr_missing = run([
            RUNNER, "--plan", plan_path, "--out", runner_out,
        ], env=missing_env)
        missing_report = read_text(os.path.join(runner_out, "fuzz-runner.json"))
        check("fuzz_runner：缺少 afl-fuzz 写结构化 blocked 报告并退出 3",
              rr_missing.returncode == 3
              and missing_report.get("status") == "blocked"
              and (missing_report.get("error") or {}).get("category")
              == "tool-unavailable",
              f"rc={rr_missing.returncode} report={missing_report.get('status')}")

        fake_bin = os.path.join(base, "fake-bin")
        os.makedirs(fake_bin, exist_ok=True)
        fake_afl_py = os.path.join(base, "fake_afl.py")
        with open(fake_afl_py, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(
                "import os, sys\n"
                "args = sys.argv[1:]\n"
                "out = args[args.index('-o') + 1]\n"
                "path = os.path.join(out, 'default', 'crashes')\n"
                "os.makedirs(path, exist_ok=True)\n"
                "open(os.path.join(path, 'id_000000'), 'wb').write(b'x')\n")
        if os.name == "nt":
            fake_afl = os.path.join(fake_bin, "afl-fuzz.cmd")
            with open(fake_afl, "w", encoding="utf-8", newline="\r\n") as fh:
                fh.write('@"%s" "%s" %%*\n' % (PY, fake_afl_py))
        else:
            fake_afl = os.path.join(fake_bin, "afl-fuzz")
            with open(fake_afl, "w", encoding="utf-8", newline="\n") as fh:
                fh.write("#!%s\n" % PY)
                with open(fake_afl_py, encoding="utf-8") as src:
                    fh.write(src.read())
            os.chmod(fake_afl, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
        direct_plan = json.loads(json.dumps(plan))
        direct_plan["execution"]["seeds"] = os.path.join(base, "runner-seeds")
        direct_plan["execution"]["output"] = os.path.join(base, "runner-fuzz-out")
        direct_plan["budget"]["timeout_s"] = 2
        os.makedirs(direct_plan["execution"]["seeds"], exist_ok=True)
        with open(os.path.join(direct_plan["execution"]["seeds"], "seed"), "wb") as fh:
            fh.write(b"seed")
        direct_plan_path = os.path.join(base, "direct-plan.json")
        write_json(direct_plan_path, direct_plan)
        direct_out = os.path.join(base, "runner-direct-out")
        fake_env = dict(os.environ)
        fake_env["PATH"] = fake_bin + os.pathsep + fake_env.get("PATH", "")
        rr_direct = run([
            RUNNER, "--plan", direct_plan_path, "--out", direct_out,
        ], env=fake_env)
        direct_report = read_text(os.path.join(direct_out, "fuzz-runner.json"))
        check("fuzz_runner：容器内命令实际调用 AFL++ 并记录 crash 提示",
              rr_direct.returncode == 0
              and direct_report.get("status") == "completed"
              and direct_report.get("crash_count") == 1
              and direct_report.get("fuzz_exit_code") == 0,
              f"rc={rr_direct.returncode} report={direct_report.get('status')}")

        ws = os.path.join(base, "board")
        run([BOARD, "init", "--workspace", ws, "--run-id", run_id,
             "--firmware-sha256", fw_sha])
        boot_evidence = os.path.join(base, "boot-evidence.json")
        write_json(boot_evidence, {
            "schema": "evidence/1.1", "evidence_id": "E-FUZZ-BOOT",
            "run_id": run_id, "firmware_sha256": fw_sha, "type": "static",
            "observed_at": "2026-12-29T00:00:00Z", "status": "parsed",
            "source": {"type": "manual", "tool": "fuzz_selftest",
                       "path": target},
        })
        boot_fact = os.path.join(base, "boot-fact.json")
        write_json(boot_fact, {
            "schema": "fact/1.0", "fact_id": "F-FUZZ-SELFTEST",
            "run_id": run_id, "firmware_sha256": fw_sha,
            "type": "file", "observed_at": "2026-12-29T00:00:00Z",
            "value": {"path": target}, "evidence_refs": ["E-FUZZ-BOOT"],
            "source": {"type": "manual", "tool": "fuzz_selftest"},
        })
        run([BOARD, "add", "--workspace", ws, "--kind", "evidence",
             "--file", boot_evidence])
        run([BOARD, "add", "--workspace", ws, "--kind", "fact",
             "--file", boot_fact])
        intent_path = os.path.join(base, "intent.json")
        write_json(intent_path, {
            "schema": "intent/1.0", "intent_id": intent_id, "run_id": run_id,
            "firmware_sha256": fw_sha, "type": "dynamic-validation",
            "status": "open", "from": ["F-FUZZ-SELFTEST"],
            "description": "验证 parser 的内存破坏 fuzz 路径",
            "dedupe_key": "fuzz-selftest", "creator": "fuzz_selftest",
            "created_at": "2026-12-29T00:00:00Z", "target": target,
        })
        rr_intent = run([BOARD, "add", "--workspace", ws, "--kind", "intent",
                         "--file", intent_path])
        check("黑板：fuzz 测试 Intent 写入成功",
              rr_intent.returncode == 0,
              f"rc={rr_intent.returncode} err={rr_intent.stderr[-300:]}")
        imp1 = run([BOARD, "import", "--workspace", ws, "--fuzz", crash_import])
        rep1 = read_text_text(imp1.stdout)
        item1 = (rep1.get("items") or {}).get("fuzz") or {}
        imp2 = run([BOARD, "import", "--workspace", ws, "--fuzz", crash_import])
        rep2 = read_text_text(imp2.stdout)
        item2 = (rep2.get("items") or {}).get("fuzz") or {}
        check("黑板：fuzz 产物按 evidence→fact→EmulationResult 回写",
              imp1.returncode == 0
              and ((item1.get("evidence") or {}).get("added") == 3)
              and ((item1.get("facts") or {}).get("added") == 3)
              and ((item1.get("result") or {}).get("status") == "SUCCESS")
              and item1.get("outcome") == "crash",
              f"rc={imp1.returncode} item={item1} err={imp1.stderr[-400:]}")
        check("黑板：重复导入 fuzz 产物全部去重",
              imp2.returncode == 0
              and ((item2.get("evidence") or {}).get("duplicates") == 3)
              and ((item2.get("facts") or {}).get("duplicates") == 3)
              and ((item2.get("result") or {}).get("duplicate") is True),
              f"rc={imp2.returncode} item={item2}")
        check("黑板：fuzz 结果绑定 Intent/固件且 verify 通过",
              run([BOARD, "verify", "--workspace", ws]).returncode == 0)
        blocked_board = run([
            BOARD, "import", "--workspace", ws, "--fuzz", blocked_import,
        ])
        blocked_board_doc = read_text_text(blocked_board.stdout)
        blocked_board_item = (
            (blocked_board_doc.get("items") or {}).get("fuzz") or {})
        check("黑板：BLOCKED fuzz 结果也能带证据回写 EmulationResult",
              blocked_board.returncode == 0
              and ((blocked_board_item.get("result") or {}).get("status")
                   == "BLOCKED")
              and blocked_board_item.get("outcome") == "blocked"
              and run([BOARD, "verify", "--workspace", ws]).returncode == 0,
              f"rc={blocked_board.returncode} item={blocked_board_item} "
              f"err={blocked_board.stderr[-400:]}")

        ws_no_intent = os.path.join(base, "board-no-intent")
        run([BOARD, "init", "--workspace", ws_no_intent, "--run-id", run_id,
             "--firmware-sha256", fw_sha])
        rr_mi = run([BOARD, "import", "--workspace", ws_no_intent,
                     "--fuzz", crash_import])
        check("黑板：Intent 缺失拒绝 fuzz 回写（FUZZ_INTENT_MISSING）",
              rr_mi.returncode == 1 and "FUZZ_INTENT_MISSING" in rr_mi.stderr,
              f"rc={rr_mi.returncode}")

        ws_bad_run = os.path.join(base, "board-bad-run")
        run([BOARD, "init", "--workspace", ws_bad_run, "--run-id", "RUN-OTHER",
             "--firmware-sha256", fw_sha])
        rr_mr = run([BOARD, "import", "--workspace", ws_bad_run,
                     "--fuzz", crash_import])
        check("黑板：fuzz run_id 不一致拒绝导入（RUN_MISMATCH）",
              rr_mr.returncode == 1 and "RUN_MISMATCH" in rr_mr.stderr,
              f"rc={rr_mr.returncode}")

        bad_host = read_json(crash_import)
        bad_host["execution"]["host_fallback"] = True
        bad_host_path = os.path.join(base, "import-host.json")
        write_json(bad_host_path, bad_host)
        rr_bh = run([CONTRACTS, "--kind", "fuzz-import",
                     "--file", bad_host_path])
        check("contracts.py：fuzz-import 禁止 host_fallback=true",
              rr_bh.returncode == 1 and "宿主机" in rr_bh.stdout,
              f"rc={rr_bh.returncode}")

        bad_crash = read_json(crash_import)["fuzz_result"]
        bad_crash["crashes"] = []
        bad_crash_path = os.path.join(base, "fuzz-result-bad.json")
        write_json(bad_crash_path, bad_crash)
        rr_bc = run([CONTRACTS, "--kind", "fuzz-result",
                     "--file", bad_crash_path])
        check("contracts.py：outcome=crash 无 crash 文件 → 契约拒绝",
              rr_bc.returncode == 1 and "crash" in rr_bc.stdout,
              f"rc={rr_bc.returncode}")

    print("\n[fuzz_selftest] PASS=%d FAIL=%d" % (PASS, FAIL))
    if FAIL:
        print("FAILED: " + ", ".join(FAILURES))
        return 1
    return 0


def read_text_text(text: str):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return {}


if __name__ == "__main__":
    raise SystemExit(main())
