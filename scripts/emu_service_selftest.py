#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""服务级 QEMU 运行记录与回写契约的独立测试。

测试只使用临时合成输入与假 sandbox；不启动真实固件或 QEMU。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
EMU_SERVICE = os.path.join(HERE, "emu_service.py")
EMU_PLAN = os.path.join(HERE, "emu_plan.py")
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


def run(args):
    return subprocess.run([PY] + args, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


def write_json(path: str, obj) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=2)
        fh.write("\n")


def read_json(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def read_json_text(text: str):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return {}


FAKE_SERVICE_SANDBOX = r'''import argparse, json, os, sys
ap = argparse.ArgumentParser()
ap.add_argument("--out", required=True)
ap.add_argument("--json", required=True)
ap.add_argument("--md", default="")
ap.add_argument("--image", default="")
ap.add_argument("--cmd", default="")
ap.add_argument("--timeout", default="")
a, _ = ap.parse_known_args()
here = os.path.dirname(os.path.abspath(__file__))
mode = open(os.path.join(here, "mode.txt"), encoding="utf-8").read().strip()
serial = {
    "success": """Linux version 4.14.171
/ # echo __IOT_EMU_SERVICE_START_BEGIN__
__IOT_EMU_SERVICE_START_BEGIN__
/ # /etc/init.d/nginx start
Starting nginx: OK
/ # echo __IOT_EMU_SERVICE_START_RC__=$?
__IOT_EMU_SERVICE_START_RC__=0
/ # echo __IOT_EMU_LISTEN_BEGIN__
__IOT_EMU_LISTEN_BEGIN__
/ # cat /proc/net/tcp
   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 749 1 8fd64000 100 0 0 10 0
/ # echo __IOT_EMU_LISTEN_END__
__IOT_EMU_LISTEN_END__
__IOT_EMU_PROCESS_BEGIN__
__IOT_EMU_PID__=4242 4241
>   cmd="$(tr '\\000' ' ' < /proc/$pid/cmdline 2>/dev/null || true)"
>   echo "__IOT_EMU_PROC__=$pid $cmd"
> done
__IOT_EMU_PROC__=4242 nginx: worker process
__IOT_EMU_PROC__=4241 nginx: master process /usr/sbin/nginx
__IOT_EMU_SOCKET__=4241 socket:[749]
__IOT_EMU_PROCESS_END__
__IOT_EMU_REQUEST_BEGIN__
__IOT_EMU_REQUEST_RC__=0
__IOT_EMU_RESPONSE_HEADERS_BEGIN__
/ # cat /tmp/emu-http-headers
--2026-12-29 03:02:06--  http://127.0.0.1/
Connecting to 127.0.0.1:80... connected.
  HTTP/1.1 200 OK
  Server: nginx/1.17.7
  X-Powered-By: PHP/7.2.28
Length: unspecified [text/html]
/ # echo __IOT_EMU_RESPONSE_HEADERS_END__
__IOT_EMU_RESPONSE_HEADERS_END__
__IOT_EMU_RESPONSE_BODY_BEGIN__
/ # cat /tmp/emu-http-body
service-ok
/ # echo __IOT_EMU_RESPONSE_BODY_END__
__IOT_EMU_RESPONSE_BODY_END__
__IOT_EMU_ACCESS_LOG_BEGIN__
/ # cat /tmp/nginx-access.log 2>/dev/null || true
127.0.0.1 - - [29/Dec/2026:02:57:29 +0000] "GET / HTTP/1.1" 200 10 "-" "Wget/1.20.3"
/ # echo __IOT_EMU_ACCESS_LOG_END__
__IOT_EMU_ACCESS_LOG_END__
__IOT_EMU_DONE__
""",
    "partial": """Linux version 4.14.171
__IOT_EMU_SERVICE_START_BEGIN__
__IOT_EMU_SERVICE_START_RC__=0
__IOT_EMU_LISTEN_BEGIN__
   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 749 1 8fd64000 100 0 0 10 0
__IOT_EMU_LISTEN_END__
__IOT_EMU_PROCESS_BEGIN__
__IOT_EMU_PID__=4241
__IOT_EMU_PROC__=4241 nginx: master process /usr/sbin/nginx
__IOT_EMU_SOCKET__=4241 socket:[749]
__IOT_EMU_PROCESS_END__
__IOT_EMU_REQUEST_RC__=0
__IOT_EMU_RESPONSE_HEADERS_BEGIN__
HTTP/1.1 200 OK
Server: nginx/1.17.7
__IOT_EMU_RESPONSE_HEADERS_END__
__IOT_EMU_RESPONSE_BODY_BEGIN__
service-ok
__IOT_EMU_RESPONSE_BODY_END__
__IOT_EMU_ACCESS_LOG_BEGIN__
__IOT_EMU_ACCESS_LOG_END__
__IOT_EMU_DONE__
""",
    "mismatch": """Linux version 4.14.171
__IOT_EMU_SERVICE_START_BEGIN__
__IOT_EMU_SERVICE_START_RC__=0
__IOT_EMU_LISTEN_BEGIN__
   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 749 1 8fd64000 100 0 0 10 0
__IOT_EMU_LISTEN_END__
__IOT_EMU_PROCESS_BEGIN__
__IOT_EMU_PROC__=4241 nginx: master process /usr/sbin/nginx
__IOT_EMU_SOCKET__=4241 socket:[749]
__IOT_EMU_PROCESS_END__
__IOT_EMU_REQUEST_RC__=0
__IOT_EMU_RESPONSE_HEADERS_BEGIN__
HTTP/1.1 200 OK
Server: nginx/1.17.7
__IOT_EMU_RESPONSE_HEADERS_END__
__IOT_EMU_RESPONSE_BODY_BEGIN__
service-ok
__IOT_EMU_RESPONSE_BODY_END__
__IOT_EMU_ACCESS_LOG_BEGIN__
127.0.0.1 - - [29/Dec/2026:02:57:29 +0000] "GET /other HTTP/1.1" 200 10 "-" "Wget/1.20.3"
__IOT_EMU_ACCESS_LOG_END__
__IOT_EMU_DONE__
""",
    "unowned": """Linux version 4.14.171
__IOT_EMU_SERVICE_START_BEGIN__
__IOT_EMU_SERVICE_START_RC__=0
__IOT_EMU_LISTEN_BEGIN__
   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 749 1 8fd64000 100 0 0 10 0
__IOT_EMU_LISTEN_END__
__IOT_EMU_PROCESS_BEGIN__
__IOT_EMU_PROC__=4241 nginx: master process /usr/sbin/nginx
__IOT_EMU_PROCESS_END__
__IOT_EMU_DONE__
""",
    "not-started": """Linux version 4.14.171
__IOT_EMU_SERVICE_START_BEGIN__
__IOT_EMU_SERVICE_START_RC__=1
__IOT_EMU_LISTEN_BEGIN__
__IOT_EMU_LISTEN_END__
__IOT_EMU_DONE__
""",
    "missing-marker": """Linux version 4.14.171
/ # /etc/init.d/nginx start
__IOT_EMU_DONE__
""",
    "timeout": "",
}.get(mode, "")
os.makedirs(a.out, exist_ok=True)
serial_preexisting = os.path.exists(os.path.join(a.out, "serial.log"))
with open(os.path.join(a.out, "serial.log"), "w", encoding="utf-8", newline="\n") as fh:
    fh.write(serial)
doc = {
    "schema": "sandbox-run/1.1", "tool": "sandbox_run.py", "version": "1.1",
    "mode": "sandbox", "host_fallback": False, "image": a.image,
    "command": a.cmd, "exit_code": 124 if mode == "timeout" else 0,
    "timed_out": mode == "timeout", "ok": mode != "timeout",
    "stderr_head": "", "duration_s": 2.0,
    "serial_preexisting": serial_preexisting,
    "admission": {"decision": "admitted", "policy_sha256": "a" * 64},
}
with open(a.json, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(doc, fh, ensure_ascii=False)
if a.md:
    with open(a.md, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("# fake sandbox\n")
sys.exit(0)
'''


def make_plan(base: str) -> str:
    fw = os.path.join(base, "fw")
    rootfs = os.path.join(fw, "rootfs")
    os.makedirs(os.path.join(rootfs, "bin"), exist_ok=True)
    sh = os.path.join(rootfs, "bin", "sh")
    with open(sh, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\n")
    os.chmod(sh, 0o755)
    os.makedirs(os.path.join(fw, "boot"), exist_ok=True)
    kernel = os.path.join(fw, "boot", "vmlinux")
    with open(kernel, "wb") as fh:
        fh.write(b"kernel")
    image = os.path.join(fw, "rootfs.img")
    with open(image, "wb") as fh:
        fh.truncate(1024 * 1024)
        fh.seek(1080)
        fh.write(b"\x53\xef")
    plan = os.path.join(base, "plan.json")
    rr = run([EMU_PLAN, "--rootfs", rootfs, "--firmware-root", fw,
              "--kernel", kernel, "--image-out", image, "--arch", "mips",
              "--init", "/bin/sh", "--network", "user",
              "--run-id", "RUN-SVC-001", "--intent-id", "INTENT-SVC-001",
              "--firmware-sha256", "b" * 64, "--json", plan, "--quiet"])
    if rr.returncode != 0:
        raise RuntimeError("emu_plan failed: " + rr.stderr + rr.stdout)
    return plan


def make_case(base: str) -> str:
    target = os.path.join(base, "nginx.bin")
    with open(target, "wb") as fh:
        fh.write(b"nginx")
    case = {
        "schema": "service-emulation-case/1.0",
        "firmware": {
            "vendor": "Hak5",
            "model": "WiFi Pineapple Nano",
            "version": "2.7.0",
            "source": "local authorized lab sample",
            "authorization": "owner-provided test sample",
        },
        "target": {
            "service": "nginx",
            "binary": "/usr/sbin/nginx",
            "sha256": "c" * 64,
            "init_script": "/etc/init.d/nginx",
            "start_command": "/etc/init.d/nginx start",
            "process": "nginx",
        },
        "setup_commands": ["mount -t proc proc /proc"],
        "patches": ["/etc/nginx/nginx.conf: 仅把 access_log/error_log 改到 /tmp"],
        "request": {
            "client": "/usr/bin/wget",
            "args": ["-S", "-T", "5", "-O", "/tmp/emu-http-body",
                     "http://127.0.0.1/"],
            "request_id": "REQ-SVC-001",
            "method": "GET",
            "path": "/",
            "headers_path": "/tmp/emu-http-headers",
            "body_path": "/tmp/emu-http-body",
            "body_base64": "",
        },
        "expected": {"protocol": "http", "port": 80, "status_code": 200},
        "trace": {"access_log": "/tmp/nginx-access.log"},
        "settle_seconds": 4,
        "boot_wait_seconds": 8,
        "capability": {"target": 4, "prior_verified": [1, 2]},
        "limitations": ["malta 通用内核，不是厂商 ath79 内核"],
    }
    path = os.path.join(base, "service-case.json")
    write_json(path, case)
    return path


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="emu-service-selftest-") as base:
        plan = make_plan(base)
        case = make_case(base)
        fake = os.path.join(base, "fake_sandbox.py")
        with open(fake, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(FAKE_SERVICE_SANDBOX)
        with open(os.path.join(base, "mode.txt"), "w",
                  encoding="utf-8", newline="\n") as fh:
            fh.write("success\n")
        rr_check = run([EMU_SERVICE, "--plan", plan, "--case", case, "--check",
                        "--sandbox-script",
                        os.path.join(base, "must-not-execute.py")])
        check("emu_service：--check 只校验计划与 case，不执行沙箱",
              rr_check.returncode == 0 and "[ready]" in rr_check.stdout,
              f"rc={rr_check.returncode} err={rr_check.stderr[:200]}")
        bad_case_path = os.path.join(base, "bad-case.json")
        bad_case = read_json(case)
        bad_case["request"].pop("args", None)
        write_json(bad_case_path, bad_case)
        rr_bad_case = run([EMU_SERVICE, "--plan", plan, "--case", bad_case_path,
                           "--check", "--sandbox-script",
                           os.path.join(base, "must-not-execute.py")])
        check("emu_service：--check 使用权威 Case 契约并拒绝畸形输入",
              rr_bad_case.returncode != 0
              and "request.args" in rr_bad_case.stderr,
              f"rc={rr_bad_case.returncode} err={rr_bad_case.stderr[:200]}")
        out = os.path.join(base, "out")
        record_path = os.path.join(out, "emulation-run-record.json")
        rr = run([EMU_SERVICE, "--plan", plan, "--case", case, "--out", out,
                  "--sandbox-script", fake, "--timeout", "20",
                  "--json", record_path, "--quiet"])
        check("emu_service：成功服务运行返回 0 并写出运行记录",
              rr.returncode == 0 and os.path.isfile(record_path),
              f"rc={rr.returncode} err={rr.stderr[:200]}")
        sandbox_doc = read_json(os.path.join(out, "sandbox-run.json"))
        serial_command = sandbox_doc.get("command") or ""
        check("emu_service：guest 命令逐行注入串口，避免一次性写入被截断",
              "while IFS= read -r line; do" in serial_command
              and "printf '%s\\n' \"$line\"" in serial_command
              and "sleep 0.1" in serial_command
              and "printf %s " not in serial_command,
              serial_command[:240])
        rr_reuse = run([EMU_SERVICE, "--plan", plan, "--case", case,
                        "--out", out, "--sandbox-script", fake,
                        "--timeout", "20", "--quiet"])
        check("emu_service：同一输出目录重跑不会让记录自引用失效",
              rr_reuse.returncode == 0,
              f"rc={rr_reuse.returncode} err={rr_reuse.stderr[:300]}")
        reuse_sandbox = read_json(os.path.join(out, "sandbox-run.json"))
        check("emu_service：重跑前清除无根容器无法覆盖的旧串口产物",
              reuse_sandbox.get("serial_preexisting") is False,
              str(reuse_sandbox.get("serial_preexisting")))
        record = read_json(record_path) if os.path.isfile(record_path) else {}
        check("emu_service：记录达到 L4，含监听、请求、响应与 Trace",
              record.get("schema") == "emulation-run-record/1.0"
              and record.get("status") == "SUCCESS"
              and record.get("capability_level") == 4
              and bool((record.get("network") or {}).get("listen"))
              and (record.get("request") or {}).get("request_id") == "REQ-SVC-001"
              and (record.get("response") or {}).get("status_code") == 200
              and bool((record.get("trace") or {}).get("sha256"))
              and bool((record.get("trace") or {}).get("sink_event_ids")),
              str(record)[:500])
        body = open(os.path.join(out, "response.body"),
                    encoding="utf-8").read()
        headers = open(os.path.join(out, "response.headers"),
                       encoding="utf-8").read()
        start_log = open(os.path.join(out, "service-start.log"),
                         encoding="utf-8").read()
        process_log = open(os.path.join(out, "process.txt"),
                           encoding="utf-8").read()
        trace_rows = [
            read_json_text(line)
            for line in open(os.path.join(out, "service-trace.jsonl"),
                             encoding="utf-8")
        ]
        trace_start = [x for x in trace_rows
                       if x.get("kind") == "service-start"]
        check("emu_service：串口回显不污染响应、PID、启动日志与 Trace",
              body == "service-ok\n"
              and headers.startswith("HTTP/1.1 200 OK\n")
              and "/ #" not in headers
              and "Length:" not in headers
              and (record.get("service_start") or {}).get("pid") == 4241
              and "> " not in process_log
              and "Starting nginx: OK" in start_log
              and "__IOT_EMU_LISTEN_BEGIN__" not in start_log
              and bool(trace_start)
              and trace_start[0].get("command")
              == "/etc/init.d/nginx start"
              and read_json(os.path.join(
                  out, "service-execution-plan.json")).get("boot_wait_s") == 8,
              f"body={body!r} "
              f"pid={(record.get('service_start') or {}).get('pid')}")
        check("emu_service：service-case 通过 service-emulation-case 契约",
              run([CONTRACTS, "--kind", "service-emulation-case",
                   "--file", case]).returncode == 0)
        check("emu_service：运行记录通过 emulation-run-record 契约",
              os.path.isfile(record_path)
              and run([CONTRACTS, "--kind", "emulation-run-record",
                       "--file", record_path]).returncode == 0)
        result_path = os.path.join(out, "emulation-result.json")
        import_path = os.path.join(out, "service-import.json")
        check("emu_service：运行记录驱动 EmulationResult / Evidence 导入包",
              os.path.isfile(result_path) and os.path.isfile(import_path)
              and run([CONTRACTS, "--kind", "emulation-result",
                       "--file", result_path]).returncode == 0
              and run([CONTRACTS, "--kind", "emulation-service-import",
                       "--file", import_path]).returncode == 0,
              f"result={os.path.isfile(result_path)} import={os.path.isfile(import_path)}")
        imported = read_json(import_path) if os.path.isfile(import_path) else {}
        result = imported.get("result") or {}
        ev_ids = {e.get("evidence_id") for e in imported.get("evidence") or []}
        check("emu_service：EmulationResult 引用由同一记录生成的 Evidence",
              result.get("status") == "SUCCESS"
              and bool(result.get("evidence_refs"))
              and set(result.get("evidence_refs") or []) <= ev_ids,
              str(result.get("evidence_refs")))
        evidence_artifacts = {
            (row.get("artifact") or {}).get("path")
            for row in imported.get("evidence") or []
        }
        check("emu_service：Evidence 引用专用启动与 Trace 产物",
              {"service-start.log", "service-trace.jsonl"}
              <= evidence_artifacts,
              str(evidence_artifacts))

        def contract_negative(name: str, mutate, code: str) -> None:
            doc = json.loads(json.dumps(record))
            mutate(doc)
            path = os.path.join(base, "bad-record-" + name + ".json")
            write_json(path, doc)
            rr_bad = run([CONTRACTS, "--kind", "emulation-run-record",
                          "--file", path])
            check("contracts.py：运行记录负例 %s → %s" % (name, code),
                  rr_bad.returncode == 1 and code in rr_bad.stdout,
                  f"rc={rr_bad.returncode} out={rr_bad.stdout[:240]}")

        contract_negative("missing-started-at",
                          lambda doc: doc.pop("started_at", None), "MISSING")
        contract_negative("string-patches",
                          lambda doc: doc["boot"].__setitem__("patches", "none"),
                          "MISSING")
        contract_negative("absolute-artifact",
                          lambda doc: doc["artifacts"][0].__setitem__(
                              "path", "/tmp/serial.log"), "BAD_VALUE")
        contract_negative("capability-l7",
                          lambda doc: doc.__setitem__("capability_level", 7),
                          "EVIDENCE_UNSUPPORTED")

        def missing_failure_reason(doc) -> None:
            doc["status"] = "FAILED"
            doc["failure_category"] = "service-not-started"
            doc["failure_reason"] = None

        contract_negative("failure-reason", missing_failure_reason, "MISSING")
        bad_import = json.loads(json.dumps(imported))
        bad_import["evidence"].append(
            json.loads(json.dumps(bad_import["evidence"][0])))
        bad_import_path = os.path.join(base, "bad-service-import.json")
        write_json(bad_import_path, bad_import)
        rr_bad_import = run([CONTRACTS, "--kind",
                             "emulation-service-import",
                             "--file", bad_import_path])
        check("contracts.py：导入包重复 evidence_id 被拒绝",
              rr_bad_import.returncode == 1
              and "DUPLICATE_ID" in rr_bad_import.stdout,
              f"rc={rr_bad_import.returncode}")

        board = os.path.join(base, "board")
        rr_init = run([BOARD, "init", "--workspace", board,
                       "--run-id", "RUN-SVC-001",
                       "--firmware-sha256", "b" * 64,
                       "--phase", "P4"])
        rr_missing_intent = run([BOARD, "import", "--workspace", board,
                                 "--emulation-record", record_path])
        check("board_store：运行记录缺少 Intent 时拒绝回写",
              rr_missing_intent.returncode != 0
              and "EMULATION_INTENT_MISSING" in
              (rr_missing_intent.stdout + rr_missing_intent.stderr),
              f"rc={rr_missing_intent.returncode}")
        bad_run_path = os.path.join(out, "bad-run.json")
        bad_run = json.loads(json.dumps(record))
        bad_run["run_id"] = "RUN-SVC-MISMATCH"
        write_json(bad_run_path, bad_run)
        rr_bad_run = run([BOARD, "import", "--workspace", board,
                          "--emulation-record", bad_run_path])
        check("board_store：运行记录 run_id 不一致时拒绝回写",
              rr_bad_run.returncode != 0
              and "RUN_MISMATCH" in (rr_bad_run.stdout + rr_bad_run.stderr),
              f"rc={rr_bad_run.returncode}")
        bad_fw_path = os.path.join(out, "bad-fw.json")
        bad_fw = json.loads(json.dumps(record))
        bad_fw["firmware"]["sha256"] = "d" * 64
        write_json(bad_fw_path, bad_fw)
        rr_bad_fw = run([BOARD, "import", "--workspace", board,
                         "--emulation-record", bad_fw_path])
        check("board_store：运行记录固件哈希不一致时拒绝回写",
              rr_bad_fw.returncode != 0
              and "FIRMWARE_MISMATCH" in
              (rr_bad_fw.stdout + rr_bad_fw.stderr),
              f"rc={rr_bad_fw.returncode}")
        seed_path = os.path.join(base, "seed-evidence.json")
        write_json(seed_path, {
            "schema": "evidence/1.1",
            "evidence_id": "E-SVC-SEED",
            "run_id": "RUN-SVC-001",
            "firmware_sha256": "b" * 64,
            "type": "manual",
            "observed_at": "2026-12-29T00:00:00Z",
            "status": "parsed",
            "source": {"type": "manual", "tool": "selftest"},
        })
        rr_seed = run([BOARD, "add", "--workspace", board,
                       "--kind", "evidence", "--file", seed_path])
        intent_path = os.path.join(base, "intent.json")
        write_json(intent_path, {
            "schema": "intent/1.1",
            "intent_id": "INTENT-SVC-001",
            "run_id": "RUN-SVC-001",
            "firmware_sha256": "b" * 64,
            "type": "emulation",
            "status": "open",
            "from": ["E-SVC-SEED"],
            "description": "验证 nginx 服务级运行",
            "dedupe_key": "svc-001",
            "creator": "selftest",
            "created_at": "2026-12-29T00:00:00Z",
            "target": "/usr/sbin/nginx",
        })
        rr_intent = run([BOARD, "add", "--workspace", board,
                         "--kind", "intent", "--file", intent_path])
        rr_import = run([BOARD, "import", "--workspace", board,
                         "--emulation-record", record_path])
        report = read_json_text(rr_import.stdout)
        item = (report.get("items") or {}).get("emulation_record") or {}
        check("board_store：--emulation-record 将运行记录回写为 Evidence/Fact/Result",
              rr_init.returncode == 0 and rr_seed.returncode == 0
              and rr_intent.returncode == 0 and rr_import.returncode == 0
              and (item.get("evidence") or {}).get("added", 0) >= 2
              and (item.get("facts") or {}).get("added", 0) >= 3
              and (item.get("result") or {}).get("emulation_id"),
              f"init={rr_init.returncode} seed={rr_seed.returncode} "
              f"intent={rr_intent.returncode} import={rr_import.returncode} "
              f"err={rr_import.stderr[:240]}")
        rr_verify = run([BOARD, "verify", "--workspace", board])
        check("board_store：服务回写后的黑板事件链可验证",
              rr_verify.returncode == 0,
              f"rc={rr_verify.returncode} out={rr_verify.stdout[:200]}")
        bad_trace_path = os.path.join(out, "bad-trace.json")
        bad_trace = json.loads(json.dumps(record))
        bad_trace["trace"]["sha256"] = "0" * 64
        write_json(bad_trace_path, bad_trace)
        rr_bad_trace = run([BOARD, "import", "--workspace", board,
                            "--emulation-record", bad_trace_path])
        check("board_store：Trace 哈希与产物不一致时拒绝回写",
              rr_bad_trace.returncode != 0
              and "TRACE_HASH_MISMATCH" in
              (rr_bad_trace.stdout + rr_bad_trace.stderr),
              f"rc={rr_bad_trace.returncode} "
              f"err={rr_bad_trace.stderr[:240]}")
        with open(os.path.join(out, "serial.log"), "a",
                  encoding="utf-8", newline="\n") as fh:
            fh.write("tampered\n")
        rr_tamper = run([BOARD, "import", "--workspace", board,
                         "--emulation-record", record_path])
        check("board_store：产物被篡改时拒绝回写（ARTIFACT_HASH_MISMATCH）",
              rr_tamper.returncode != 0
              and "ARTIFACT_HASH_MISMATCH" in (rr_tamper.stdout + rr_tamper.stderr),
              f"rc={rr_tamper.returncode} err={rr_tamper.stderr[:240]}")

        for mode, status, category, capability in (
                ("partial", "PARTIAL", "trigger-not-observed", 3),
                ("mismatch", "PARTIAL", "trigger-not-observed", 3),
                ("unowned", "PARTIAL", "listener-unattributed", 3),
                ("timeout", "TIMED_OUT", "timeout", 0),
                ("not-started", "FAILED", "service-not-started", 0),
                ("missing-marker", "FAILED", "service-not-started", 0)):
            with open(os.path.join(base, "mode.txt"), "w",
                      encoding="utf-8", newline="\n") as fh:
                fh.write(mode + "\n")
            mode_out = os.path.join(base, "out-" + mode)
            mode_record = os.path.join(
                mode_out, "emulation-run-record.json")
            rr_mode = run([EMU_SERVICE, "--plan", plan, "--case", case,
                           "--out", mode_out, "--sandbox-script", fake,
                           "--timeout", "20", "--quiet"])
            doc = (read_json(mode_record)
                   if os.path.isfile(mode_record) else {})
            check(
                "emu_service：%s 归类为 %s / %s（L%d）"
                % (mode, status, category, capability),
                rr_mode.returncode != 0
                and doc.get("status") == status
                and doc.get("failure_category") == category
                and doc.get("capability_level") == capability
                and run([CONTRACTS, "--kind", "emulation-run-record",
                         "--file", mode_record]).returncode == 0,
                f"rc={rr_mode.returncode} status={doc.get('status')} "
                f"failure={doc.get('failure_category')} "
                f"capability={doc.get('capability_level')}",
            )

    print(f"\n[emu_service_selftest] PASS={PASS} FAIL={FAIL}")
    if FAILURES:
        print("FAILED: " + "；".join(FAILURES))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
