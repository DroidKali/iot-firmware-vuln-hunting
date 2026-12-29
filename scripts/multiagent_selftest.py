#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""G-18 多 Agent 协同自检：并发领取、迟到拒绝、分片合并与覆盖汇总。"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
BOARD = os.path.join(HERE, "board_store.py")
SCHED = os.path.join(HERE, "board_scheduler.py")
MULTI = os.path.join(HERE, "board_multiagent.py")
CONTRACTS = os.path.join(HERE, "contracts.py")
TOTAL = 0
FAILS: List[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    global TOTAL
    TOTAL += 1
    print(("PASS  " if ok else "FAIL  ") + name + (f"  ({detail})" if detail else ""))
    if not ok:
        FAILS.append(name)


def run(args: List[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [PY] + args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def spawn(args: List[str]) -> subprocess.Popen:
    return subprocess.Popen(
        [PY] + args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def parse_json(text: str) -> Dict[str, Any]:
    try:
        doc = json.loads(text)
    except (TypeError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def write_json(path: str, obj: Any) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    return path


def read_json(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    return doc if isinstance(doc, dict) else {}


def result_doc(intent_id: str, worker: str, attempt: int, lease_id: str,
               run_id: str, firmware_sha256: str, suffix: str) -> Dict[str, Any]:
    evidence_id = f"E-MA-{suffix}"
    fact_id = f"F-MA-{suffix}"
    return {
        "schema": "scheduler-result/1.1",
        "intent_id": intent_id,
        "run_id": run_id,
        "firmware_sha256": firmware_sha256,
        "status": "SUCCESS",
        "worker": worker,
        "attempt": attempt,
        "lease_id": lease_id,
        "finished_at": "2026-12-29T00:00:10Z",
        "evidence": [{
            "schema": "evidence/1.1",
            "evidence_id": evidence_id,
            "run_id": run_id,
            "firmware_sha256": firmware_sha256,
            "type": "dynamic",
            "observed_at": "2026-12-29T00:00:05Z",
            "status": "parsed",
            "source": {"type": "dynamic", "tool": "multiagent-selftest"},
            "event": {"type": "execve", "trigger": True},
        }],
        "facts": [{
            "schema": "fact/1.0",
            "fact_id": fact_id,
            "run_id": run_id,
            "firmware_sha256": firmware_sha256,
            "type": "syscall",
            "value": {"name": "execve", "suffix": suffix},
            "evidence_refs": [evidence_id],
            "source": {"type": "dynamic", "tool": "multiagent-selftest"},
            "observed_at": "2026-12-29T00:00:05Z",
        }],
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="fw_multiagent_") as base:
        run_id = "RUN-MA-1"
        firmware_sha256 = "c" * 64
        workspace = os.path.join(base, "board")
        init = run([
            BOARD, "init", "--workspace", workspace,
            "--run-id", run_id, "--firmware-sha256", firmware_sha256,
        ])
        check("多 Agent：初始化黑板", init.returncode == 0, init.stdout[-120:])

        evidence = write_json(os.path.join(base, "seed-evidence.json"), {
            "schema": "evidence/1.1",
            "evidence_id": "E-MA-SEED",
            "run_id": run_id,
            "firmware_sha256": firmware_sha256,
            "type": "static",
            "observed_at": "2026-12-29T00:00:00Z",
            "status": "parsed",
            "source": {
                "type": "static",
                "tool": "multiagent-selftest",
                "path": "etc/init.d/rcS",
            },
        })
        check("多 Agent：写入种子证据",
              run([BOARD, "add", "--workspace", workspace,
                   "--kind", "evidence", "--file", evidence]).returncode == 0)

        for index, (name, port) in enumerate(
                (("httpd", 80), ("telnetd", 23), ("dnsmasq", 53)), 1):
            fact = write_json(os.path.join(base, f"fact-{index}.json"), {
                "schema": "fact/1.0",
                "fact_id": f"F-MA-SVC-{index}",
                "run_id": run_id,
                "firmware_sha256": firmware_sha256,
                "type": "service",
                "value": {"name": name, "port": port},
                "evidence_refs": ["E-MA-SEED"],
                "source": {"type": "static", "tool": "multiagent-selftest"},
                "observed_at": "2026-12-29T00:00:00Z",
            })
            check(f"多 Agent：写入服务 Fact {name}",
                  run([BOARD, "add", "--workspace", workspace,
                       "--kind", "fact", "--file", fact]).returncode == 0)

        rules = write_json(os.path.join(base, "rules.json"), {
            "schema": "scheduler-rules/1.0",
            "version": "g18",
            "rules": [{
                "id": "R-MA-SERVICE",
                "version": "1",
                "when": {"fact_type": "service",
                         "value_present": ["port"]},
                "intent": {
                    "type": "dynamic-validation",
                    "description": "验证服务 {value.name}:{value.port}",
                    "target": "{value.name}",
                    "priority": 50,
                    "params": {"port": "{value.port}"},
                    "timeout_seconds": 120,
                    "max_retries": 0,
                },
            }],
        })
        plan = run([SCHED, "plan", "--workspace", workspace,
                    "--rules", rules, "--write"])
        plan_doc = parse_json(plan.stdout)
        created = plan_doc.get("created") or []
        by_target = {row.get("target"): row for row in created}
        check("多 Agent：三个 Fact 生成三个独立 Intent",
              plan.returncode == 0 and len(created) == 3
              and set(by_target) == {"httpd", "telnetd", "dnsmasq"},
              f"created={len(created)}")

        state_before = read_json(os.path.join(workspace, "audit-board.json"))
        dispatch_path = os.path.join(base, "dispatch.json")
        dispatched = run([
            MULTI, "dispatch", "--workspace", workspace,
            "--worker", "agent-a", "--worker", "agent-b",
            "--out", dispatch_path,
        ])
        dispatch_doc = parse_json(dispatched.stdout)
        assignments = dispatch_doc.get("assignments") or []
        flattened = [
            (row.get("worker"), intent.get("intent_id"))
            for row in assignments for intent in row.get("intents") or []
        ]
        state_after = read_json(os.path.join(workspace, "audit-board.json"))
        check("多 Agent：dispatch 只给建议分配、不授予租约",
              dispatched.returncode == 0
              and dispatch_doc.get("advisory") is True
              and dispatch_doc.get("claim_required") is True
              and len(flattened) == 3
              and state_after.get("revision") == state_before.get("revision"),
              f"rc={dispatched.returncode} assigned={len(flattened)}")
        dispatch_contract = run([
            CONTRACTS, "--kind", "multiagent-dispatch",
            "--file", dispatch_path,
        ])
        check("contracts.py：multiagent-dispatch 通过契约校验",
              dispatch_contract.returncode == 0,
              dispatch_contract.stdout.strip()[:160])
        bad_dispatch = read_json(dispatch_path)
        bad_dispatch["advisory"] = False
        bad_dispatch_path = write_json(
            os.path.join(base, "dispatch-bad.json"), bad_dispatch)
        bad_dispatch_contract = run([
            CONTRACTS, "--kind", "multiagent-dispatch",
            "--file", bad_dispatch_path,
        ])
        check("contracts.py：dispatch advisory=false 被拒绝",
              bad_dispatch_contract.returncode == 1
              and "advisory" in bad_dispatch_contract.stdout,
              bad_dispatch_contract.stdout.strip()[:160])

        by_worker: Dict[str, List[str]] = {}
        for worker, intent_id in flattened:
            by_worker.setdefault(str(worker), []).append(str(intent_id))
        check("多 Agent：两个 worker 都获得可并行任务",
              set(by_worker) == {"agent-a", "agent-b"}
              and all(by_worker.values()))

        first_a = by_worker["agent-a"][0]
        first_b = by_worker["agent-b"][0]
        remaining = [
            row["intent_id"] for row in created
            if row["intent_id"] not in (first_a, first_b)
        ]
        check("多 Agent：第三个 Intent 用于同任务竞争", len(remaining) == 1)
        contended = remaining[0]

        proc_a = spawn([
            SCHED, "claim", "--workspace", workspace,
            "--intent", first_a, "--worker", "agent-a",
            "--lease-seconds", "900",
        ])
        proc_b = spawn([
            SCHED, "claim", "--workspace", workspace,
            "--intent", first_b, "--worker", "agent-b",
            "--lease-seconds", "900",
        ])
        out_a, _err_a = proc_a.communicate()
        out_b, _err_b = proc_b.communicate()
        claim_a = parse_json(out_a)
        claim_b = parse_json(out_b)
        check("多 Agent：不同 Intent 可并发 claim 成功",
              proc_a.returncode == 0 and proc_b.returncode == 0
              and claim_a.get("attempts") == 1
              and claim_b.get("attempts") == 1
              and (claim_a.get("lease") or {}).get("lease_id")
              != (claim_b.get("lease") or {}).get("lease_id"),
              f"rc={proc_a.returncode},{proc_b.returncode}")

        race_a = spawn([
            SCHED, "claim", "--workspace", workspace,
            "--intent", contended, "--worker", "agent-a",
            "--lease-seconds", "1",
        ])
        race_b = spawn([
            SCHED, "claim", "--workspace", workspace,
            "--intent", contended, "--worker", "agent-b",
            "--lease-seconds", "1",
        ])
        out_ra, _err_ra = race_a.communicate()
        out_rb, _err_rb = race_b.communicate()
        race_docs = [(race_a.returncode, parse_json(out_ra)),
                     (race_b.returncode, parse_json(out_rb))]
        winners = [doc for rc, doc in race_docs if rc == 0]
        losers = [doc for rc, doc in race_docs if rc != 0]
        check("多 Agent：同一 Intent 并发 claim 只有一个成功",
              len(winners) == 1 and len(losers) == 1
              and losers[0].get("code") in
              {"INTENT_NOT_OPEN", "INTENT_STATE_MISMATCH"},
              f"codes={[doc.get('code') for _rc, doc in race_docs]}")
        winner = winners[0]
        winner_name = str(winner.get("worker"))
        loser_name = "agent-b" if winner_name == "agent-a" else "agent-a"
        lease1 = str((winner.get("lease") or {}).get("lease_id"))

        time.sleep(1.3)
        reclaimed = run([SCHED, "reclaim", "--workspace", workspace])
        reclaimed_doc = parse_json(reclaimed.stdout)
        check("多 Agent：过期租约可回收且保留 attempts",
              reclaimed.returncode == 0
              and any(row.get("intent_id") == contended
                      for row in reclaimed_doc.get("reclaimed") or []))

        reclaim_claim = run([
            SCHED, "claim", "--workspace", workspace,
            "--intent", contended, "--worker", winner_name,
            "--lease-seconds", "900",
        ])
        reclaim_doc = parse_json(reclaim_claim.stdout)
        lease2 = str((reclaim_doc.get("lease") or {}).get("lease_id"))
        check("多 Agent：回收后重新 claim 生成新一代 lease/fence",
              reclaim_claim.returncode == 0
              and reclaim_doc.get("attempts") == 2
              and lease2 and lease2 != lease1
              and (reclaim_doc.get("lease") or {}).get("fence") == 2,
              f"attempts={reclaim_doc.get('attempts')}")

        stale_before = read_json(os.path.join(workspace, "audit-board.json"))
        old_result = write_json(
            os.path.join(base, "stale-old.json"),
            result_doc(contended, winner_name, 1, lease1,
                       run_id, firmware_sha256, "STALE-OLD"))
        old_done = run([
            SCHED, "complete", "--workspace", workspace,
            "--intent", contended, "--result", old_result,
        ])
        stale_mid = read_json(os.path.join(workspace, "audit-board.json"))
        check("多 Agent：上一代 attempt 的迟到结果被拒绝且零副作用",
              old_done.returncode == 1
              and parse_json(old_done.stdout).get("code") == "ATTEMPT_MISMATCH"
              and stale_mid.get("revision") == stale_before.get("revision")
              and not any(row.get("evidence_id") == "E-MA-STALE-OLD"
                          for row in stale_mid.get("evidence") or []))

        wrong_token = write_json(
            os.path.join(base, "stale-token.json"),
            result_doc(contended, winner_name, 2, lease1,
                       run_id, firmware_sha256, "STALE-TOKEN"))
        token_done = run([
            SCHED, "complete", "--workspace", workspace,
            "--intent", contended, "--result", wrong_token,
        ])
        stale_after = read_json(os.path.join(workspace, "audit-board.json"))
        check("多 Agent：当前 attempt 配旧 lease_id → STALE_LEASE",
              token_done.returncode == 1
              and parse_json(token_done.stdout).get("code") == "STALE_LEASE"
              and stale_after.get("revision") == stale_mid.get("revision")
              and not any(row.get("evidence_id") == "E-MA-STALE-TOKEN"
                          for row in stale_after.get("evidence") or []))

        current_token = write_json(
            os.path.join(base, "current-token.json"),
            result_doc(contended, winner_name, 2, lease2,
                       run_id, firmware_sha256, "CURRENT"))
        current_done = run([
            SCHED, "complete", "--workspace", workspace,
            "--intent", contended, "--result", current_token,
        ])
        current_state = read_json(os.path.join(workspace, "audit-board.json"))
        current_row = next(
            row for row in current_state.get("intents") or []
            if row.get("intent_id") == contended)
        check("多 Agent：当前租约结果可原子回写",
              current_done.returncode == 0
              and current_row.get("status") == "done"
              and "E-MA-CURRENT" in (current_row.get("result_refs") or []),
              f"status={current_row.get('status')}")

        in_progress_coverage = run([
            MULTI, "coverage", "--workspace", workspace,
        ])
        in_progress_doc = parse_json(in_progress_coverage.stdout)
        check("多 Agent：覆盖汇总区分完成与未完成任务",
              in_progress_coverage.returncode == 0
              and (in_progress_doc.get("tasks") or {}).get("total") == 3
              and (in_progress_doc.get("tasks") or {}).get("by_status", {})
              .get("done") == 1
              and (in_progress_doc.get("tasks") or {}).get("by_status", {})
              .get("claimed") == 2
              and in_progress_doc.get("status") == "incomplete",
              f"status={in_progress_doc.get('status')}")

        for intent_id, worker, lease_id, suffix, claim_doc in (
                (first_a, "agent-a",
                 str((claim_a.get("lease") or {}).get("lease_id")),
                 "A", claim_a),
                (first_b, "agent-b",
                 str((claim_b.get("lease") or {}).get("lease_id")),
                 "B", claim_b),
        ):
            result = write_json(
                os.path.join(base, f"result-{suffix}.json"),
                result_doc(intent_id, worker, int(claim_doc.get("attempts")),
                           lease_id, run_id, firmware_sha256, suffix))
            done = run([
                SCHED, "complete", "--workspace", workspace,
                "--intent", intent_id, "--result", result,
            ])
            check(f"多 Agent：worker {worker} 回写结果成功",
                  done.returncode == 0,
                  f"rc={done.returncode} out={done.stdout[-120:]}")

        verify = run([BOARD, "verify", "--workspace", workspace])
        check("多 Agent：并发工作区事件链与快照一致",
              verify.returncode == 0, verify.stdout.strip()[:160])

        tiering = write_json(os.path.join(base, "tiering.json"), {
            "shards": [
                {"id": "S01",
                 "file_list": ["usr/sbin/httpd", "usr/lib/libnvram.so"]},
                {"id": "S02", "file_list": ["bin/busybox"]},
            ],
        })
        shards_dir = os.path.join(base, "shards")
        os.makedirs(shards_dir, exist_ok=True)
        with open(os.path.join(shards_dir,
                               "20-findings-candidates.S01.jsonl"),
                  "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps({
                "id": "C-001", "file": "usr/sbin/httpd", "offset": 256,
                "sink": "system", "status": "hypothesis",
                "confidence": "low", "evidence": [],
            }) + "\n")
            fh.write(json.dumps({
                "id": "C-002", "file": "usr/lib/libnvram.so",
                "function": "nvram_get", "sink": "strcpy",
                "status": "pending_static_analysis",
                "confidence": "candidate", "evidence": [],
            }) + "\n")
        write_json(
            os.path.join(shards_dir, "20-findings-candidates.S02.json"),
            {
                "schema": "candidates/1.0",
                "candidates": [
                    {"id": "C-003", "file": "usr/sbin/httpd",
                     "offset": 256, "sink": "system",
                     "status": "validated", "confidence": "high",
                     "evidence": ["E-MA-CURRENT"], "dupes": ["C-PRE"]},
                    {"id": "C-004", "file": "bin/busybox", "line": 42,
                     "sink": "sprintf", "status": "hypothesis",
                     "confidence": "medium", "evidence": []},
                ],
            },
        )
        merged_out = os.path.join(base, "merged.json")
        merge_report = os.path.join(base, "merge-report.json")
        merged = run([
            MULTI, "merge", "--tiering", tiering,
            "--shards-dir", shards_dir,
            "--out", merged_out, "--report", merge_report,
        ])
        merged_report_doc = parse_json(merged.stdout)
        merged_doc = read_json(merged_out) if os.path.isfile(merged_out) else {}
        merged_rows = merged_doc.get("candidates") or []
        merged_by_id = {row.get("id"): row for row in merged_rows}
        check("多 Agent：分片合并按位置保留高置信度并记录 dupes",
              merged.returncode == 0
              and len(merged_rows) == 3
              and "C-001" not in merged_by_id
              and merged_by_id.get("C-003", {}).get("dupes")
              == ["C-001", "C-PRE"]
              and any(row.get("winner_id") == "C-003"
                      and row.get("loser_id") == "C-001"
                      and row.get("resolution") == "higher-confidence"
                      for row in merged_report_doc.get("conflicts") or []),
              f"rc={merged.returncode} rows={len(merged_rows)}")
        merge_contract = run([
            CONTRACTS, "--kind", "multiagent-merge",
            "--file", merge_report,
        ])
        check("contracts.py：multiagent-merge 通过契约校验",
              merge_contract.returncode == 0,
              merge_contract.stdout.strip()[:160])
        bad_merge = read_json(merge_report)
        bad_merge.pop("output", None)
        bad_merge_path = write_json(
            os.path.join(base, "merge-bad.json"), bad_merge)
        bad_merge_contract = run([
            CONTRACTS, "--kind", "multiagent-merge",
            "--file", bad_merge_path,
        ])
        check("contracts.py：成功 merge 缺 output 被拒绝",
              bad_merge_contract.returncode == 1
              and "output" in bad_merge_contract.stdout,
              bad_merge_contract.stdout.strip()[:160])

        merged_out2 = os.path.join(base, "merged-2.json")
        merged2 = run([
            MULTI, "merge", "--tiering", tiering,
            "--shards-dir", shards_dir, "--out", merged_out2,
        ])
        same_bytes = os.path.isfile(merged_out) and os.path.isfile(merged_out2)
        if same_bytes:
            with open(merged_out, "rb") as left, open(merged_out2, "rb") as right:
                same_bytes = left.read() == right.read()
        check("多 Agent：相同分片输入产生字节稳定的合并候选",
              merged2.returncode == 0 and same_bytes)

        coverage_out = os.path.join(base, "coverage.json")
        final_coverage = run([
            MULTI, "coverage", "--workspace", workspace,
            "--merge-report", merge_report, "--out", coverage_out,
        ])
        final_doc = parse_json(final_coverage.stdout)
        check("多 Agent：覆盖汇总合并任务与分片完成度",
              final_coverage.returncode == 0
              and final_doc.get("status") == "complete"
              and (final_doc.get("shards") or {}).get("complete_shards") == 2
              and (final_doc.get("tasks") or {}).get("by_status", {})
              .get("done") == 3)
        coverage_contract = run([
            CONTRACTS, "--kind", "multiagent-coverage",
            "--file", coverage_out,
        ])
        check("contracts.py：multiagent-coverage 通过契约校验",
              coverage_contract.returncode == 0,
              coverage_contract.stdout.strip()[:160])

        incomplete_tiering = write_json(
            os.path.join(base, "tiering-incomplete.json"),
            {"shards": [
                {"id": "S01", "file_list": ["usr/sbin/httpd"]},
                {"id": "S02", "file_list": ["bin/busybox"]},
                {"id": "S03", "file_list": ["usr/sbin/upnpd"]},
            ]})
        incomplete_out = os.path.join(base, "merged-incomplete.json")
        incomplete_report = os.path.join(base, "incomplete-report.json")
        incomplete = run([
            MULTI, "merge", "--tiering", incomplete_tiering,
            "--shards-dir", shards_dir,
            "--out", incomplete_out, "--report", incomplete_report,
        ])
        incomplete_doc = parse_json(incomplete.stdout)
        report_doc = read_json(incomplete_report) if os.path.isfile(incomplete_report) else {}
        check("多 Agent：缺分片时 fail-closed，不生成合并文件",
              incomplete.returncode == 3
              and incomplete_doc.get("code") == "SHARDS_INCOMPLETE"
              and not os.path.exists(incomplete_out)
              and (report_doc.get("coverage") or {}).get("missing_shards") == 1)

        conflict_dir = os.path.join(base, "conflict-shards")
        os.makedirs(conflict_dir, exist_ok=True)
        conflict_tiering = write_json(
            os.path.join(base, "tiering-conflict.json"),
            {"shards": [{"id": "S01", "file_list": ["usr/sbin/httpd"]},
                        {"id": "S02", "file_list": ["bin/busybox"]}]})
        write_json(
            os.path.join(conflict_dir, "20-findings-candidates.S01.json"),
            {"id": "C-DUP", "file": "usr/sbin/httpd", "offset": 1,
             "sink": "system", "status": "hypothesis"})
        write_json(
            os.path.join(conflict_dir, "20-findings-candidates.S02.json"),
            {"id": "C-DUP", "file": "bin/busybox", "offset": 2,
             "sink": "strcpy", "status": "validated"})
        conflict_out = os.path.join(base, "merged-conflict.json")
        conflict = run([
            MULTI, "merge", "--tiering", conflict_tiering,
            "--shards-dir", conflict_dir, "--out", conflict_out,
        ])
        conflict_doc = parse_json(conflict.stdout)
        check("多 Agent：同一候选 ID 内容冲突时拒绝合并",
              conflict.returncode == 1
              and conflict_doc.get("code") == "CANDIDATE_ID_CONFLICT"
              and not os.path.exists(conflict_out))

    print(f"[multiagent_selftest] PASS={TOTAL - len(FAILS)} FAIL={len(FAILS)}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
