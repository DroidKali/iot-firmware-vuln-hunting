#!/usr/bin/env python3
"""真实固件基准端到端夹具测试：ingest -> 标签复核 -> admission -> manifest -> split guard。

只使用临时目录和本地合成夹具，不下载、不联网、不解包、不执行固件。
验证的是工具链契约和状态机，不代表真实固件检出率。
"""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PY = sys.executable
FAILS = []
PASS = 0


def run(script, args, expect=None, cwd=None):
    cmd = [PY, str(HERE / script)] + [str(item) for item in args]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=cwd,
    )
    if expect is not None and proc.returncode != expect:
        print("命令失败: " + " ".join(cmd))
        print("rc=" + str(proc.returncode))
        print(proc.stdout[-2000:])
        print(proc.stderr[-2000:])
    return proc


def check(name, ok, detail=""):
    global PASS
    if ok:
        PASS += 1
        print("PASS  " + name)
    else:
        FAILS.append(name)
        print("FAIL  " + name + (" :: " + str(detail) if detail else ""))


def write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + chr(10), encoding="utf-8")


def make_repo(base, sid, arch, vendor, family, partition, kind, label):
    repo = base / ("repo-" + sid)
    (repo / "firmware").mkdir(parents=True)
    (repo / "rootfs" / "etc").mkdir(parents=True)
    (repo / "rootfs" / "usr" / "sbin").mkdir(parents=True)
    (repo / "firmware" / "fw.bin").write_text("FW-" + sid, encoding="utf-8")
    (repo / "rootfs" / "etc" / "banner").write_text("hello " + sid, encoding="utf-8")
    (repo / "rootfs" / "usr" / "sbin" / "httpd").write_text("#!/bin/sh" + chr(10) + "echo " + sid, encoding="utf-8")
    candidates = {
        "schema": "bench-source-candidates/1.0",
        "adapter": "pipeline-fixture",
        "adapter_version": "1.0",
        "source": {"repo_url": "https://example.com/" + sid, "commit": "a" * 40},
        "candidates": [{
            "candidate_id": "C-" + sid,
            "source_path": "cases/" + sid,
            "title": "pipeline fixture",
            "firmware_present": True,
            "materials": [
                {"path": "firmware/fw.bin", "kind": "firmware"},
                {"path": "rootfs", "kind": "rootfs"},
            ],
        }],
    }
    write_json(base / ("candidates-" + sid + ".json"), candidates)
    labels = []
    if label:
        labels.append({
            "id": "L-" + sid + "-1",
            "category": "command-injection",
            "file": "rootfs/usr/sbin/httpd",
            "line": 2,
            "symbol": "httpd",
            "cwe": "CWE-78",
            "severity": "high",
            "evidence": "echo " + sid,
            "review": "candidate",
            "labeler": "alice-" + sid,
            "basis": "manual review of extracted httpd script",
            "cwe_basis": "CWE-78 command injection",
            "evidence_ref": "rootfs/usr/sbin/httpd",
        })
    metadata = {
        "id": sid,
        "vendor": vendor,
        "model": "Model-" + sid,
        "hardware": "rev-a",
        "firmware_version": "1.0.0",
        "filesystem": "squashfs",
        "arch": arch,
        "endianness": "little",
        "kind": kind,
        "partition": partition,
        "family": family,
        "license": "CC-BY-4.0",
        "authorization": "written permission from vendor",
        "usage_restrictions": "internal evaluation only",
        "acquired_at": "2026-01-02",
        "source_url": "https://example.com/" + sid,
        "source_commit": "a" * 40,
        "distribution": {"allowed": True, "terms": "internal evaluation only"},
        "unpack": {
            "method": "binwalk-ng",
            "tool": "binwalk-ng",
            "tool_version": "4.0.0",
            "result": "success",
            "rootfs": "rootfs",
            "key_files": ["rootfs/etc/banner", "rootfs/usr/sbin/httpd"],
        },
        "labels": labels,
    }
    if kind in ("safe", "hard-negative"):
        metadata["negative_evidence"] = "Reviewed all CGI handlers and shell scripts; no user-controlled execution sink."
        metadata["negative_evidence_reviewer"] = "carol-" + sid
        metadata["negative_evidence_reviewed_at"] = "2026-01-03"
    write_json(base / ("metadata-" + sid + ".json"), metadata)
    return repo, base / ("candidates-" + sid + ".json"), base / ("metadata-" + sid + ".json")


def main():
    base = Path(tempfile.mkdtemp(prefix="bench-pipeline-"))
    try:
        spec = [
            ("RF-9101", "mips", "Acme", "acme-9100", "real-dev", "vuln", True),
            ("RF-9102", "arm", "Beta", "beta-9200", "real-holdout", "vuln", True),
            ("RF-9103", "mips", "Gamma", "gamma-9300", "real-negative", "safe", False),
            ("RF-9104", "mips", "Delta", "delta-9400", "real-negative", "hard-negative", False),
        ]
        samples_dir = base / "samples"
        for sid, arch, vendor, family, partition, kind, label in spec:
            repo, candidates, metadata = make_repo(base, sid, arch, vendor, family, partition, kind, label)
            sample_dir = samples_dir / sid
            proc = run("bench_firmware_ingest.py", [
                "--candidates", candidates, "--candidate-id", "C-" + sid,
                "--material-root", repo, "--sample-dir", sample_dir,
                "--metadata", metadata, "--copy-materials",
            ], expect=0)
            check("ingest " + sid + " rc=0", proc.returncode == 0, proc.stderr[-300:])
            sample = json.loads((sample_dir / "sample.json").read_text(encoding="utf-8"))
            check("ingest " + sid + " 标签路径已映射到 files[]",
                  all(label_row.get("file") in {f.get("path") for f in sample.get("files", [])}
                      for label_row in sample.get("labels", [])),
                  str([row.get("file") for row in sample.get("labels", [])]))
            if label:
                labels_path = sample_dir / "labels" / "labels.json"
                proc = run("bench_label_review.py", ["propose", "--labels", labels_path,
                                                     "--out", labels_path, "--labeler", "alice-" + sid], expect=0)
                check("label propose " + sid + " rc=0", proc.returncode == 0, proc.stderr[-300:])
                proc = run("bench_label_review.py", ["review", "--labels", labels_path,
                                                     "--out", labels_path, "--reviewer", "bob-" + sid,
                                                     "--label-id", "L-" + sid + "-1", "--decision", "approved",
                                                     "--note", "independent review", "--at", "2026-01-03"], expect=0)
                check("label review " + sid + " rc=0", proc.returncode == 0, proc.stderr[-300:])
                proc = run("bench_label_review.py", ["validate", "--labels", labels_path,
                                                     "--artifact-root", sample_dir, "--json"], expect=0)
                check("label validate " + sid + " rc=0", proc.returncode == 0, proc.stdout[-500:])
            admission_path = sample_dir / "admission.json"
            proc = run("bench_admission.py", ["evaluate", "--sample-dir", sample_dir,
                                              "--out", admission_path, "--reviewer", "reviewer-" + sid], expect=0)
            admission = json.loads(admission_path.read_text(encoding="utf-8")) if admission_path.is_file() else {}
            check("admission " + sid + " admitted",
                  proc.returncode == 0 and admission.get("status") == "admitted",
                  str(admission.get("status")) + " " + str(admission.get("blocking_codes")))
        curation = base / "curation.json"
        write_json(curation, {"custodian": "bench-team", "review_process": "independent reviewer checks label evidence", "reviewed_at": "2026-01-03"})
        manifest_path = base / "manifest.json"
        proc = run("bench_real_manifest.py", ["build", "--samples-dir", samples_dir,
                                              "--out", manifest_path, "--dataset-name", "pipeline-fixture",
                                              "--dataset-version", "1.0", "--created", "2026-01-03",
                                              "--license", "CC-BY-4.0", "--curation", curation, "--json"], expect=0)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
        check("manifest build READY（不需要 --allow-incomplete）", proc.returncode == 0, proc.stdout[-800:])
        check("manifest 三个真实分区齐全",
              set((manifest.get("splits") or {}).keys()) == {"real-dev", "real-holdout", "real-negative"},
              str(manifest.get("splits")))
        samples = manifest.get("samples") or []
        check("manifest 样本数=4 且路径带 samples/ 前缀",
              len(samples) == 4 and all(str(s.get("path", "")).startswith("samples/") for s in samples),
              str([s.get("path") for s in samples]))
        reviewed = [row for s in samples for row in s.get("labels", []) if row.get("review") == "reviewed"]
        check("manifest 保留复核后的标签状态", len(reviewed) == 2, str(len(reviewed)))
        proc = run("bench_split_guard.py", ["audit", "--manifest", manifest_path,
                                            "--out", base / "split-audit.json", "--json"], expect=0)
        check("split guard 无泄漏（pass/warn 均可，rc=0）", proc.returncode == 0, proc.stdout[-500:])
        proc = run("bench_eval.py", ["validate", "--manifest", manifest_path, "--require-real-ready"], expect=0)
        check("bench_eval --require-real-ready 接受组装的真实 manifest", proc.returncode == 0, proc.stdout[-800:])
        validation_path = base / "validation.json"
        proc = run(
            "bench_eval.py",
            ["validate", "--manifest", "manifest.json", "--require-real-ready",
             "--json", "validation.json", "--quiet"],
            expect=0,
            cwd=base,
        )
        validation = json.loads(validation_path.read_text(encoding="utf-8")) if validation_path.is_file() else {}
        check(
            "bench_eval 校验记录保留 cwd 相对路径",
            proc.returncode == 0 and validation.get("manifest") == "manifest.json",
            str(validation.get("manifest")),
        )
    finally:
        if FAILS:
            print("夹具保留: " + str(base))
        else:
            shutil.rmtree(base, ignore_errors=True)
    print("[bench_real_pipeline_selftest] 通过: " + str(PASS) + " 失败: " + str(len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
