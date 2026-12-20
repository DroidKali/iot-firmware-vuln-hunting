#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bench_real_manifest_selftest.py — 组装器的独立回归测试。

覆盖：三样本 READY、staging 跳过、无准入样本拒绝、哈希不符拒绝、输出已存在、
输出落在样本目录内拒绝、allow-incomplete 写 staging、--help 退出码。

用法：python scripts/bench_real_manifest_selftest.py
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
from typing import Any, Dict, List, Tuple

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "bench_real_manifest.py"
PY = sys.executable
CASES: List[str] = []
FAILED: List[str] = []


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline=chr(10))


def run(args: List[str], cwd: Path) -> Tuple[int, str, str]:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run(
        [PY, str(SCRIPT)] + args,
        cwd=str(cwd),
        text=False,
        capture_output=True,
        env=env,
        timeout=120,
    )
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")


def make_sample(
    samples: Path,
    sid: str,
    kind: str,
    arch: str,
    partition: str,
    vendor: str,
    model: str,
    version: str,
    admitted: bool = True,
    negative: bool = False,
) -> Path:
    directory = samples / sid
    firmware = ("firmware-" + sid).encode("utf-8")
    banner = ("hello " + sid).encode("utf-8")
    write_text(directory / "firmware" / "fw.bin", firmware.decode("utf-8"))
    write_text(directory / "extracted" / "rootfs" / "etc" / "banner", banner.decode("utf-8"))
    files = [
        {"path": "firmware/fw.bin", "sha256": sha256(firmware), "size": len(firmware)},
        {"path": "extracted/rootfs/etc/banner", "sha256": sha256(banner), "size": len(banner)},
    ]
    labels: List[Dict[str, Any]] = []
    if kind != "hard-negative":
        labels.append({
            "id": "L-" + sid,
            "category": "command-injection",
            "file": "extracted/rootfs/etc/banner",
            "line": 1,
            "symbol": "hello",
            "cwe": "CWE-78",
            "severity": "high",
            "evidence": "hello",
            "review": "reviewed",
            "basis": "patch diff and trace",
            "labeler": "alice",
            "reviewer": "bob",
            "reviewed_at": "2026-01-03",
            "cwe_basis": "CWE-78 command injection",
            "evidence_ref": "evidence/E-1.txt",
        })
    sample: Dict[str, Any] = {
        "schema": "bench-sample/1.0",
        "id": sid,
        "path": "firmware/fw.bin",
        "sha256": sha256(firmware),
        "size": len(firmware),
        "files": files,
        "kind": kind,
        "arch": arch,
        "partition": partition,
        "vendor": vendor,
        "model": model,
        "hardware": "hw-" + sid,
        "firmware_version": version,
        "filesystem": "squashfs",
        "endianness": "little",
        "source": "https://example.com/" + sid,
        "license": "CC-BY-4.0",
        "acquired_at": "2026-01-02",
        "authorization": "written permission",
        "usage_restrictions": "internal evaluation only",
        "distribution": {"allowed": True, "terms": "internal evaluation only"},
        "unpack": {
            "method": "binwalk-ng",
            "tool": "binwalk-ng",
            "tool_version": "4.0.0",
            "result": "ok",
            "rootfs": "extracted/rootfs",
            "key_files": ["extracted/rootfs/etc/banner"],
        },
        "original": {"sha256": "a" * 64, "size": 1234, "filename": "fw.bin"},
    }
    if kind != "safe":
        sample["labels"] = labels
    if negative:
        sample["negative_evidence"] = "no sink reached in trace"
        sample["negative_evidence_reviewer"] = "carol"
        sample["negative_evidence_reviewed_at"] = "2026-01-04"
    write_text(directory / "sample.json", json.dumps(sample, ensure_ascii=False, indent=2))
    write_text(directory / "provenance.json", json.dumps({"schema": "bench-provenance/1.0"}, ensure_ascii=False))
    write_text(directory / "admission.json", json.dumps({
        "schema": "bench-admission/1.0",
        "status": "admitted" if admitted else "staging",
        "blocking_codes": [],
    }, ensure_ascii=False))
    write_text(directory / "inventory" / "files.json", json.dumps({"files": files}, ensure_ascii=False))
    write_text(directory / "labels" / "labels.json", json.dumps({"schema": "bench-labels/1.0", "labels": labels}, ensure_ascii=False))
    return directory


def make_curation(root: Path) -> Path:
    path = root / "curation.json"
    write_text(path, json.dumps({
        "custodian": "bench-team",
        "review_process": "two-person review",
        "reviewed_at": "2026-01-05",
    }, ensure_ascii=False))
    return path


def ready_set(root: Path) -> Path:
    samples = root / "samples"
    make_sample(samples, "RF-0001", "vuln", "mips", "real-dev", "Acme", "R1", "1.0")
    make_sample(samples, "RF-0002", "safe", "arm", "real-holdout", "Beta", "R2", "2.0", negative=True)
    make_sample(samples, "RF-0003", "hard-negative", "mips", "real-negative", "Acme", "R3", "3.0", negative=True)
    return samples


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        print("  PASS " + name)
    else:
        print("  FAIL " + name + (": " + detail if detail else ""))
        FAILED.append(name)


def base_args(samples: Path, out: Path, curation: Path) -> List[str]:
    return [
        "build", "--samples-dir", str(samples), "--out", str(out),
        "--dataset-name", "rbm-selftest", "--license", "CC-BY-4.0",
        "--curation", str(curation), "--json",
    ]


def case_valid() -> None:
    print("[1] 三样本 READY")
    with tempfile.TemporaryDirectory(prefix="rbm-selftest-") as raw:
        root = Path(raw)
        samples = ready_set(root)
        out = root / "manifest.json"
        rc, stdout, stderr = run(base_args(samples, out, make_curation(root)), HERE)
        check("rc=0", rc == 0, stderr)
        manifest = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        check("schema", manifest.get("schema") == "bench-manifest/1.0")
        check("samples=3", len(manifest.get("samples") or []) == 3)
        paths = [item.get("path") for item in manifest.get("samples") or []]
        check("path prefix", all(isinstance(item, str) and item.startswith("samples/RF-") for item in paths))
        files = [len(item.get("files") or []) for item in manifest.get("samples") or []]
        check("files include metadata", bool(files) and min(files) >= 5, repr(files))
        payload = json.loads(stdout)
        check("readiness READY", payload.get("readiness") == "READY", repr(payload))


def case_staging_skip() -> None:
    print("[2] staging 样本跳过")
    with tempfile.TemporaryDirectory(prefix="rbm-selftest-") as raw:
        root = Path(raw)
        samples = ready_set(root)
        make_sample(samples, "RF-0004", "vuln", "arm", "real-dev", "Gamma", "R4", "4.0", admitted=False)
        out = root / "manifest.json"
        rc, stdout, stderr = run(base_args(samples, out, make_curation(root)), HERE)
        check("rc=0", rc == 0, stderr)
        payload = json.loads(stdout)
        check("skipped RF-0004", payload.get("skipped") == ["RF-0004"], repr(payload.get("skipped")))
        manifest = json.loads(out.read_text(encoding="utf-8"))
        check("not in manifest", all(item.get("id") != "RF-0004" for item in manifest.get("samples") or []))


def case_no_admitted() -> None:
    print("[3] 无准入样本拒绝")
    with tempfile.TemporaryDirectory(prefix="rbm-selftest-") as raw:
        root = Path(raw)
        samples = root / "samples"
        make_sample(samples, "RF-0001", "vuln", "mips", "real-dev", "Acme", "R1", "1.0", admitted=False)
        out = root / "manifest.json"
        rc, stdout, stderr = run(base_args(samples, out, make_curation(root)), HERE)
        check("rc=3", rc == 3, stderr)
        check("NO_ADMITTED_SAMPLES", "NO_ADMITTED_SAMPLES" in stderr, stderr)
        check("no output", not out.exists())


def case_hash_mismatch() -> None:
    print("[4] 哈希不符拒绝")
    with tempfile.TemporaryDirectory(prefix="rbm-selftest-") as raw:
        root = Path(raw)
        samples = ready_set(root)
        write_text(samples / "RF-0001" / "firmware" / "fw.bin", "X" * len("firmware-RF-0001"))
        out = root / "manifest.json"
        rc, stdout, stderr = run(base_args(samples, out, make_curation(root)), HERE)
        check("rc=1", rc == 1, stderr)
        check("FILE_HASH_MISMATCH", "FILE_HASH_MISMATCH" in stderr, stderr)
        check("no output", not out.exists())


def case_output_exists() -> None:
    print("[5] 输出已存在")
    with tempfile.TemporaryDirectory(prefix="rbm-selftest-") as raw:
        root = Path(raw)
        samples = ready_set(root)
        out = root / "manifest.json"
        args = base_args(samples, out, make_curation(root))
        rc, _, _ = run(args, HERE)
        check("first rc=0", rc == 0)
        rc, stdout, stderr = run(args, HERE)
        check("second rc=3", rc == 3, stderr)
        rc, stdout, stderr = run(args + ["--force"], HERE)
        check("force rc=0", rc == 0, stderr)


def case_output_inside_samples() -> None:
    print("[6] 输出落在样本目录内拒绝")
    with tempfile.TemporaryDirectory(prefix="rbm-selftest-") as raw:
        root = Path(raw)
        samples = ready_set(root)
        out = samples / "manifest.json"
        rc, stdout, stderr = run(base_args(samples, out, make_curation(root)), HERE)
        check("rc=2", rc == 2, stderr)
        check("no output", not out.exists())


def case_allow_incomplete() -> None:
    print("[7] allow-incomplete 写 staging")
    with tempfile.TemporaryDirectory(prefix="rbm-selftest-") as raw:
        root = Path(raw)
        samples = root / "samples"
        make_sample(samples, "RF-0001", "vuln", "mips", "real-dev", "Acme", "R1", "1.0")
        out = root / "manifest.json"
        args = base_args(samples, out, make_curation(root))
        rc, stdout, stderr = run(args, HERE)
        check("default rc=3", rc == 3, stderr)
        check("no output", not out.exists())
        rc, stdout, stderr = run(args + ["--allow-incomplete"], HERE)
        check("allow rc=0", rc == 0, stderr)
        check("output exists", out.is_file())
        payload = json.loads(stdout)
        check("not READY", payload.get("readiness") != "READY", repr(payload.get("readiness")))
        check("issues nonempty", bool(payload.get("issues")))


def case_help() -> None:
    print("[8] --help")
    rc, stdout, stderr = run(["--help"], HERE)
    check("rc=0", rc == 0, stderr)
    check("usage", "usage:" in stdout)


def main() -> int:
    print("[bench_real_manifest_selftest] 开始")
    for fn in (case_valid, case_staging_skip, case_no_admitted, case_hash_mismatch,
               case_output_exists, case_output_inside_samples, case_allow_incomplete, case_help):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            print("  FAIL 异常: " + repr(exc))
            FAILED.append(fn.__name__)
    total = 8
    passed = total - len({item for item in FAILED})
    print("[bench_real_manifest_selftest] 通过: " + str(max(passed, 0)) + "   失败: " + str(len(FAILED)))
    return 0 if not FAILED else 1


if __name__ == "__main__":
    sys.exit(main())
