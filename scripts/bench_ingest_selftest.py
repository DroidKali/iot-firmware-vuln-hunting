#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bench_ingest_selftest.py —— Ingest + Admission 层自测。

全部夹具都是合成夹具：自造固件字节、rootfs、inventory、metadata、标签；
不是真实固件/来源/许可/复核记录。测试只在临时目录中进行，不联网、不下载、
不执行任何候选材料（用 marker 文件断言 PoC 未被运行）。

运行：python scripts/bench_ingest_selftest.py
退出码：0 全部断言通过；1 存在失败断言。
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
INGEST = SCRIPT_DIR / "bench_firmware_ingest.py"
ADMISSION = SCRIPT_DIR / "bench_admission.py"
PYTHON = sys.executable
FIXTURE_ONLY = "SELFTEST-FIXTURE-ONLY（合成夹具，不是真实固件/来源/许可/复核记录）"
SAMPLE_COMMIT = "0123456789abcdef0123456789abcdef01234567"
FIRMWARE_NAME = "acme-cam-100-fixture.bin"

_PASS = 0
_FAIL = 0
_FAILURES: list[str] = []
_SKIPS: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    global _PASS, _FAIL
    if condition:
        _PASS += 1
        return
    _FAIL += 1
    _FAILURES.append(f"{name}: {detail}")
    print(f"FAIL {name}  {detail}")


def eq(name: str, actual: Any, expected: Any) -> None:
    check(name, actual == expected, f"期望 {expected!r} 实际 {actual!r}")


def skip(name: str, reason: str) -> None:
    _SKIPS.append(f"{name}: {reason}")
    print(f"SKIP {name}  {reason}")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_text(path: Path, data: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data, encoding="utf-8", newline="\n")


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def run_tool(script: Path, args: list[str]) -> subprocess.CompletedProcess:
    environment = dict(os.environ)
    environment["PYTHONIOENCODING"] = "utf-8"
    environment["PYTHONUTF8"] = "1"
    return subprocess.run(
        [PYTHON, str(script)] + args,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=environment,
        timeout=180,
    )


def output_of(result: subprocess.CompletedProcess) -> str:
    return (result.stdout or "") + (result.stderr or "")


def codes_of(admission: dict) -> list[str]:
    values = admission.get("blocking_codes")
    return list(values) if isinstance(values, list) else []


def gate_statuses(admission: dict) -> dict:
    result = {}
    for gate in admission.get("gates", []):
        if isinstance(gate, dict):
            result[gate.get("id", "")] = gate.get("status", "")
    return result


class Fixture:
    """共享材料仓库 + 候选清单 + metadata/labels 生成器。"""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.repo = root / "repo"
        self.marker = root / "POC_EXECUTED.marker"
        self.firmware = self.repo / "vulhub" / "case-a" / "firmware" / FIRMWARE_NAME
        self.rootfs = self.repo / "vulhub" / "case-a" / "rootfs"
        self.httpd = self.rootfs / "usr" / "sbin" / "httpd"
        self.passwd = self.rootfs / "etc" / "passwd"
        self.poc = self.repo / "vulhub" / "case-a" / "poc" / "poc.py"
        self.readme = self.repo / "vulhub" / "case-a" / "README.md"
        self.candidates = root / "candidates.json"
        self.candidates_bad_hash = root / "candidates-bad-hash.json"
        self.candidates_traversal = root / "candidates-traversal.json"
        self.candidates_absolute = root / "candidates-absolute.json"
        self.candidates_duplicate = root / "candidates-duplicate.json"
        self.candidates_junction = root / "candidates-junction.json"
        self.candidates_synthetic = root / "candidates-synthetic.json"
        self.junction = None
        self.outside = root / "outside-secret"
        self._build()

    # -- 材料 --------------------------------------------------------------
    def _build(self) -> None:
        self.firmware.parent.mkdir(parents=True, exist_ok=True)
        self.firmware.write_bytes(
            b"FAKE-FIRMWARE-FIXTURE-ONLY:acme-cam-100:0.0.1\n" * 16
        )
        httpd_text = (
            "int main(void) {\n"
            "    char buf[8];\n"
            "    strcpy(buf, getenv(\"QUERY\"));\n"
            "    return 0;\n"
            "}\n"
        )
        write_text(self.httpd, httpd_text)
        write_text(self.passwd, "root:x:0:0:selftest-fixture:/bin/sh\n")
        poc_text = (
            "# selftest fixture: 此文件仅用于断言 ingest 不会执行任何材料\n"
            "from pathlib import Path\n"
            "Path(%s).write_text('EXECUTED')\n" % json.dumps(str(self.marker))
        )
        write_text(self.poc, poc_text)
        write_text(self.readme, "# selftest fixture\n\n合成夹具仓库，不包含真实固件。\n")

        firmware_rel = self.firmware.relative_to(self.repo).as_posix()
        firmware_sha = sha256_file(self.firmware)
        firmware_size = self.firmware.stat().st_size
        materials = [
            {
                "kind": "firmware",
                "path": firmware_rel,
                "sha256": firmware_sha,
                "size": firmware_size,
            },
            {"kind": "rootfs", "path": self.rootfs.relative_to(self.repo).as_posix()},
            {"kind": "poc", "path": self.poc.relative_to(self.repo).as_posix()},
            {"kind": "documentation", "path": self.readme.relative_to(self.repo).as_posix()},
        ]
        base_candidate = {
            "candidate_id": "IVB-0123456789abcdef",
            "source_path": "vulhub/case-a",
            "title": "selftest fixture case-a",
            "materials": materials,
            "firmware_present": True,
            "reproduction_case_only": False,
            "labels": ["source:selftest", "material:firmware"],
            "notes": ["合成夹具，仅用于 selftest"],
            "metadata": {"vendor": "nested-vendor-ignored", "cve": []},
        }
        write_json(
            self.candidates,
            {
                "schema": "bench-source-candidates/1.0",
                "adapter": "selftest-adapter",
                "adapter_version": "0.0.1-fixture",
                "source": {
                    "repo_url": "https://example.invalid/selftest-repo",
                    "commit": SAMPLE_COMMIT,
                },
                "candidates": [base_candidate],
                "warnings": [],
                "errors": [],
            },
        )
        bad_hash_candidate = dict(base_candidate)
        bad_hash_candidate["materials"] = [
            dict(materials[0], sha256="0" * 64),
            materials[1],
            materials[2],
            materials[3],
        ]
        write_json(
            self.candidates_bad_hash,
            {
                "schema": "bench-source-candidates/1.0",
                "adapter": "selftest-adapter",
                "adapter_version": "0.0.1-fixture",
                "source": {
                    "repo_url": "https://example.invalid/selftest-repo",
                    "commit": SAMPLE_COMMIT,
                },
                "candidates": [bad_hash_candidate],
            },
        )
        traversal_candidate = dict(base_candidate)
        traversal_candidate["candidate_id"] = "IVB-0000000000000001"
        traversal_candidate["materials"] = [{"kind": "firmware", "path": "../escape.bin"}]
        write_json(
            self.candidates_traversal,
            {
                "schema": "bench-source-candidates/1.0",
                "adapter": "selftest-adapter",
                "candidates": [traversal_candidate],
            },
        )
        absolute_candidate = dict(base_candidate)
        absolute_candidate["candidate_id"] = "IVB-0000000000000002"
        absolute_candidate["materials"] = [
            {"kind": "firmware", "path": str(self.marker)}
        ]
        write_json(
            self.candidates_absolute,
            {
                "schema": "bench-source-candidates/1.0",
                "adapter": "selftest-adapter",
                "candidates": [absolute_candidate],
            },
        )
        duplicate_candidates = [dict(base_candidate), dict(base_candidate)]
        write_json(
            self.candidates_duplicate,
            {
                "schema": "bench-source-candidates/1.0",
                "adapter": "selftest-adapter",
                "candidates": duplicate_candidates,
            },
        )
        synthetic_candidate = dict(base_candidate)
        synthetic_candidate.update({
            "candidate_id": "IVB-0000000000000004",
            "candidate_type": "synthetic",
            "dataset_kind": "synthetic",
            "real_metrics_eligible": False,
            "labels": ["dataset:synthetic", "source:iotpwnbench"],
        })
        write_json(
            self.candidates_synthetic,
            {
                "schema": "bench-source-candidates/1.0",
                "adapter": "iotpwnbench",
                "adapter_version": "1.0",
                "dataset": {"kind": "synthetic", "real_metrics_eligible": False},
                "candidates": [synthetic_candidate],
            },
        )
        junction_candidate = {
            "candidate_id": "IVB-0000000000000003",
            "source_path": "vulhub/case-escape",
            "materials": [{"kind": "rootfs", "path": "vulhub/case-escape"}],
        }
        write_json(
            self.candidates_junction,
            {
                "schema": "bench-source-candidates/1.0",
                "adapter": "selftest-adapter",
                "candidates": [junction_candidate],
            },
        )

    # -- metadata / labels -------------------------------------------------
    def metadata(self, sample_id: str, **overrides: Any) -> dict:
        data = {
            "id": sample_id,
            "vendor": "selftest-vendor",
            "model": "fixture-cam-100",
            "hardware": "fixture-rev-b",
            "firmware_version": "0.0.1-fixture",
            "filesystem": "squashfs-fixture",
            "arch": "mips",
            "endianness": "big",
            "kind": "vuln",
            "partition": "real-dev",
            "family": "fixture-family-acme",
            "source_url": "https://example.invalid/selftest-repo",
            "source_commit": SAMPLE_COMMIT,
            "source_path": "vulhub/case-a",
            "acquired_at": "2026-01-15T00:00:00Z",
            "authorization": "合成夹具授权文本：不是真实授权，仅用于 selftest",
            "license": "TEST-FIXTURE-LICENSE（合成，不是真实许可）",
            "usage_restrictions": "仅限本地 selftest，禁止分发；不是真实固件",
            "distribution": {
                "allowed": False,
                "terms": "仅本地合成夹具使用，禁止再分发",
            },
            "unpack": {
                "method": "selftest-extract",
                "tool": "selftest-unpacker",
                "tool_version": "0.0.1-fixture",
                "result": "success",
                "rootfs": "extracted/rootfs",
                "key_files": ["extracted/rootfs/usr/sbin/httpd"],
            },
            "original": {
                "sha256": sha256_file(self.firmware),
                "size": self.firmware.stat().st_size,
                "filename": FIRMWARE_NAME,
            },
            "notes": "合成夹具输入，仅用于 selftest",
        }
        data.update(overrides)
        return data

    def labels(
        self,
        sample_id: str,
        *,
        labeler: str = "fixture-labeler",
        reviewer: str = "fixture-reviewer",
        review: str = "reviewed",
        reviewed_at: Optional[str] = "2026-02-01T00:00:00Z",
    ) -> dict:
        label = {
            "id": f"{sample_id}-L1",
            "sample_id": sample_id,
            "category": "buffer-overflow",
            # 故意使用材料源路径（material-root 相对）：ingest 必须映射到 extracted/rootfs/... 才能进 files[]
            "file": "vulhub/case-a/rootfs/usr/sbin/httpd",
            "line": 3,
            "symbol": "strcpy",
            "cwe": "CWE-787",
            "severity": "high",
            "evidence": "strcpy(buf, getenv",
            "basis": "合成夹具：静态定位到栈缓冲区写入 sink（不是真实 ground truth）",
            "labeler": labeler,
            "cwe_basis": "合成夹具：CWE-787 映射（不是真实 CWE 复核）",
            "evidence_ref": "vulhub/case-a/rootfs/usr/sbin/httpd:3",
            "review": review,
        }
        if reviewed_at is not None:
            label["reviewed_at"] = reviewed_at
        label["reviewer"] = reviewer
        return {"schema": "bench-labels/1.0", "sample_id": sample_id, "labels": [label]}

    def write_metadata(self, sample_id: str, **overrides: Any) -> Path:
        path = self.root / "metadata" / f"{sample_id}.json"
        write_json(path, self.metadata(sample_id, **overrides))
        return path

    def write_labels(self, sample_id: str, **kwargs: Any) -> Path:
        path = self.root / "labels" / f"{sample_id}.json"
        write_json(path, self.labels(sample_id, **kwargs))
        return path


def ingest(
    fixture: Fixture,
    metadata: Path,
    sample_dir: Path,
    *,
    labels: Optional[Path] = None,
    copy: bool = True,
    candidates: Optional[Path] = None,
    candidate_id: str = "IVB-0123456789abcdef",
    extra: Optional[list[str]] = None,
    force: bool = False,
) -> subprocess.CompletedProcess:
    args = [
        "--candidates",
        str(candidates or fixture.candidates),
        "--material-root",
        str(fixture.repo),
        "--sample-dir",
        str(sample_dir),
        "--metadata",
        str(metadata),
    ]
    if candidates is None or candidates == fixture.candidates:
        args += ["--candidate-id", candidate_id]
    if labels is not None:
        args += ["--labels", str(labels)]
    if copy:
        args.append("--copy-materials")
    if force:
        args.append("--force")
    if extra:
        args += extra
    return run_tool(INGEST, args)


def evaluate(
    sample_dir: Path,
    out: Optional[Path] = None,
    *,
    public_repo: bool = False,
    reviewer: str = "fixture-gate-reviewer",
) -> tuple[subprocess.CompletedProcess, dict]:
    out = out or (sample_dir / "admission.json")
    args = ["evaluate", "--sample-dir", str(sample_dir), "--out", str(out)]
    if public_repo:
        args.append("--public-repo")
    if reviewer:
        args += ["--reviewer", reviewer]
    result = run_tool(ADMISSION, args)
    document = {}
    if out.is_file():
        try:
            document = read_json(out)
        except (OSError, json.JSONDecodeError):
            document = {}
    return result, document


# ---------------------------------------------------------------------------
# 测试用例
# ---------------------------------------------------------------------------


def test_help_and_usage() -> None:
    for name, script in (("ingest", INGEST), ("admission", ADMISSION)):
        result = run_tool(script, ["--help"])
        eq(f"{name} --help 退出码", result.returncode, 0)
        check(f"{name} --help 输出用法", "用法" in output_of(result) or "usage" in output_of(result).lower())
    result = run_tool(ADMISSION, ["evaluate", "--help"])
    eq("admission evaluate --help 退出码", result.returncode, 0)
    eq("ingest 无参数退出码", run_tool(INGEST, []).returncode, 2)
    eq("admission 无参数退出码", run_tool(ADMISSION, []).returncode, 2)
    eq(
        "admission 缺必需参数退出码",
        run_tool(ADMISSION, ["evaluate"]).returncode,
        2,
    )


def test_success_admitted(fixture: Fixture) -> None:
    sample_id = "RF-SELFTEST-0001"
    sample_dir = fixture.root / "staging" / sample_id
    metadata = fixture.write_metadata(sample_id)
    labels = fixture.write_labels(sample_id)
    result = ingest(fixture, metadata, sample_dir, labels=labels)
    eq("成功 ingest 退出码", result.returncode, 0)

    for name in (
        "sample.json",
        "provenance.json",
        "inventory/files.json",
        "labels/labels.json",
        "admission.json",
    ):
        check(f"产物存在 {name}", (sample_dir / name).is_file(), str(sample_dir / name))

    sample = read_json(sample_dir / "sample.json")
    provenance = read_json(sample_dir / "provenance.json")
    inventory = read_json(sample_dir / "inventory/files.json")
    labels_doc = read_json(sample_dir / "labels/labels.json")
    initial_admission = read_json(sample_dir / "admission.json")

    eq("sample.id", sample.get("id"), sample_id)
    eq("sample.schema", sample.get("schema"), "bench-sample/1.0")
    eq("sample.kind", sample.get("kind"), "vuln")
    eq("sample.partition", sample.get("partition"), "real-dev")
    eq("sample.split", sample.get("split"), "dev")
    eq("sample.arch", sample.get("arch"), "mips")
    eq("sample.endianness", sample.get("endianness"), "big")
    eq("sample.path", sample.get("path"), f"firmware/{FIRMWARE_NAME}")
    eq("sample.sha256=原始固件", sample.get("sha256"), sha256_file(fixture.firmware))
    eq("sample.size=原始固件", sample.get("size"), fixture.firmware.stat().st_size)
    eq("sample.authorization", sample.get("authorization"), fixture.metadata(sample_id)["authorization"])
    eq("sample.files 数量", len(sample.get("files") or []), 5)
    eq("sample.labels 数量（来自 --labels）", len(sample.get("labels") or []), 1)
    eq("candidate tags 未混入 labels", (sample.get("labels") or [{}])[0].get("category"), "buffer-overflow")
    label_file = (sample.get("labels") or [{}])[0].get("file")
    eq("label.file 已映射到 sample-dir 空间", label_file, "extracted/rootfs/usr/sbin/httpd")
    eq("label.evidence_ref 已映射且保留行号", (sample.get("labels") or [{}])[0].get("evidence_ref"),
       "extracted/rootfs/usr/sbin/httpd:3")
    check("label.file 出现在 sample.files[]", label_file in {item.get("path") for item in (sample.get("files") or [])})
    eq("labels/labels.json 与 sample.labels 一致", (labels_doc.get("labels") or [{}])[0].get("file"), label_file)
    eq("sample.original.verified", (sample.get("original") or {}).get("verified"), True)
    eq("labels 文件 schema", labels_doc.get("schema"), "bench-labels/1.0")
    eq("labels 文件样本 ID", labels_doc.get("sample_id"), sample_id)
    eq("labels 文件条目数", len(labels_doc.get("labels") or []), 1)

    eq("provenance.schema", provenance.get("schema"), "bench-provenance/1.0")
    eq("provenance.source.repo_url", (provenance.get("source") or {}).get("repo_url"),
       "https://example.invalid/selftest-repo")
    eq("provenance.source.commit", (provenance.get("source") or {}).get("commit"), SAMPLE_COMMIT)
    eq("provenance.source.path", (provenance.get("source") or {}).get("path"), "vulhub/case-a")
    eq("provenance.adapter", provenance.get("adapter"), "selftest-adapter")
    eq("provenance.copy_materials", provenance.get("copy_materials"), True)
    eq("provenance.candidate_id", provenance.get("candidate_id"), "IVB-0123456789abcdef")
    check("provenance.tool_versions 存在", isinstance(provenance.get("tool_versions"), dict))
    warn_codes = {
        item.get("code") for item in provenance.get("warnings", []) if isinstance(item, dict)
    }
    check("成功路径无 MATERIALS_NOT_COPIED 警告", "MATERIALS_NOT_COPIED" not in warn_codes)
    check("目录名与样本 ID 一致性无警告", "SAMPLE_DIR_NAME_MISMATCH" not in warn_codes)

    inventory_files = inventory.get("files") or []
    eq("inventory 文件数", len(inventory_files), 5)
    inventory_ok = True
    for entry in inventory_files:
        target = sample_dir / entry["path"]
        if not target.is_file() or sha256_file(target) != entry["sha256"]:
            inventory_ok = False
    check("inventory 每项 hash/size 与磁盘一致", inventory_ok)
    eq("初始 admission.status", initial_admission.get("status"), "staging")
    eq("初始 admission.schema", initial_admission.get("schema"), "bench-admission/1.0")
    eq("初始 admission.sample_id", initial_admission.get("sample_id"), sample_id)

    # 未执行 PoC / 材料内容未被篡改
    check("PoC 未被执行（marker 不存在）", not fixture.marker.exists(), str(fixture.marker))
    eq("PoC 复制后内容不变", (sample_dir / "materials/poc/poc.py").read_text("utf-8"),
       fixture.poc.read_text("utf-8"))

    result, admission = evaluate(sample_dir)
    eq("admitted evaluate 退出码", result.returncode, 0)
    eq("admission.status", admission.get("status"), "admitted")
    eq("admission.blocking_codes", codes_of(admission), [])
    eq("admission.reviewer", admission.get("reviewer"), "fixture-gate-reviewer")
    eq("admission.sample_sha256", admission.get("sample_sha256"),
       sha256_file(sample_dir / "sample.json"))
    statuses = gate_statuses(admission)
    eq("六道门禁齐全", sorted(statuses), ["A", "B", "C", "D", "E", "F"])
    eq("A-F 全部 pass", set(statuses.values()), {"pass"})
    warning_codes = {
        item.get("code") for item in admission.get("warnings", []) if isinstance(item, dict)
    }
    check("allowed=false 非 public 仅 warning", "LICENSE_RESTRICTED" in warning_codes)

    # 同一份样本以 --public-repo 重评：应 blocked_by_license
    result, public_doc = evaluate(sample_dir, public_repo=True)
    eq("public-repo blocked 退出码", result.returncode, 1)
    eq("public-repo status", public_doc.get("status"), "blocked")
    check("public-repo blocking_codes 含 BLOCKED_BY_LICENSE",
          "BLOCKED_BY_LICENSE" in codes_of(public_doc))


def test_missing_authorization_blocked(fixture: Fixture) -> None:
    sample_id = "RF-SELFTEST-0002"
    sample_dir = fixture.root / "staging" / sample_id
    metadata = fixture.write_metadata(sample_id, authorization="")
    labels = fixture.write_labels(sample_id)
    result = ingest(fixture, metadata, sample_dir, labels=labels)
    eq("缺授权 ingest 退出码", result.returncode, 0)
    result, admission = evaluate(sample_dir)
    eq("缺授权 evaluate 退出码", result.returncode, 1)
    eq("缺授权 status", admission.get("status"), "blocked")
    check("缺授权 blocking_codes 含 AUTHORIZATION_MISSING",
          "AUTHORIZATION_MISSING" in codes_of(admission))
    eq("缺授权 B gate", gate_statuses(admission).get("B"), "fail")


def test_hash_tamper_blocked(fixture: Fixture) -> None:
    sample_id = "RF-SELFTEST-0003"
    sample_dir = fixture.root / "staging" / sample_id
    metadata = fixture.write_metadata(sample_id)
    labels = fixture.write_labels(sample_id)
    result = ingest(fixture, metadata, sample_dir, labels=labels)
    eq("hash 篡改 ingest 退出码", result.returncode, 0)
    target = sample_dir / "extracted" / "rootfs" / "usr" / "sbin" / "httpd"
    target.write_bytes(target.read_bytes() + b"TAMPERED-BY-SELFTEST\n")
    result, admission = evaluate(sample_dir)
    eq("hash 篡改 evaluate 退出码", result.returncode, 1)
    eq("hash 篡改 status", admission.get("status"), "blocked")
    check("hash 篡改 blocking_codes 含 INVENTORY_HASH_MISMATCH",
          "INVENTORY_HASH_MISMATCH" in codes_of(admission))
    eq("hash 篡改 A gate", gate_statuses(admission).get("A"), "fail")


def test_path_and_input_rejections(fixture: Fixture) -> None:
    sample_id = "RF-SELFTEST-0004"
    metadata = fixture.write_metadata(sample_id)
    labels = fixture.write_labels(sample_id)

    traversal_dir = fixture.root / "staging" / "traversal"
    result = ingest(
        fixture,
        metadata,
        traversal_dir,
        labels=labels,
        candidates=fixture.candidates_traversal,
        candidate_id="IVB-0000000000000001",
    )
    eq("路径遍历 ingest 退出码", result.returncode, 2)
    check("路径遍历样本目录未创建", not traversal_dir.exists(), str(traversal_dir))

    absolute_dir = fixture.root / "staging" / "absolute"
    result = ingest(
        fixture,
        metadata,
        absolute_dir,
        labels=labels,
        candidates=fixture.candidates_absolute,
        candidate_id="IVB-0000000000000002",
    )
    eq("绝对路径 ingest 退出码", result.returncode, 2)
    check("绝对路径样本目录未创建", not absolute_dir.exists(), str(absolute_dir))

    inside_dir = fixture.repo / "staging" / sample_id
    result = ingest(fixture, metadata, inside_dir, labels=labels)
    eq("sample-dir 位于 material-root 内退出码", result.returncode, 2)
    check("sample-dir 位于 material-root 内未创建", not inside_dir.exists(), str(inside_dir))

    duplicate_dir = fixture.root / "staging" / "duplicate"
    result = ingest(
        fixture,
        metadata,
        duplicate_dir,
        labels=labels,
        candidates=fixture.candidates_duplicate,
        candidate_id="IVB-0123456789abcdef",
    )
    eq("重复 candidate ID 退出码", result.returncode, 2)

    unknown_dir = fixture.root / "staging" / "unknown"
    result = ingest(
        fixture,
        metadata,
        unknown_dir,
        labels=labels,
        candidate_id="IVB-ffffffffffffffff",
    )
    eq("未知 candidate ID 退出码", result.returncode, 2)

    missing_metadata = fixture.root / "metadata" / "does-not-exist.json"
    result = ingest(fixture, missing_metadata, fixture.root / "staging" / "missing-md")
    eq("metadata 不存在退出码", result.returncode, 2)

    bad_hash_dir = fixture.root / "staging" / "bad-hash"
    result = ingest(
        fixture,
        metadata,
        bad_hash_dir,
        labels=labels,
        candidates=fixture.candidates_bad_hash,
    )
    eq("声明 hash 不符 ingest 退出码", result.returncode, 3)
    check("声明 hash 不符样本目录未创建", not bad_hash_dir.exists(), str(bad_hash_dir))

    mismatch_metadata = fixture.write_metadata(
        sample_id,
        original={
            "sha256": "0" * 64,
            "size": fixture.firmware.stat().st_size,
            "filename": FIRMWARE_NAME,
        },
    )
    mismatch_dir = fixture.root / "staging" / "original-mismatch"
    result = ingest(fixture, mismatch_metadata, mismatch_dir, labels=labels)
    eq("metadata.original 与材料不符退出码", result.returncode, 3)

    wrong_dir = fixture.root / "staging" / "wrong-id"
    other_metadata = fixture.write_metadata("RF-SELFTEST-0099")
    other_labels = fixture.write_labels("RF-SELFTEST-0099")
    result = ingest(fixture, other_metadata, wrong_dir, labels=other_labels)
    eq("目录名与样本 ID 不一致仍成功退出码", result.returncode, 0)
    provenance = read_json(wrong_dir / "provenance.json")
    warn_codes = {
        item.get("code") for item in provenance.get("warnings", []) if isinstance(item, dict)
    }
    check("目录名与样本 ID 不一致有 warning", "SAMPLE_DIR_NAME_MISMATCH" in warn_codes)


def test_reviewer_equals_labeler_blocked(fixture: Fixture) -> None:
    sample_id = "RF-SELFTEST-0005"
    sample_dir = fixture.root / "staging" / sample_id
    metadata = fixture.write_metadata(sample_id)
    labels = fixture.write_labels(
        sample_id, labeler="fixture-labeler", reviewer="fixture-labeler"
    )
    result = ingest(fixture, metadata, sample_dir, labels=labels)
    eq("reviewer=labeler ingest 退出码", result.returncode, 0)
    result, admission = evaluate(sample_dir)
    eq("reviewer=labeler evaluate 退出码", result.returncode, 1)
    eq("reviewer=labeler status", admission.get("status"), "blocked")
    check("reviewer=labeler blocking_codes 含 LABEL_REVIEW_NOT_INDEPENDENT",
          "LABEL_REVIEW_NOT_INDEPENDENT" in codes_of(admission))
    eq("reviewer=labeler E gate", gate_statuses(admission).get("E"), "fail")


def test_no_labels_staging(fixture: Fixture) -> None:
    sample_id = "RF-SELFTEST-0006"
    sample_dir = fixture.root / "staging" / sample_id
    metadata = fixture.write_metadata(sample_id)
    result = ingest(fixture, metadata, sample_dir)
    eq("无标签 ingest 退出码", result.returncode, 0)
    labels_doc = read_json(sample_dir / "labels/labels.json")
    eq("无标签 labels 数组为空", labels_doc.get("labels"), [])
    result, admission = evaluate(sample_dir)
    eq("无标签 evaluate 退出码", result.returncode, 3)
    eq("无标签 status", admission.get("status"), "staging")
    check("无标签 blocking_codes 含 VULN_LABEL_UNREVIEWED",
          "VULN_LABEL_UNREVIEWED" in codes_of(admission))
    eq("无标签 E gate", gate_statuses(admission).get("E"), "pending")


def test_public_repo_license_blocked(fixture: Fixture) -> None:
    sample_id = "RF-SELFTEST-0007"
    sample_dir = fixture.root / "staging" / sample_id
    metadata = fixture.write_metadata(sample_id)
    labels = fixture.write_labels(sample_id)
    result = ingest(fixture, metadata, sample_dir, labels=labels)
    eq("许可受限 ingest 退出码", result.returncode, 0)
    result, admission = evaluate(sample_dir, public_repo=True)
    eq("public-repo 且 allowed=false 退出码", result.returncode, 1)
    eq("public-repo 且 allowed=false status", admission.get("status"), "blocked")
    check("public-repo blocking_codes 含 BLOCKED_BY_LICENSE",
          "BLOCKED_BY_LICENSE" in codes_of(admission))
    eq("public-repo B gate", gate_statuses(admission).get("B"), "fail")


def test_no_copy_materials_not_evaluable(fixture: Fixture) -> None:
    sample_id = "RF-SELFTEST-0008"
    sample_dir = fixture.root / "staging" / sample_id
    metadata = fixture.write_metadata(sample_id)
    result = ingest(fixture, metadata, sample_dir, copy=False)
    eq("不复制材料 ingest 退出码", result.returncode, 0)
    provenance = read_json(sample_dir / "provenance.json")
    inventory = read_json(sample_dir / "inventory/files.json")
    eq("不复制 materials_copied=false", provenance.get("copy_materials"), False)
    eq("不复制 inventory 为空", inventory.get("files"), [])
    check("不复制样本目录无固件目录", not (sample_dir / "firmware").exists())
    result, admission = evaluate(sample_dir)
    eq("不复制 evaluate 退出码", result.returncode, 1)
    eq("不复制 status", admission.get("status"), "not_evaluable")
    check("不复制 blocking_codes 含 MATERIALS_NOT_COPIED",
          "MATERIALS_NOT_COPIED" in codes_of(admission))
    eq("不复制 A gate", gate_statuses(admission).get("A"), "not_evaluable")


def test_original_metadata_can_use_copied_material_anchor(fixture: Fixture) -> None:
    sample_id = "RF-SELFTEST-0008B"
    sample_dir = fixture.root / "staging" / sample_id
    candidates = fixture.root / "candidates-no-firmware.json"
    write_json(
        candidates,
        {
            "schema": "bench-source-candidates/1.0",
            "adapter": "selftest-adapter",
            "source": {
                "repo_url": "https://example.invalid/selftest-repo",
                "commit": SAMPLE_COMMIT,
            },
            "candidates": [
                {
                    "candidate_id": "IVB-0000000000000008",
                    "source_path": "vulhub/case-a",
                    "materials": [
                        {
                            "kind": "rootfs",
                            "path": fixture.rootfs.relative_to(fixture.repo).as_posix(),
                        }
                    ],
                }
            ],
        },
    )
    metadata = fixture.write_metadata(sample_id)
    labels = fixture.write_labels(sample_id)
    result = ingest(
        fixture,
        metadata,
        sample_dir,
        labels=labels,
        candidates=candidates,
        candidate_id="IVB-0000000000000008",
    )
    eq("原始固件仅在 metadata 时 ingest 退出码", result.returncode, 0)
    sample = read_json(sample_dir / "sample.json")
    anchor = sample.get("path")
    check(
        "原始固件未入库时锚点指向已复制材料",
        isinstance(anchor, str)
        and anchor.startswith("extracted/rootfs/")
        and (sample_dir / anchor).is_file(),
        str(anchor),
    )
    eq(
        "原始固件 hash 保留在 original 字段",
        (sample.get("original") or {}).get("sha256"),
        sha256_file(fixture.firmware),
    )
    result, admission = evaluate(sample_dir)
    eq("metadata-only original 可准入退出码", result.returncode, 0)
    eq("metadata-only original status", admission.get("status"), "admitted")


def test_force_and_conflicts(fixture: Fixture) -> None:
    sample_id = "RF-SELFTEST-0009"
    sample_dir = fixture.root / "staging" / sample_id
    metadata = fixture.write_metadata(sample_id)
    labels = fixture.write_labels(sample_id)
    first = ingest(fixture, metadata, sample_dir, labels=labels)
    eq("force 场景首次 ingest", first.returncode, 0)
    result = ingest(fixture, metadata, sample_dir, labels=labels)
    eq("非空 sample-dir 无 --force 退出码", result.returncode, 3)
    result = ingest(fixture, metadata, sample_dir, labels=labels, force=True)
    eq("非空 ingest 目录 --force 退出码", result.returncode, 0)

    wrong_metadata = fixture.write_metadata("RF-SELFTEST-9999")
    wrong_labels = fixture.write_labels("RF-SELFTEST-9999")
    result = ingest(fixture, wrong_metadata, sample_dir, labels=wrong_labels, force=True)
    eq("--force 覆盖不同样本 ID 退出码", result.returncode, 3)

    foreign_dir = fixture.root / "staging" / "foreign-dir"
    foreign_dir.mkdir(parents=True)
    write_text(foreign_dir / "keep.txt", "do-not-delete\n")
    result = ingest(fixture, metadata, foreign_dir, labels=labels, force=True)
    eq("--force 覆盖非 ingest 目录退出码", result.returncode, 3)
    check("非 ingest 目录未被清理", (foreign_dir / "keep.txt").is_file())
    eq("非 ingest 目录内容不变", (foreign_dir / "keep.txt").read_text("utf-8"), "do-not-delete\n")


def test_negative_sample_paths(fixture: Fixture) -> None:
    admitted_id = "RF-SELFTEST-0010"
    admitted_dir = fixture.root / "staging" / admitted_id
    metadata = fixture.write_metadata(
        admitted_id,
        kind="safe",
        partition="real-negative",
        family="fixture-family-acme",
        negative_evidence="合成夹具：静态检查未发现能从外部输入到达 sink 的路径（不是真实负样本证据）",
        negative_evidence_reviewer="fixture-negative-reviewer",
        negative_evidence_reviewed_at="2026-02-02T00:00:00Z",
    )
    result = ingest(fixture, metadata, admitted_dir)
    eq("负样本 ingest 退出码", result.returncode, 0)
    result, admission = evaluate(admitted_dir)
    eq("负样本 evaluate 退出码", result.returncode, 0)
    eq("负样本 status", admission.get("status"), "admitted")
    eq("负样本 F gate", gate_statuses(admission).get("F"), "pass")

    pending_id = "RF-SELFTEST-0011"
    pending_dir = fixture.root / "staging" / pending_id
    pending_metadata = fixture.write_metadata(
        pending_id,
        kind="safe",
        partition="real-negative",
        negative_evidence="",
        negative_evidence_reviewer="",
        negative_evidence_reviewed_at="",
    )
    result = ingest(fixture, pending_metadata, pending_dir)
    eq("缺 negative_evidence ingest 退出码", result.returncode, 0)
    result, admission = evaluate(pending_dir)
    eq("缺 negative_evidence evaluate 退出码", result.returncode, 3)
    eq("缺 negative_evidence status", admission.get("status"), "staging")
    check(
        "缺 negative_evidence blocking_codes 含 NEGATIVE_EVIDENCE_MISSING",
        "NEGATIVE_EVIDENCE_MISSING" in codes_of(admission),
    )
    eq("缺 negative_evidence E gate", gate_statuses(admission).get("E"), "pending")


def test_admission_read_errors(fixture: Fixture) -> None:
    empty_dir = fixture.root / "staging" / "empty-sample"
    empty_dir.mkdir(parents=True)
    result, _document = evaluate(empty_dir)
    eq("缺 sample.json 退出码", result.returncode, 2)
    check("缺 sample.json stderr 提示", "sample.json" in output_of(result))


def test_junction_escape(fixture: Fixture) -> None:
    outside = fixture.outside
    write_text(outside / "secret.txt", "outside-material-root\n")
    escape_dir = fixture.repo / "vulhub" / "case-escape"
    escape_dir.mkdir(parents=True, exist_ok=True)
    write_text(escape_dir / "marker.txt", "inside fixture\n")
    junction = escape_dir / "link-outside"
    if os.name != "nt":
        skip("junction 逃逸拒绝", "仅 Windows 可创建 junction")
        return
    try:
        completed = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except OSError as exc:
        skip("junction 逃逸拒绝", f"junction 创建失败: {exc}")
        return
    if completed.returncode != 0 or not junction.exists():
        skip("junction 逃逸拒绝", f"junction 创建失败: {output_of(completed).strip()}")
        return
    fixture.junction = junction
    sample_id = "RF-SELFTEST-0012"
    metadata = fixture.write_metadata(sample_id)
    labels = fixture.write_labels(sample_id)
    result = ingest(
        fixture,
        metadata,
        fixture.root / "staging" / sample_id,
        labels=labels,
        candidates=fixture.candidates_junction,
        candidate_id="IVB-0000000000000003",
    )
    eq("junction 逃逸 ingest 退出码", result.returncode, 2)
    check("junction 逃逸 stderr 提示链接",
          "symlink" in output_of(result).lower() or "junction" in output_of(result).lower())


def test_synthetic_rejected_from_real(fixture: Fixture) -> None:
    sample_id = "RF-SELFTEST-0013"
    sample_dir = fixture.root / "staging" / sample_id
    metadata = fixture.write_metadata(sample_id, partition="real-dev")
    result = ingest(
        fixture,
        metadata,
        sample_dir,
        labels=fixture.write_labels(sample_id),
        candidates=fixture.candidates_synthetic,
        candidate_id="IVB-0000000000000004",
    )
    eq("合成候选写 real-dev 退出码", result.returncode, 2)
    message = output_of(result)
    check("合成候选拒绝原因含 synthetic", "synthetic" in message.lower(), message)
    check("合成候选拒绝原因含真实分区", "真实分区" in message, message)
    check("合成候选不得创建样本目录", not sample_dir.exists(), str(sample_dir))


def test_no_network_no_execution(fixture: Fixture) -> None:
    for name, script in (("ingest", INGEST), ("admission", ADMISSION)):
        source = script.read_text(encoding="utf-8")
        for token in (
            "urllib",
            "requests",
            "http.client",
            "socket",
            "subprocess",
            "os.system",
            "urlopen",
            "Popen",
        ):
            check(f"{name} 源码无网络/子进程 token: {token}", token not in source)
    check("所有测试结束后 PoC 仍未执行", not fixture.marker.exists(), str(fixture.marker))


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------


def run() -> int:
    for script in (INGEST, ADMISSION):
        if not script.is_file():
            print(f"缺少被测脚本: {script}")
            return 1
    root = Path(tempfile.mkdtemp(prefix="bench-ingest-selftest-"))
    fixture = Fixture(root)
    try:
        test_help_and_usage()
        test_success_admitted(fixture)
        test_missing_authorization_blocked(fixture)
        test_hash_tamper_blocked(fixture)
        test_path_and_input_rejections(fixture)
        test_reviewer_equals_labeler_blocked(fixture)
        test_no_labels_staging(fixture)
        test_public_repo_license_blocked(fixture)
        test_no_copy_materials_not_evaluable(fixture)
        test_original_metadata_can_use_copied_material_anchor(fixture)
        test_force_and_conflicts(fixture)
        test_negative_sample_paths(fixture)
        test_admission_read_errors(fixture)
        test_junction_escape(fixture)
        test_synthetic_rejected_from_real(fixture)
        test_no_network_no_execution(fixture)
    finally:
        if fixture.junction is not None:
            try:
                os.rmdir(fixture.junction)
            except OSError:
                pass
        shutil.rmtree(root, ignore_errors=True)
    print("-" * 72)
    print(f"通过: {_PASS}   失败: {_FAIL}   总断言: {_PASS + _FAIL}   跳过: {len(_SKIPS)}")
    if _FAILURES:
        print("全部失败项：")
        for item in _FAILURES:
            print(f"  - {item}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(run())
