#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bench_review_selftest.py — 标签复核与 Holdout 隔离审计自测。

覆盖 bench_label_review.py 的 propose / review / validate 与
bench_split_guard.py 的 audit：独立复核、拒绝、非重复复核、未知标签、
reviewed_at 非法、evidence_ref 缺失、重复标签 ID、split 重复、family 泄漏、
负样本落入开发侧、holdout 未复核、访问日志缺失、--help 退出码等。

全部夹具在临时目录内生成（不联网、不碰真实固件），结束后自动清理。
用法：python scripts/bench_review_selftest.py [--verbose]
退出码：0 全部通过；1 有失败；2 参数错误。
输出末尾固定打印：通过: N 失败: M 总断言: T
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional

HERE = Path(__file__).resolve().parent
LABEL_TOOL = HERE / "bench_label_review.py"
SPLIT_TOOL = HERE / "bench_split_guard.py"
SCHEMA_LABELS = "bench-labels/1.0"
SCHEMA_VALIDATION = "bench-label-validation/1.0"
SCHEMA_AUDIT = "split-audit/1.0"

PASS_COUNT = 0
FAIL_COUNT = 0
TOTAL_COUNT = 0
VERBOSE = False


# ---------------------------------------------------------------------------
# 断言与 CLI 调用
# ---------------------------------------------------------------------------
def configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASS_COUNT, FAIL_COUNT, TOTAL_COUNT
    TOTAL_COUNT += 1
    if ok:
        PASS_COUNT += 1
        print(f"PASS  {name}")
    else:
        FAIL_COUNT += 1
        print(f"FAIL  {name}" + (f"  [{detail}]" if detail else ""))
        if VERBOSE and detail:
            print(f"      detail: {detail}")


def _child_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def run_tool(tool: Path, args: list[Any], cwd: Optional[Path] = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(tool), *[str(arg) for arg in args]],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(cwd) if cwd else None,
        env=_child_env(),
        timeout=120,
    )


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def json_out(proc: subprocess.CompletedProcess) -> dict[str, Any]:
    try:
        data = json.loads(proc.stdout)
    except (json.JSONDecodeError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def _fmt_proc(proc: subprocess.CompletedProcess) -> str:
    return (
        f"rc={proc.returncode} "
        f"stdout={proc.stdout.strip()[:400]!r} stderr={proc.stderr.strip()[:300]!r}"
    )


def expect_label_error(name: str, proc: subprocess.CompletedProcess, code: str) -> None:
    payload = json_out(proc)
    got = payload.get("issue_codes") or []
    ok = proc.returncode == 1 and payload.get("ok") is False and code in got
    check(f"{name}（{code}）", ok, _fmt_proc(proc))


def expect_audit(
    name: str,
    proc: subprocess.CompletedProcess,
    status: str,
    codes: tuple[str, ...] = (),
) -> dict[str, Any]:
    payload = json_out(proc)
    found = {item.get("code") for item in payload.get("findings") or [] if isinstance(item, dict)}
    expected_rc = 1 if status == "fail" else 0
    ok = (
        proc.returncode == expected_rc
        and payload.get("status") == status
        and all(code in found for code in codes)
    )
    check(
        f"{name}（status={status}）",
        ok,
        _fmt_proc(proc),
    )
    return payload


# ---------------------------------------------------------------------------
# 夹具构造
# ---------------------------------------------------------------------------
def candidate_label(label_id: str = "L-1", **overrides: Any) -> dict[str, Any]:
    label = {
        "id": label_id,
        "category": "buffer-overflow",
        "file": "src/evil.c",
        "line": 10,
        "symbol": "main",
        "cwe": "CWE-121",
        "severity": "high",
        "evidence": "gets(buf) 无边界检查",
        "review": "candidate",
        "evidence_ref": "art/evil.c",
    }
    label.update(overrides)
    return label


def reviewed_label(label_id: str = "L-2", **overrides: Any) -> dict[str, Any]:
    label = {
        "id": label_id,
        "category": "cmd-injection",
        "file": "src/evil.c",
        "line": 3,
        "symbol": "main",
        "cwe": "CWE-78",
        "severity": "high",
        "evidence": "system(cmd) 直接拼接请求参数",
        "review": "reviewed",
        "labeler": "alice",
        "reviewer": "bob",
        "reviewed_at": "2026-11-20",
        "basis": "请求参数来自配置",
        "cwe_basis": "CWE-78 命令注入",
        "evidence_ref": "art/evil.c",
    }
    label.update(overrides)
    return label


def labels_doc(
    labels: list[dict[str, Any]],
    sample_id: str = "S-001",
    review_log: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    return {
        "schema": SCHEMA_LABELS,
        "sample_id": sample_id,
        "labels": labels,
        "review_log": review_log or [],
    }


def split_sample(sid: str, **overrides: Any) -> dict[str, Any]:
    digest = hashlib.sha256(("fixture-" + sid).encode("utf-8")).hexdigest()
    sample = {
        "id": sid,
        "path": f"images/{sid}.bin",
        "sha256": digest,
        "size": 128,
        "kind": "safe",
    }
    sample.update(overrides)
    return sample


def split_manifest(
    splits: dict[str, list[str]],
    samples: list[dict[str, Any]],
    kind: str = "real",
) -> dict[str, Any]:
    return {
        "schema": "bench-manifest/1.0",
        "dataset": {"kind": kind, "name": "selftest-fixture"},
        "splits": splits,
        "samples": samples,
    }


def holdout_reviewed_label() -> dict[str, Any]:
    # split guard 只检查 holdout 漏洞标签的 review 状态，这里给最小合法 reviewed 记录。
    return {
        "id": "L-1",
        "category": "cmd-injection",
        "file": "usr/sbin/httpd",
        "line": 1,
        "symbol": "handle",
        "cwe": "CWE-78",
        "severity": "high",
        "evidence": "system(cmd)",
        "review": "reviewed",
        "labeler": "alice",
        "reviewer": "bob",
        "reviewed_at": "2026-11-20",
        "basis": "配置注入",
        "cwe_basis": "CWE-78",
        "evidence_ref": "usr/sbin/httpd",
    }


def write_access_log(manifest_dir: Path) -> None:
    path = manifest_dir / "reviews" / "holdout-access.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "actor": "reviewer",
                "action": "read",
                "sample_id": "H-1",
                "purpose": "holdout 标签独立复核",
                "authorized_by": "bench-owner",
                "at": "2026-11-20T09:00:00Z",
            },
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# 用例：帮助与用法
# ---------------------------------------------------------------------------
def test_help_and_usage(tmp: Path, root: Path) -> None:
    label_help = run_tool(LABEL_TOOL, ["--help"])
    check(
        "bench_label_review.py --help 返回 0 且列出子命令",
        label_help.returncode == 0
        and "propose" in label_help.stdout
        and "review" in label_help.stdout
        and "validate" in label_help.stdout,
        _fmt_proc(label_help),
    )
    split_help = run_tool(SPLIT_TOOL, ["--help"])
    check(
        "bench_split_guard.py --help 返回 0 且列出 audit",
        split_help.returncode == 0 and "audit" in split_help.stdout,
        _fmt_proc(split_help),
    )
    label_noargs = run_tool(LABEL_TOOL, [])
    check("bench_label_review.py 无参数返回 2", label_noargs.returncode == 2, _fmt_proc(label_noargs))
    split_noargs = run_tool(SPLIT_TOOL, [])
    check("bench_split_guard.py 无参数返回 2", split_noargs.returncode == 2, _fmt_proc(split_noargs))
    missing_manifest = run_tool(
        SPLIT_TOOL, ["audit", "--manifest", tmp / "nope.json", "--out", tmp / "a.json"]
    )
    check("split audit 缺失 manifest 返回 2", missing_manifest.returncode == 2, _fmt_proc(missing_manifest))
    missing_labels = run_tool(LABEL_TOOL, ["validate", "--labels", tmp / "nope.json"])
    check("validate 缺失标签文件返回 2", missing_labels.returncode == 2, _fmt_proc(missing_labels))
    bad_root = run_tool(
        LABEL_TOOL, ["validate", "--labels", tmp / "nope.json", "--artifact-root", tmp / "nope-dir"]
    )
    check("validate artifact-root 非目录返回 2", bad_root.returncode == 2, _fmt_proc(bad_root))


# ---------------------------------------------------------------------------
# 用例：propose / review 生命周期
# ---------------------------------------------------------------------------
def test_label_workflow(tmp: Path, root: Path) -> None:
    # 输入：L-1 candidate（无 labeler），L-2 已 reviewed（propose 不得改动）。
    source = tmp / "work" / "labels.json"
    source.parent.mkdir(parents=True, exist_ok=True)
    write_json(source, labels_doc([candidate_label("L-1"), reviewed_label("L-2")]))

    proposed = tmp / "work" / "proposed.json"
    proc = run_tool(
        LABEL_TOOL, ["propose", "--labels", source, "--out", proposed, "--labeler", "alice"]
    )
    check("propose 成功推进 candidate", proc.returncode == 0, _fmt_proc(proc))
    doc = read_json(proposed)
    by_id = {label["id"]: label for label in doc["labels"]}
    check(
        "propose 把 candidate 改为 needs_review 并补 labeler",
        by_id["L-1"]["review"] == "needs_review" and by_id["L-1"].get("labeler") == "alice",
        json.dumps(by_id["L-1"], ensure_ascii=False),
    )
    check(
        "propose 不修改已 reviewed 标签",
        by_id["L-2"]["review"] == "reviewed" and by_id["L-2"].get("reviewer") == "bob",
        json.dumps(by_id["L-2"], ensure_ascii=False),
    )
    check(
        "propose 写入 review_log（actor=labeler, action=propose）",
        any(
            entry.get("label_id") == "L-1"
            and entry.get("actor") == "alice"
            and entry.get("action") == "propose"
            for entry in doc.get("review_log") or []
        ),
        json.dumps(doc.get("review_log"), ensure_ascii=False),
    )

    # 独立 reviewer 批准
    reviewed = tmp / "work" / "reviewed.json"
    proc = run_tool(
        LABEL_TOOL,
        [
            "review",
            "--labels",
            proposed,
            "--out",
            reviewed,
            "--reviewer",
            "bob",
            "--label-id",
            "L-1",
            "--decision",
            "approved",
            "--note",
            "独立复核通过",
            "--at",
            "2026-11-20T09:30:00Z",
        ],
    )
    check("review approved 成功", proc.returncode == 0, _fmt_proc(proc))
    doc = read_json(reviewed)
    by_id = {label["id"]: label for label in doc["labels"]}
    check(
        "approved 写 review=reviewed/reviewer/reviewed_at",
        by_id["L-1"]["review"] == "reviewed"
        and by_id["L-1"].get("reviewer") == "bob"
        and by_id["L-1"].get("reviewed_at") == "2026-11-20",
        json.dumps(by_id["L-1"], ensure_ascii=False),
    )
    check(
        "review_log 记录 approved 及其 actor/note",
        any(
            entry.get("label_id") == "L-1"
            and entry.get("actor") == "bob"
            and entry.get("action") == "approved"
            and entry.get("note") == "独立复核通过"
            for entry in doc.get("review_log") or []
        ),
        json.dumps(doc.get("review_log"), ensure_ascii=False),
    )
    validate_ok = run_tool(
        LABEL_TOOL, ["validate", "--labels", reviewed, "--artifact-root", root, "--json"]
    )
    payload = json_out(validate_ok)
    check(
        "复核后的标签文件通过 validate",
        validate_ok.returncode == 0
        and payload.get("ok") is True
        and payload.get("schema") == SCHEMA_VALIDATION,
        _fmt_proc(validate_ok),
    )

    # 重复复核：已 reviewed 不得再次复核
    proc = run_tool(
        LABEL_TOOL,
        [
            "review", "--labels", reviewed, "--out", tmp / "work" / "again.json",
            "--reviewer", "bob", "--label-id", "L-1", "--decision", "approved",
        ],
    )
    check("重复 review 返回 1", proc.returncode == 1, _fmt_proc(proc))

    # 独立性：reviewer 与 labeler 相同
    proc = run_tool(
        LABEL_TOOL,
        [
            "review", "--labels", proposed, "--out", tmp / "work" / "same.json",
            "--reviewer", "alice", "--label-id", "L-1", "--decision", "approved",
        ],
    )
    check("reviewer 与 labeler 相同返回 1", proc.returncode == 1, _fmt_proc(proc))

    # 未知标签 ID
    proc = run_tool(
        LABEL_TOOL,
        [
            "review", "--labels", proposed, "--out", tmp / "work" / "unknown.json",
            "--reviewer", "bob", "--label-id", "NOPE", "--decision", "approved",
        ],
    )
    check("review 未知标签 ID 返回 1", proc.returncode == 1, _fmt_proc(proc))

    # 空 reviewer：用法错误
    proc = run_tool(
        LABEL_TOOL,
        [
            "review", "--labels", proposed, "--out", tmp / "work" / "empty.json",
            "--reviewer", "  ", "--label-id", "L-1", "--decision", "approved",
        ],
    )
    check("review 空 reviewer 返回 2", proc.returncode == 2, _fmt_proc(proc))

    # 非法 --at
    proc = run_tool(
        LABEL_TOOL,
        [
            "review", "--labels", proposed, "--out", tmp / "work" / "badtime.json",
            "--reviewer", "bob", "--label-id", "L-1", "--decision", "approved",
            "--at", "2026/13/40",
        ],
    )
    check("review 非法 --at 返回 2", proc.returncode == 2, _fmt_proc(proc))

    # rejected：不得留下 reviewer/reviewed_at
    rejected = tmp / "work" / "rejected.json"
    proc = run_tool(
        LABEL_TOOL,
        [
            "review", "--labels", proposed, "--out", rejected,
            "--reviewer", "bob", "--label-id", "L-1", "--decision", "rejected",
            "--note", "证据不足",
        ],
    )
    check("review rejected 成功", proc.returncode == 0, _fmt_proc(proc))
    doc = read_json(rejected)
    label = next(label for label in doc["labels"] if label["id"] == "L-1")
    check(
        "rejected 状态正确且清理通过痕迹",
        label["review"] == "rejected"
        and "reviewer" not in label
        and "reviewed_at" not in label,
        json.dumps(label, ensure_ascii=False),
    )
    check(
        "review_log 记录 rejected",
        any(
            entry.get("action") == "rejected" and entry.get("actor") == "bob"
            for entry in doc.get("review_log") or []
        ),
        json.dumps(doc.get("review_log"), ensure_ascii=False),
    )
    rejected_validate = run_tool(
        LABEL_TOOL, ["validate", "--labels", rejected, "--artifact-root", root, "--json"]
    )
    check("rejected 文件通过 validate", rejected_validate.returncode == 0, _fmt_proc(rejected_validate))

    # propose 遇到重复 ID 必须报错，且不得写出输出
    dup_source = tmp / "work" / "dup-source.json"
    write_json(dup_source, labels_doc([candidate_label("L-1"), candidate_label("L-1")]))
    dup_out = tmp / "work" / "dup-out.json"
    proc = run_tool(
        LABEL_TOOL, ["propose", "--labels", dup_source, "--out", dup_out, "--labeler", "alice"]
    )
    check(
        "propose 重复标签 ID 返回 1 且不写输出",
        proc.returncode == 1 and not dup_out.exists(),
        _fmt_proc(proc),
    )


# ---------------------------------------------------------------------------
# 用例：validate 错误码
# ---------------------------------------------------------------------------
def test_label_validate(tmp: Path, root: Path) -> None:
    base_dir = tmp / "validate"
    base_dir.mkdir(parents=True, exist_ok=True)
    valid_path = base_dir / "valid.json"
    write_json(valid_path, labels_doc([candidate_label("L-1"), reviewed_label("L-2")]))
    proc = run_tool(
        LABEL_TOOL, ["validate", "--labels", valid_path, "--artifact-root", root, "--json"]
    )
    payload = json_out(proc)
    check(
        "validate 合法文件返回 0 且 ok=true/schema 正确",
        proc.returncode == 0
        and payload.get("ok") is True
        and payload.get("schema") == SCHEMA_VALIDATION
        and payload.get("counts", {}).get("by_review", {}).get("candidate") == 1,
        _fmt_proc(proc),
    )
    before = valid_path.read_bytes()
    run_tool(LABEL_TOOL, ["validate", "--labels", valid_path, "--artifact-root", root, "--json"])
    check(
        "validate 只读、不自动批准（文件字节不变）",
        valid_path.read_bytes() == before,
        "validate 改写了标签文件",
    )

    cases: list[tuple[str, dict[str, Any], str]] = []
    cases.append(
        ("LABEL_ID_DUP", labels_doc([reviewed_label("L-2"), reviewed_label("L-2", reviewed_at="2026-11-21")]), "LABEL_ID_DUP")
    )
    cases.append(
        ("LABEL_REVIEW_STATE", labels_doc([candidate_label("L-1", review="weird")]), "LABEL_REVIEW_STATE")
    )
    missing = reviewed_label("L-2")
    missing.pop("cwe")
    cases.append(("LABEL_FIELD_MISSING", labels_doc([missing]), "LABEL_FIELD_MISSING"))
    cases.append(
        ("LABEL_EVIDENCE_MISSING", labels_doc([reviewed_label("L-2", evidence="")]), "LABEL_EVIDENCE_MISSING")
    )
    cases.append(
        (
            "LABEL_REVIEWER_SAME_AS_LABELER",
            labels_doc([reviewed_label("L-2", reviewer="alice")]),
            "LABEL_REVIEWER_SAME_AS_LABELER",
        )
    )
    cases.append(
        (
            "LABEL_REVIEWED_AT_INVALID",
            labels_doc([reviewed_label("L-2", reviewed_at="2026-13-40")]),
            "LABEL_REVIEWED_AT_INVALID",
        )
    )
    cases.append(
        (
            "LABEL_EVIDENCE_MISSING（evidence_ref 指向不存在的文件）",
            labels_doc([reviewed_label("L-2", evidence_ref="art/missing.c")]),
            "LABEL_EVIDENCE_MISSING",
        )
    )
    for name, doc, code in cases:
        path = base_dir / (code.lower() + "-" + str(len(cases)) + ".json")
        write_json(path, doc)
        proc = run_tool(
            LABEL_TOOL, ["validate", "--labels", path, "--artifact-root", root, "--json"]
        )
        expect_label_error(f"validate {name}", proc, code)

    # 未提供 artifact-root 时不把相对 evidence_ref 当错误（只给 warning）。
    no_root = run_tool(LABEL_TOOL, ["validate", "--labels", valid_path, "--json"])
    payload = json_out(no_root)
    check(
        "validate 未给 artifact-root 时相对 evidence_ref 仅告警",
        no_root.returncode == 0
        and payload.get("ok") is True
        and "EVIDENCE_REF_UNVERIFIED" in (payload.get("warning_codes") or []),
        _fmt_proc(no_root),
    )


# ---------------------------------------------------------------------------
# 用例：split 隔离审计
# ---------------------------------------------------------------------------
def test_split_audit(tmp: Path, root: Path) -> None:
    base = tmp / "split"
    base.mkdir(parents=True, exist_ok=True)

    def clean_manifest(name: str) -> Path:
        manifest_dir = base / name
        manifest_dir.mkdir(parents=True, exist_ok=True)
        write_access_log(manifest_dir)
        manifest = split_manifest(
            {
                "real-dev": ["C-1"],
                "real-holdout": ["C-2"],
                "real-negative": ["C-3"],
            },
            [
                split_sample("C-1", family="vendor-a", kind="vuln", labels=[holdout_reviewed_label()]),
                split_sample("C-2", family="vendor-b", kind="vuln", labels=[holdout_reviewed_label()]),
                split_sample("C-3", family="vendor-c", kind="safe"),
            ],
        )
        path = manifest_dir / "manifest.json"
        write_json(path, manifest)
        return path

    def audit(name: str, manifest: Path, *extra: Any, out: Optional[Path] = None) -> subprocess.CompletedProcess:
        out_path = out or (base / f"audit-{name}.json")
        return run_tool(SPLIT_TOOL, ["audit", "--manifest", manifest, "--out", out_path, "--json", *extra])

    # 干净 real manifest：pass
    clean = clean_manifest("clean")
    proc = audit("clean", clean)
    payload = expect_audit("干净 real manifest 通过审计", proc, "pass")
    check(
        "audit 输出 split-audit/1.0 且含 manifest_sha256/audited_at",
        payload.get("schema") == SCHEMA_AUDIT
        and isinstance(payload.get("manifest_sha256"), str)
        and len(payload.get("manifest_sha256") or "") == 64
        and bool(payload.get("audited_at")),
        json.dumps(payload, ensure_ascii=False)[:500],
    )
    samples = payload.get("samples") or []
    entry = next((item for item in samples if item.get("sample_id") == "C-1"), {})
    check(
        "audit samples[] 保留 sample_id/partition/family",
        entry.get("partition") == "real-dev" and entry.get("family") == "vendor-a",
        json.dumps(samples, ensure_ascii=False)[:500],
    )
    out_path = base / "audit-clean.json"
    check("audit 写出 --out 文件", out_path.exists() and read_json(out_path).get("status") == "pass")

    # split 重复：同一样本同时出现在 dev 与 holdout
    dup = base / "dup"
    write_json(
        dup / "manifest.json",
        split_manifest(
            {"dev": ["D-1"], "holdout": ["D-1"]},
            [split_sample("D-1", kind="safe")],
            kind="synthetic",
        ),
    )
    proc = audit("dup", dup / "manifest.json")
    expect_audit("同一样本跨分组被判失败（SPLIT_DUPLICATE）", proc, "fail", ("SPLIT_DUPLICATE",))

    # 内容泄漏：不同 ID、同一 sha256 同时出现在 real-dev 与 real-holdout
    leak = base / "leak"
    write_access_log(leak)
    sha = hashlib.sha256(b"same-image").hexdigest()
    write_json(
        leak / "manifest.json",
        split_manifest(
            {"real-dev": ["L-1"], "real-holdout": ["L-9"]},
            [
                split_sample("L-1", sha256=sha, family="fam-a", kind="safe"),
                split_sample("L-9", sha256=sha, family="fam-b", kind="safe"),
            ],
        ),
    )
    proc = audit("leak", leak / "manifest.json")
    expect_audit("同 sha256 内容跨 split 泄漏（SPLIT_HOLDOUT_LEAKAGE）", proc, "fail", ("SPLIT_HOLDOUT_LEAKAGE",))

    # family 重叠：同一 family 横跨 real-dev 与 real-holdout
    family = base / "family"
    write_access_log(family)
    write_json(
        family / "manifest.json",
        split_manifest(
            {"real-dev": ["F-1"], "real-holdout": ["F-2"]},
            [
                split_sample("F-1", family="acme-x1", kind="safe"),
                split_sample("F-2", family="acme-x1", kind="safe"),
            ],
        ),
    )
    proc = audit("family", family / "manifest.json")
    expect_audit("同 family 跨 real-dev/real-holdout（SPLIT_FAMILY_OVERLAP）", proc, "fail", ("SPLIT_FAMILY_OVERLAP",))

    # 负样本落入开发侧
    negative = base / "negative"
    write_json(
        negative / "manifest.json",
        split_manifest(
            {"real-dev": ["N-1"], "real-negative": ["N-1"]},
            [split_sample("N-1", family="neg-a", kind="safe")],
        ),
    )
    proc = audit("negative", negative / "manifest.json")
    expect_audit("real-negative 出现在开发侧（SPLIT_NEGATIVE_IN_DEV）", proc, "fail", ("SPLIT_NEGATIVE_IN_DEV",))

    # holdout 漏洞标签未复核
    unreviewed = base / "unreviewed"
    write_access_log(unreviewed)
    write_json(
        unreviewed / "manifest.json",
        split_manifest(
            {"real-dev": ["U-1"], "real-holdout": ["U-2"]},
            [
                split_sample("U-1", family="u-dev", kind="safe"),
                split_sample(
                    "U-2",
                    family="u-holdout",
                    kind="vuln",
                    labels=[holdout_reviewed_label() | {"review": "candidate"}],
                ),
            ],
        ),
    )
    proc = audit("unreviewed", unreviewed / "manifest.json")
    expect_audit("holdout 漏洞标签未复核（HOLDOUT_LABEL_UNREVIEWED）", proc, "fail", ("HOLDOUT_LABEL_UNREVIEWED",))

    # 访问审计日志缺失：仅告警，退出码 0
    no_log = base / "no-log"
    no_log.mkdir(parents=True, exist_ok=True)
    write_json(
        no_log / "manifest.json",
        split_manifest(
            {"real-dev": ["A-1"], "real-holdout": ["A-2"]},
            [
                split_sample("A-1", family="a-dev", kind="vuln", labels=[holdout_reviewed_label()]),
                split_sample("A-2", family="a-holdout", kind="vuln", labels=[holdout_reviewed_label()]),
            ],
        ),
    )
    proc = audit("no-log", no_log / "manifest.json")
    payload = expect_audit("缺少 holdout 访问日志给 warning 且不失败", proc, "warn", ("HOLDOUT_ACCESS_LOG_MISSING",))
    check("访问日志缺失时 status=warn 且退出码 0", proc.returncode == 0, _fmt_proc(proc))

    # family 缺失时按 vendor/model 派生并告警
    derived = base / "derived"
    write_access_log(derived)
    write_json(
        derived / "manifest.json",
        split_manifest(
            {"real-dev": ["V-1"], "real-holdout": ["V-2"]},
            [
                split_sample("V-1", vendor="Acme", model="X1", kind="vuln", labels=[holdout_reviewed_label()]),
                split_sample("V-2", vendor="Beta", model="Y2", kind="vuln", labels=[holdout_reviewed_label()]),
            ],
        ),
    )
    proc = audit("derived", derived / "manifest.json")
    expect_audit("family 缺失时派生并告警（SPLIT_FAMILY_DERIVED）", proc, "warn", ("SPLIT_FAMILY_DERIVED",))

    # family-map 覆盖：vendor/model 相同但映射到不同 family，审计通过
    mapped = base / "mapped"
    write_access_log(mapped)
    write_json(
        mapped / "manifest.json",
        split_manifest(
            {"real-dev": ["M-1"], "real-holdout": ["M-2"]},
            [
                split_sample("M-1", vendor="Acme", model="X1", kind="safe"),
                split_sample("M-2", vendor="Acme", model="X1", kind="safe"),
            ],
        ),
    )
    family_map = base / "family-map.json"
    write_json(family_map, {"M-1": "acme-dev", "M-2": "acme-holdout"})
    proc = audit("mapped", mapped / "manifest.json", "--family-map", family_map)
    expect_audit("--family-map 可覆盖派生 family 避免误报", proc, "pass")

    # synthetic manifest：holdout 未复核只告警，不使 shipped 合成数据集失败
    synthetic = base / "synthetic"
    synthetic.mkdir(parents=True, exist_ok=True)
    write_json(
        synthetic / "manifest.json",
        split_manifest(
            {"dev": ["S-1"], "holdout": ["S-2"]},
            [
                split_sample("S-1", kind="safe"),
                split_sample(
                    "S-2",
                    kind="vuln",
                    labels=[holdout_reviewed_label() | {"review": "needs_review"}],
                ),
            ],
            kind="synthetic",
        ),
    )
    proc = audit("synthetic", synthetic / "manifest.json")
    expect_audit("synthetic manifest 的 holdout 未复核降为 warning", proc, "warn", ("HOLDOUT_LABEL_UNREVIEWED",))


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    global VERBOSE
    configure_stdio()
    parser = argparse.ArgumentParser(
        prog="bench_review_selftest.py",
        description="标签复核（bench_label_review.py）与 Holdout 隔离审计（bench_split_guard.py）自测。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="无参数时运行全部用例；退出码 0 全通过、1 有失败、2 参数错误。",
    )
    parser.add_argument("--verbose", action="store_true", help="失败时打印完整输出")
    args = parser.parse_args(argv)
    VERBOSE = bool(args.verbose)
    for tool in (LABEL_TOOL, SPLIT_TOOL):
        if not tool.is_file():
            print(f"[错误] 缺少被测脚本: {tool}", file=sys.stderr)
            return 2
    try:
        with tempfile.TemporaryDirectory(prefix="bench-review-selftest-") as tmp_name:
            tmp = Path(tmp_name)
            root = tmp / "artifact-root"
            (root / "art").mkdir(parents=True, exist_ok=True)
            (root / "art" / "evil.c").write_text(
                "int main(void) { char buf[8]; gets(buf); return 0; }\n", encoding="utf-8"
            )
            test_help_and_usage(tmp, root)
            test_label_workflow(tmp, root)
            test_label_validate(tmp, root)
            test_split_audit(tmp, root)
    except OSError as exc:
        print(f"[错误] 自测执行失败: {exc}", file=sys.stderr)
        return 2
    print("通过: %d 失败: %d 总断言: %d" % (PASS_COUNT, FAIL_COUNT, TOTAL_COUNT))
    return 0 if FAIL_COUNT == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
