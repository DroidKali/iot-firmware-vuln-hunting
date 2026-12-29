#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""IoT 固件漏洞检测合成基准评测器（bench_eval.py）。

合成边界（必读）
================
assets/bench 下的样本是 100% 手工构造的迷你 rootfs 片段，不含任何真实固件
二进制或厂商代码。它们只用于验证本工具的校验、匹配、指标与基线门禁契约，
不能用来推断真实设备上的 precision/recall/FPR。真实固件基准目前为
real_firmware=pending，补充后必须重新标注并单独报告，不得把本报告当作
真实固件检出率。

真实固件基准契约（R-03）
========================
真实数据使用四个分区：synthetic-dev / real-dev / real-holdout / real-negative。
真实样本除旧的登记字段外，还必须登记端序、原始固件 SHA-256/大小/文件名、
使用限制、解包工具及版本与解包结果摘要、标签 CWE 依据与可复核证据引用；
负样本必须登记 negative_evidence 及其复核人与复核日期。数据集级要求至少两种
真实架构、至少两个厂商、至少一个漏洞样本、至少一个真实负样本，real-dev 与
real-holdout 均非空，Holdout 标签独立复核且不得泄漏到开发集。
--require-real 保持旧的最小登记门禁；--require-real-ready 或 manifest 声明
dataset.real_contract=r03/1.0 时执行完整契约，缺项以 [REAL_*]/[PARTITION_*]
机器可读错误码报出。未达到 READY 时，报告和 JSON 中的 real_metrics 一律标记
为非权威，且不得对外宣称真实固件检出率；没有真实数据时输出
REAL_DATASET_MISSING。合成集与真实集分开计算、分开报告，unknown 标签不强行
计入任何指标。

指标定义
========
- TP：reviewed 标签被至少一个 finding 命中；同一标签最多记一次 TP。
- FP：评测范围内、没有命中任何标签（reviewed 或非 reviewed）的 finding。
  落在 safe 或 hard-negative 样本上的 FP 会进入 FPR 分子；落在漏洞样本上
  但没有标签覆盖的 finding 同样计入 FP。命中同一标签、但因“一标签一 TP”
  未选中为 TP 的重复 finding 不计 FP，单独披露。命中 needs_review/unknown
  标签的 finding 不进入主指标（既不计 TP 也不计 FP），避免未复核标签污染
  precision。
- FN：reviewed 标签没有被任何 finding 命中。
- TN：没有 FP 的 safe 或 hard-negative 样本数（样本级）。
- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)
- F1 = 2 * Precision * Recall / (Precision + Recall)
- FPR = 至少有一个 FP 的负样本数 / 负样本总数
- 漏报率 = FN / (TP + FN) = 1 - Recall

匹配规则
========
finding 与标签的文件路径必须相同，并且满足以下任一条件：
1. finding 的 line 在标签 line 的正负 3 行内；
2. finding 的 symbol 与标签 symbol 归一化后相同；
3. finding 的 pattern / evidence / match / context / snippet / text 等证据文本包含标签 symbol。
findings 先按 file + line + pattern 去重。一个 finding 最多贡献一个 TP；同一
标签只计一次 TP。file 不在 manifest 任何样本中的 finding 计入 out_of_scope，
不进入 P/R/FPR 分母；因 --split 被排除的 finding 单独计入 excluded_by_split。
review 不是 reviewed 的标签在 not_evaluable 中单列，不计入主指标 P/R 分母。
非严格模式会额外计算一个明确标注为非权威的 provisional 指标，把未复核标签
一并计入，用于敏感性分析；--strict 时不计算 provisional。

依赖与编码
==========
仅使用 Python 3.10+ 标准库；所有输入输出均为 UTF-8。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import re
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Optional


SCHEMA_MANIFEST = "bench-manifest/1.0"
SCHEMA_RESULT = "bench-result/1.0"
TOOL_NAME = "bench_eval.py"
TOOL_VERSION = "1.0.0"
ARCH_ORDER = ("mips", "arm", "x86_64", "none")
KIND_ORDER = ("vuln", "safe", "hard-negative")
REVIEW_STATES = ("reviewed", "needs_review", "unknown")
NEGATIVE_KINDS = ("safe", "hard-negative")
SPLIT_ORDER = ("dev", "holdout")
MAX_DETAILS = 200
MAX_PRINT_ISSUES = 80
HEX_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
CWE_RE = re.compile(r"^(?:CWE[-_ ]?)?([0-9]{1,5})$", re.IGNORECASE)

# ---- R-03 真实固件基准契约 -------------------------------------------------
# 真实数据分四区；synthetic-dev 承接全部合成样本。dev/holdout 作为向后兼容的
# 旧划分保留，真实数据按 dev→real-dev、holdout→real-holdout 派生。
SCHEMA_VALIDATION = "bench-validation/1.0"
SCHEMA_READINESS = "bench-real-readiness/1.0"
REAL_CONTRACT_VERSION = "r03/1.0"
PARTITION_ORDER = ("synthetic-dev", "real-dev", "real-holdout", "real-negative")
REAL_PARTITIONS = ("real-dev", "real-holdout", "real-negative")
PARTITION_FAMILY = {
    "synthetic-dev": "synthetic",
    "real-dev": "real",
    "real-holdout": "real",
    "real-negative": "real",
}
# --split 作用域：real-negative 归 holdout 侧（负控制集不参与调参）。
# 注意不要把 synthetic-dev 放进 dev：合成集内部仍按 dev/holdout 划分，
# 否则 `--split dev` 会把合成 holdout 样本一起选进来，破坏旧的窄口径行为。
SPLIT_SCOPE_MAP = {
    "dev": ("dev", "real-dev"),
    "holdout": ("holdout", "real-holdout", "real-negative"),
}
SPLIT_SCOPE_CHOICES = ("all",) + SPLIT_ORDER + PARTITION_ORDER
REAL_ARCHES = ("mips", "arm", "x86_64")
REAL_ENDIANNESS = ("little", "big")
PLACEHOLDER_VALUES = ("", "pending", "unknown", "tbd", "none", "n/a", "na", "-")
REAL_CURATION_FIELDS = ("custodian", "review_process", "reviewed_at")
REAL_SAMPLE_STR_FIELDS = (
    "vendor", "model", "hardware", "firmware_version", "filesystem",
    "source", "license", "acquired_at", "authorization", "endianness",
)
REAL_UNPACK_FIELDS = ("method", "tool", "tool_version", "result")
REAL_LABEL_FIELDS = ("basis", "labeler", "cwe_basis", "evidence_ref")
PARTITION_TO_SPLITS = {
    "synthetic-dev": ("dev", "holdout", "synthetic-dev"),
    "real-dev": ("dev", "real-dev"),
    "real-holdout": ("holdout", "real-holdout"),
    "real-negative": ("holdout", "real-negative"),
}

# CWE 父子关系只登记本评测实际会遇到的常见族。父级列表是直接父级，
# 查询时会递归展开；未登记的 CWE 只做相等比较，不猜测关系。
CWE_PARENTS = {
    "CWE-78": ("CWE-77",),
    "CWE-77": ("CWE-74",),
    "CWE-74": (),
    "CWE-89": ("CWE-74",),
    "CWE-79": ("CWE-74",),
    "CWE-94": ("CWE-74",),
    "CWE-120": ("CWE-119",),
    "CWE-121": ("CWE-120", "CWE-787"),
    "CWE-122": ("CWE-120", "CWE-787"),
    "CWE-125": ("CWE-119",),
    "CWE-787": ("CWE-119",),
    "CWE-119": (),
    "CWE-22": ("CWE-20",),
    "CWE-23": ("CWE-22",),
    "CWE-36": ("CWE-22",),
    "CWE-98": ("CWE-22",),
    "CWE-20": (),
    "CWE-798": ("CWE-522",),
    "CWE-259": ("CWE-798",),
    "CWE-321": ("CWE-798",),
    "CWE-522": (),
    "CWE-287": ("CWE-284",),
    "CWE-306": ("CWE-287", "CWE-284"),
    "CWE-862": ("CWE-284",),
    "CWE-284": (),
    "CWE-918": ("CWE-441",),
    "CWE-441": (),
    "CWE-502": ("CWE-913",),
    "CWE-913": (),
}
CWE_POLICY = "same-or-ancestor-descendant"
CATEGORY_POLICY = "normalized-category-equal"

CATEGORY_ALIASES = {
    "cmd-exec": "command-injection",
    "cmd-execution": "command-injection",
    "command-exec": "command-injection",
    "command-execution": "command-injection",
    "command-injection": "command-injection",
    "os-command-injection": "command-injection",
    "shell-injection": "command-injection",
    "memory": "buffer-overflow",
    "memory-corruption": "buffer-overflow",
    "buffer-overflow": "buffer-overflow",
    "buffer-overflow-classic": "buffer-overflow",
    "strcpy": "buffer-overflow",
    "unsafe-string": "buffer-overflow",
    "path-traversal": "path-traversal",
    "directory-traversal": "path-traversal",
    "traversal": "path-traversal",
    "file-path-traversal": "path-traversal",
    "credential": "hardcoded-credential",
    "credentials": "hardcoded-credential",
    "hardcoded-credential": "hardcoded-credential",
    "hardcoded-password": "hardcoded-credential",
    "config-credential": "hardcoded-credential",
    "auth-credential": "hardcoded-credential",
}


class InputError(Exception):
    """参数、文件或 JSON 读取错误。"""


class FindingsError(Exception):
    """findings 结构错误。"""


@dataclass
class Label:
    id: str
    sample_id: str
    category: str
    file: str
    line: int
    symbol: str
    cwe: str
    severity: str
    evidence: str
    review: str
    raw: dict[str, Any] = field(default_factory=dict)
    matched: bool = False
    matched_finding_index: Optional[int] = None

    @property
    def reviewed(self) -> bool:
        return self.review == "reviewed"


@dataclass
class Sample:
    id: str
    path: str
    sha256: str
    size: int
    files: list[dict[str, Any]]
    arch: str
    kind: str
    source: str
    license: str
    labels: list[Label]
    notes: str
    split: str
    dir: Path
    # 真实基准登记字段；合成集允许留空，--require-real 时逐项强制。
    vendor: str = ""
    model: str = ""
    hardware: str = ""
    firmware_version: str = ""
    filesystem: str = ""
    distribution: dict[str, Any] = field(default_factory=dict)
    unpack: dict[str, Any] = field(default_factory=dict)
    curation: dict[str, Any] = field(default_factory=dict)
    # R-03 真实基准扩展登记；合成集可留空，完整契约下逐项强制。
    partition: str = ""
    endianness: str = ""
    usage_restrictions: str = ""
    original: dict[str, Any] = field(default_factory=dict)
    negative_evidence: str = ""
    negative_evidence_reviewer: str = ""
    negative_evidence_reviewed_at: str = ""
    acquired_at: str = ""
    authorization: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class Bench:
    root: Path
    manifest_path: Path
    sha256: str
    data: dict[str, Any]
    samples: list[Sample]
    by_id: dict[str, Sample]
    splits: dict[str, list[str]]
    issues: list[str]
    warnings: list[str]
    partitions: dict[str, list[str]] = field(default_factory=dict)
    readiness: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    index: int
    raw: dict[str, Any]
    sample: Sample
    file: str
    line: Optional[int]
    offset: Optional[int]
    pattern: str
    text: str
    category: str
    rule_id: str
    title: str
    cwe: str = ""
    symbol: str = ""
    priority: str = ""
    engine: str = ""
    lines: list[int] = field(default_factory=list)
    status: str = ""
    label_id: Optional[str] = None
    reason: str = ""


@dataclass
class EvalOutcome:
    mode: str
    counted_ids: set[str]
    labels: list[Label]
    findings: list[Finding]
    tp: int
    fp: int
    fn: int
    tp_labels: list[Label]
    fn_labels: list[Label]
    fp_findings: list[Finding]
    duplicate_findings: list[Finding]
    unreviewed_findings: list[Finding]
    fp_negative_samples: set[str]
    fp_positive_samples: set[str]
    not_evaluable: list[Label]


def is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def nonempty_str(value: Any) -> Optional[str]:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def norm_path(value: str) -> str:
    """把 Windows/Unix 路径归一化为 posix 相对路径；仅用于匹配。"""
    text = str(value).strip().replace("\\", "/")
    text = re.sub(r"^[A-Za-z]:", "", text)
    text = text.lstrip("/")
    parts: list[str] = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "/".join(parts)


def is_plain_rel(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    text = value.strip().replace("\\", "/")
    if text.startswith("/") or re.match(r"^[A-Za-z]:", text):
        return False
    return all(part not in ("", ".", "..") for part in text.split("/"))


def within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def portable_path(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return str(resolved)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def read_text_lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def safe_div(num: float, den: float) -> Optional[float]:
    if den == 0:
        return None
    return num / den


def round6(value: Optional[float]) -> Optional[float]:
    if value is None:
        return None
    return round(float(value), 6)


def fmt_num(value: Optional[float]) -> str:
    if value is None:
        return "N/A"
    return f"{value:.4f}"


def md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def normalize_category(value: Any) -> str:
    text = str(value).strip().lower().replace("_", "-")
    return CATEGORY_ALIASES.get(text, text or "unknown")


def norm_symbol(value: Any) -> str:
    text = str(value).strip().lower()
    text = re.sub(r"\(.*$", "", text)
    text = re.sub(r"[^a-z0-9_]+", "", text)
    return text


def normalize_cwe(value: Any) -> str:
    """把 CWE-78、cwe_78、78 统一成 CWE-78；无法识别返回空字符串。"""
    if value is None:
        return ""
    text = str(value).strip()
    match = CWE_RE.fullmatch(text)
    if not match:
        return ""
    number = int(match.group(1))
    if number <= 0 or number > 99999:
        return ""
    return f"CWE-{number}"


def cwe_ancestors(value: str) -> set[str]:
    """返回直接和间接父级；未登记的 CWE 只返回自身。"""
    start = normalize_cwe(value)
    result: set[str] = set()
    pending = [start] if start else []
    while pending:
        current = pending.pop()
        for parent in CWE_PARENTS.get(current, ()):
            if parent not in result:
                result.add(parent)
                pending.append(parent)
    return result


def cwe_relation(label_cwe: str, finding_cwe: str) -> tuple[bool, str]:
    """判断标签 CWE 与 finding CWE 是否兼容。

    策略：相等，或任一方向存在祖先/后代关系时兼容。这样 CWE-120 标签可以
    接受更具体的 CWE-121 finding，也允许更宽泛的父级 finding；两者都必须
    与标签类别一致。未登记的关系一律不兼容。任一侧缺失时只按类别匹配，
    并在决策里标记 missing，避免把缺失当成等价。
    """
    left = normalize_cwe(label_cwe)
    right = normalize_cwe(finding_cwe)
    if not left and not right:
        return True, "both-missing"
    if not left:
        return True, "label-missing"
    if not right:
        return True, "finding-missing"
    if left == right:
        return True, "same"
    if left in cwe_ancestors(right):
        return True, "finding-child"
    if right in cwe_ancestors(left):
        return True, "label-child"
    return False, "unrelated"


def category_relation(label_category: str, finding_category: str) -> tuple[bool, str]:
    """类别必须规范化后相等；未知/缺失类别只记录，不冒充已验证。"""
    left = normalize_category(label_category) if label_category else "unknown"
    right = normalize_category(finding_category) if finding_category else "unknown"
    if left == right:
        return True, "same"
    if left == "unknown" or right == "unknown":
        return True, "category-missing"
    return False, "different"


def category_sort_key(value: str) -> tuple[int, str]:
    preferred = [
        "command-injection",
        "buffer-overflow",
        "path-traversal",
        "hardcoded-credential",
    ]
    if value in preferred:
        return (preferred.index(value), value)
    return (len(preferred), value)


def split_sort_key(value: str) -> tuple[int, str]:
    order = SPLIT_ORDER + PARTITION_ORDER
    if value in order:
        return (order.index(value), value)
    return (len(order), value)


def partition_sort_key(value: str) -> tuple[int, str]:
    if value in PARTITION_ORDER:
        return (PARTITION_ORDER.index(value), value)
    return (len(PARTITION_ORDER), value)


def arch_sort_key(value: str) -> tuple[int, str]:
    if value in ARCH_ORDER:
        return (ARCH_ORDER.index(value), value)
    return (len(ARCH_ORDER), value)


def scan_files(root: Path) -> list[str]:
    if not root.is_dir():
        return []
    result: list[str] = []
    for path in root.rglob("*"):
        if path.is_file():
            result.append(path.relative_to(root).as_posix())
    return sorted(result)


def validate_labels(
    raw_labels: Any,
    sample_id: str,
    sample_dir: Path,
    declared_files: set[str],
    line_cache: dict[str, list[str]],
    seen_label_ids: set[str],
    issues: list[str],
    warnings: list[str],
) -> list[Label]:
    labels: list[Label] = []
    if not isinstance(raw_labels, list):
        issues.append(f"[labels] 样本 {sample_id}.labels 必须是数组")
        return labels
    seen_keys: set[tuple[str, int, str, str]] = set()
    for idx, raw in enumerate(raw_labels):
        ctx = f"{sample_id}.labels[{idx}]"
        if not isinstance(raw, dict):
            issues.append(f"[labels] {ctx} 必须是 object")
            continue
        label_id = nonempty_str(raw.get("id"))
        if not label_id:
            issues.append(f"[labels] {ctx}.id 必须是非空字符串")
            label_id = f"UNKNOWN-{sample_id}-{idx}"
        elif label_id in seen_label_ids:
            issues.append(f"[labels] 重复标签 ID: {label_id}")
        else:
            seen_label_ids.add(label_id)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", label_id):
            warnings.append(f"[labels] 标签 ID 建议使用字母数字短横线: {label_id!r}")

        category = nonempty_str(raw.get("category"))
        if not category:
            issues.append(f"[labels] {label_id}.category 必须是非空字符串")
            category = "unknown"
        frel = nonempty_str(raw.get("file"))
        if not frel or not is_plain_rel(frel):
            issues.append(f"[labels] {label_id}.file 必须是不含 .. 的相对路径")
            frel = norm_path(frel) if frel else ""
        else:
            frel = norm_path(frel)
        line = raw.get("line")
        if not is_int(line) or line <= 0:
            issues.append(f"[labels] {label_id}.line 必须是正整数")
            line = 0
        symbol = nonempty_str(raw.get("symbol"))
        if not symbol:
            issues.append(f"[labels] {label_id}.symbol 必须是非空字符串")
            symbol = ""
        cwe = nonempty_str(raw.get("cwe"))
        if not cwe:
            issues.append(f"[labels] {label_id}.cwe 必须是非空字符串")
            cwe = ""
        elif not re.fullmatch(r"CWE-[0-9]+", cwe):
            warnings.append(f"[labels] {label_id}.cwe 格式不是 CWE-数字: {cwe!r}")
        severity = nonempty_str(raw.get("severity"))
        if not severity:
            issues.append(f"[labels] {label_id}.severity 必须是非空字符串")
            severity = ""
        evidence = nonempty_str(raw.get("evidence"))
        if not evidence:
            issues.append(f"[labels] {label_id}.evidence 必须是非空字符串")
            evidence = ""
        review = nonempty_str(raw.get("review"))
        if review not in REVIEW_STATES:
            issues.append(
                f"[labels] {label_id}.review 必须是 {'/'.join(REVIEW_STATES)} 之一，实际 {review!r}"
            )
            review = review or "unknown"

        fpath: Optional[Path] = None
        if frel:
            fpath = (sample_dir / frel).resolve()
            if not within(fpath, sample_dir.resolve()):
                issues.append(f"[labels] {label_id}.file 逃出样本目录: {frel}")
                fpath = None
            elif not fpath.is_file():
                issues.append(f"[labels] {label_id}.file 不存在: {sample_dir.name}/{frel}")
                fpath = None
            elif declared_files and frel not in declared_files:
                issues.append(f"[labels] {label_id}.file 未出现在样本 files[] 中: {frel}")

        if fpath is not None and line > 0:
            try:
                key = str(fpath)
                if key not in line_cache:
                    line_cache[key] = read_text_lines(fpath)
                file_lines = line_cache[key]
            except (OSError, UnicodeDecodeError) as exc:
                issues.append(f"[labels] {label_id} 无法以 UTF-8 读取 {frel}: {exc}")
            else:
                if line > len(file_lines):
                    issues.append(
                        f"[labels] {label_id} line={line} 超出文件行数 {len(file_lines)}: {frel}"
                    )
                else:
                    actual_line = file_lines[line - 1]
                    if evidence and evidence not in actual_line:
                        other = [
                            no + 1
                            for no, value in enumerate(file_lines)
                            if evidence in value
                        ]
                        hint = f"（evidence 实际出现于行 {other}）" if other else ""
                        issues.append(
                            f"[labels] {label_id} evidence 不在 {frel}:{line} 指定行{hint}: {evidence!r}"
                        )
                    if symbol and symbol not in actual_line:
                        warnings.append(
                            f"[labels] {label_id}.symbol={symbol!r} 不在 {frel}:{line} 的文本中"
                        )

        if frel and line > 0:
            key2 = (frel, line, category, symbol)
            if key2 in seen_keys:
                issues.append(f"[labels] {label_id} 与同一文件/行/类别/符号的标签重复")
            seen_keys.add(key2)
        labels.append(
            Label(
                id=label_id,
                sample_id=sample_id,
                category=category,
                file=frel,
                line=line,
                symbol=symbol,
                cwe=cwe,
                severity=severity,
                evidence=evidence,
                review=review,
                raw=raw,
            )
        )
    return labels


REAL_URL_RE = re.compile(r"^https?://", re.IGNORECASE)


def _real_str(raw: dict[str, Any], key: str, ctx: str, issues: list[str]) -> str:
    value = nonempty_str(raw.get(key))
    if not value:
        issues.append(f"{ctx}.{key} 必须是非空字符串（真实基准登记）")
        return ""
    return value


def _real_date(raw: dict[str, Any], key: str, ctx: str, issues: list[str]) -> str:
    value = _real_str(raw, key, ctx, issues)
    if not value:
        return ""
    try:
        date.fromisoformat(value)
    except ValueError:
        issues.append(f"{ctx}.{key} 必须是 ISO 日期（YYYY-MM-DD），实际 {value!r}")
        return ""
    return value


def validate_real_sample(
    raw: dict[str, Any],
    sid: str,
    sample_dir: Path,
    declared: set[str],
    labels: list[Label],
    issues: list[str],
) -> None:
    """校验真实样本的登记信息；只在 --require-real 时调用。

    这些字段是自报元数据，不能证明来源真实；它们的作用是让缺项无法进入
    正式 real 基准，并让复核者能逐项追溯到来源、哈希、解包结果和标签依据。
    """
    ctx = f"[real] 样本 {sid}"
    for key in ("vendor", "model", "hardware", "firmware_version", "filesystem"):
        _real_str(raw, key, ctx, issues)

    kind = nonempty_str(raw.get("kind")) or ""
    if kind in NEGATIVE_KINDS:
        _real_str(raw, "negative_evidence", ctx, issues)
    source = _real_str(raw, "source", ctx, issues)
    if source and not REAL_URL_RE.match(source):
        issues.append(f"{ctx}.source 必须是 http(s) 来源 URL，实际 {source!r}")
    _real_date(raw, "acquired_at", ctx, issues)
    _real_str(raw, "authorization", ctx, issues)

    dist = raw.get("distribution")
    if not isinstance(dist, dict):
        issues.append(f"{ctx}.distribution 必须是 object（allowed/terms）")
        dist = {}
    if not isinstance(dist.get("allowed"), bool):
        issues.append(f"{ctx}.distribution.allowed 必须是布尔值")
    _real_str(dist, "terms", f"{ctx}.distribution", issues)

    unpack = raw.get("unpack")
    if not isinstance(unpack, dict):
        issues.append(f"{ctx}.unpack 必须是 object（method/rootfs/key_files）")
        unpack = {}
    _real_str(unpack, "method", f"{ctx}.unpack", issues)
    rootfs = _real_str(unpack, "rootfs", f"{ctx}.unpack", issues)
    key_files = unpack.get("key_files")
    if not isinstance(key_files, list) or not key_files:
        issues.append(f"{ctx}.unpack.key_files 必须是非空字符串数组")
        key_files = []
    clean_files: list[str] = []
    for idx, item in enumerate(key_files):
        if not isinstance(item, str) or not is_plain_rel(item):
            issues.append(f"{ctx}.unpack.key_files[{idx}] 必须是不含 .. 的相对路径")
            continue
        rel = norm_path(item)
        clean_files.append(rel)
        if rel not in declared:
            issues.append(f"{ctx}.unpack.key_files[{idx}] 未出现在 files[] 中: {rel}")
        if not (sample_dir / rel).is_file():
            issues.append(f"{ctx}.unpack.key_files[{idx}] 文件不存在: {rel}")
    if rootfs and not (sample_dir / rootfs).exists():
        issues.append(f"{ctx}.unpack.rootfs 不存在: {rootfs}")
    if not clean_files:
        issues.append(f"{ctx}.unpack.key_files 至少需要一个有效文件")

    for label in labels:
        lctx = f"{ctx} 标签 {label.id}"
        _real_str(label.raw, "basis", lctx, issues)
        _real_str(label.raw, "labeler", lctx, issues)
        if label.review != "reviewed":
            continue
        reviewer = _real_str(label.raw, "reviewer", lctx, issues)
        _real_date(label.raw, "reviewed_at", lctx, issues)
        labeler = nonempty_str(label.raw.get("labeler")) or ""
        if reviewer and labeler and reviewer == labeler:
            issues.append(f"{lctx}.reviewer 不能与 labeler 相同（复核必须独立）")


def placeholder_value(value: Any) -> bool:
    """占位值（pending/unknown/空串等）不算真实数据已登记。"""
    return str(value if value is not None else "").strip().lower() in PLACEHOLDER_VALUES


def is_iso_date(value: Any) -> bool:
    text = nonempty_str(value)
    if not text:
        return False
    try:
        date.fromisoformat(text)
    except ValueError:
        return False
    return True


def derive_partition(dataset_kind: Any, split_name: str) -> str:
    """把旧 dev/holdout 划分映射到 R-03 四分区；无法判定时返回空串。"""
    kind = str(dataset_kind or "").strip()
    if split_name in PARTITION_ORDER:
        return split_name
    if kind == "real":
        return {"dev": "real-dev", "holdout": "real-holdout"}.get(split_name, "")
    if kind == "synthetic":
        return "synthetic-dev"
    return ""


def sample_matches_scope(sample: Sample, split_scope: str) -> bool:
    """--split 作用域判定；既接受旧 dev/holdout，也接受 R-03 分区名。"""
    if split_scope == "all":
        return True
    if split_scope in PARTITION_ORDER:
        return sample.partition == split_scope
    allowed = SPLIT_SCOPE_MAP.get(split_scope)
    if allowed is not None:
        return sample.split in allowed or sample.partition in allowed
    return sample.split == split_scope


def _r03_check(
    code: str,
    ok: bool,
    detail: str,
    *,
    level: str = "blocking",
    scope: str = "dataset",
    sample: str = "",
    field: str = "",
) -> dict[str, Any]:
    return {
        "code": code,
        "ok": bool(ok),
        "level": level,
        "scope": scope,
        "sample": sample,
        "field": field,
        "detail": detail,
    }


def _readiness_object(
    bench: Bench,
    status: str,
    checks: list[dict[str, Any]],
    real_samples: list[Sample],
    kind: str,
    real_firmware: Any,
) -> dict[str, Any]:
    blocking_codes: list[str] = []
    for check in checks:
        if check["ok"] or check["level"] != "blocking":
            continue
        if check["code"] not in blocking_codes:
            blocking_codes.append(check["code"])
    partition_counts = {
        name: sum(1 for sample in bench.samples if sample.partition == name)
        for name in PARTITION_ORDER
    }
    notes = {
        "READY": "真实基准契约就绪；指标仍属自报元数据，报告必须附可复现记录与独立复核信息。",
        "NOT_READY": "真实基准尚未就绪：real_metrics 只能作为内部排查数据，不得作为权威真实检出率。",
        "REAL_DATASET_MISSING": "没有真实固件数据（REAL_DATASET_MISSING）：不得宣称真实厂商固件漏洞检出率。",
    }
    data = bench.data if isinstance(bench.data, dict) else {}
    dataset = data.get("dataset") if isinstance(data.get("dataset"), dict) else {}
    return {
        "schema": SCHEMA_READINESS,
        "status": status,
        "ready": status == "READY",
        "dataset_kind": kind or "unknown",
        "real_firmware": real_firmware,
        "real_contract": dataset.get("real_contract"),
        "real_samples": len(real_samples),
        "partitions": partition_counts,
        "checks": checks,
        "blocking_codes": blocking_codes,
        "blocking_count": sum(
            1 for check in checks if not check["ok"] and check["level"] == "blocking"
        ),
        "unknown_label_policy": "review 不是 reviewed 的标签不进入任何 P/R/FPR 分母",
        "note": notes.get(status, ""),
    }


def assess_real_readiness(bench: Bench) -> dict[str, Any]:
    """R-03 真实基准就绪检查（只读；不追加 issues）。

    返回机器可读 readiness：status ∈ READY / NOT_READY / REAL_DATASET_MISSING，
    逐项 checks 带错误码，供 --require-real-ready 与报告/JSON 使用。
    这些字段都是自报元数据：就绪只表示登记完整，不表示内容已被第三方鉴证。
    """
    dataset = bench.data.get("dataset") if isinstance(bench.data, dict) else None
    dataset = dataset if isinstance(dataset, dict) else {}
    kind = str(dataset.get("kind") or "").strip()
    real_firmware = dataset.get("real_firmware")
    real_samples = [sample for sample in bench.samples if sample.partition in REAL_PARTITIONS]
    checks: list[dict[str, Any]] = []

    if kind != "real":
        checks.append(_r03_check(
            "REAL_DATASET_MISSING",
            False,
            f"dataset.kind={kind or '缺失'}，只登记了合成集；没有真实固件样本，"
            "不得计算或宣称真实厂商固件漏洞检出率",
        ))
        return _readiness_object(
            bench, "REAL_DATASET_MISSING", checks, real_samples, kind, real_firmware
        )

    if placeholder_value(real_firmware):
        checks.append(_r03_check(
            "REAL_DATASET_MISSING",
            False,
            f"dataset.real_firmware 仍为占位值 {real_firmware!r}；真实固件基准尚未建立",
        ))

    # ---- 数据集级：复核流程、架构/厂商覆盖、样本类型与分区完整性 ----
    curation = dataset.get("curation") if isinstance(dataset.get("curation"), dict) else {}
    missing_curation = [
        key for key in REAL_CURATION_FIELDS if not nonempty_str(curation.get(key))
    ]
    if "reviewed_at" not in missing_curation and not is_iso_date(curation.get("reviewed_at")):
        missing_curation.append("reviewed_at(ISO 日期)")
    checks.append(_r03_check(
        "REAL_CURATION_MISSING",
        not missing_curation,
        "dataset.curation 缺少字段: " + ", ".join(missing_curation)
        if missing_curation
        else "dataset.curation 已登记 custodian/review_process/reviewed_at",
        field="curation",
    ))
    real_arches = sorted({sample.arch for sample in real_samples if sample.arch in REAL_ARCHES})
    checks.append(_r03_check(
        "REAL_ARCH_COVERAGE_INSUFFICIENT",
        len(real_arches) >= 2,
        f"真实架构覆盖 {real_arches}（要求至少 2 种，候选 {list(REAL_ARCHES)}）",
        field="arch",
    ))
    vendors = sorted({
        nonempty_str(sample.vendor) for sample in real_samples if nonempty_str(sample.vendor)
    })
    checks.append(_r03_check(
        "REAL_VENDOR_COVERAGE_INSUFFICIENT",
        len(vendors) >= 2,
        f"真实厂商覆盖 {vendors}（要求至少 2 个厂商）",
        field="vendor",
    ))
    vuln_samples = [sample for sample in real_samples if sample.kind == "vuln"]
    checks.append(_r03_check(
        "REAL_VULN_SAMPLES_MISSING",
        bool(vuln_samples),
        "真实基准没有漏洞样本" if not vuln_samples else f"真实漏洞样本 {len(vuln_samples)} 个",
        field="kind",
    ))
    negative_samples = [sample for sample in real_samples if sample.kind in NEGATIVE_KINDS]
    checks.append(_r03_check(
        "REAL_NEGATIVE_SAMPLES_MISSING",
        bool(negative_samples),
        "真实基准没有真实负样本（safe/hard-negative）"
        if not negative_samples
        else f"真实负样本 {len(negative_samples)} 个",
        field="kind",
    ))
    if not real_samples:
        checks.append(_r03_check(
            "REAL_SAMPLES_MISSING",
            False,
            "dataset.kind=real 但没有任何 real-* 分区样本",
            scope="partition",
            field="partitions",
        ))
    dev_ids = set(bench.splits.get("dev", [])) | set(bench.splits.get("real-dev", []))
    holdout_ids = set(bench.splits.get("holdout", [])) | set(bench.splits.get("real-holdout", []))
    leakage = sorted(holdout_ids & dev_ids)
    checks.append(_r03_check(
        "REAL_HOLDOUT_LEAKAGE",
        not leakage,
        "Holdout 样本同时出现在开发集: " + ", ".join(leakage)
        if leakage
        else "Holdout 与开发集无交集",
        scope="partition",
        field="splits",
    ))
    for name in ("real-dev", "real-holdout"):
        members = [sample.id for sample in real_samples if sample.partition == name]
        checks.append(_r03_check(
            "REAL_DEV_MISSING" if name == "real-dev" else "REAL_HOLDOUT_MISSING",
            bool(members),
            f"{name} 分区为空（0 个样本）" if not members else f"{name} 分区 {len(members)} 个样本",
            scope="partition",
            field=name,
        ))
    holdout_reviewed = [
        label
        for sample in real_samples
        if sample.partition == "real-holdout"
        for label in sample.labels
        if label.reviewed
    ]
    checks.append(_r03_check(
        "REAL_HOLDOUT_LABEL_MISSING",
        bool(holdout_reviewed),
        "real-holdout 没有 reviewed 标签；Holdout 必须独立复核后才能用于盲测"
        if not holdout_reviewed
        else f"real-holdout 有 {len(holdout_reviewed)} 个 reviewed 标签",
        scope="partition",
        field="real-holdout",
    ))

    # ---- 样本级/标签级：逐项登记字段与独立复核 ----
    for sample in real_samples:
        raw = sample.raw if isinstance(sample.raw, dict) else {}
        sid = sample.id
        if not sample.partition:
            checks.append(_r03_check(
                "REAL_SAMPLE_PARTITION_MISSING", False,
                f"样本 {sid} 没有分区（partition）",
                scope="sample", sample=sid, field="partition",
            ))
        else:
            declared = nonempty_str(raw.get("partition"))
            if declared and declared in PARTITION_TO_SPLITS and sample.split:
                if sample.split not in PARTITION_TO_SPLITS[declared]:
                    checks.append(_r03_check(
                        "REAL_SAMPLE_PARTITION_MISMATCH", False,
                        f"样本 {sid} 的 partition={declared!r} 与划分 {sample.split!r} 不一致",
                        scope="sample", sample=sid, field="partition",
                    ))
        missing_fields = [
            key for key in REAL_SAMPLE_STR_FIELDS if not nonempty_str(raw.get(key))
        ]
        if missing_fields:
            checks.append(_r03_check(
                "REAL_SAMPLE_FIELD_MISSING", False,
                f"样本 {sid} 缺少登记字段: " + ", ".join(missing_fields),
                scope="sample", sample=sid, field=",".join(missing_fields),
            ))
        source = nonempty_str(raw.get("source"))
        if source and not REAL_URL_RE.match(source):
            checks.append(_r03_check(
                "REAL_SAMPLE_SOURCE_INVALID", False,
                f"样本 {sid}.source 必须是 http(s) 来源 URL，实际 {source!r}",
                scope="sample", sample=sid, field="source",
            ))
        if sample.arch not in REAL_ARCHES:
            checks.append(_r03_check(
                "REAL_SAMPLE_ARCH_INVALID", False,
                f"样本 {sid}.arch={sample.arch!r} 不是真实固件架构 {list(REAL_ARCHES)}",
                scope="sample", sample=sid, field="arch",
            ))
        if sample.endianness not in REAL_ENDIANNESS:
            checks.append(_r03_check(
                "REAL_SAMPLE_ENDIANNESS_MISSING", False,
                f"样本 {sid}.endianness={sample.endianness!r}，必须是 little/big",
                scope="sample", sample=sid, field="endianness",
            ))
        original = raw.get("original") if isinstance(raw.get("original"), dict) else {}
        original_problems: list[str] = []
        original_sha256 = nonempty_str(original.get("sha256"))
        if not (original_sha256 and SHA256_RE.match(original_sha256)):
            original_problems.append("sha256")
        size_value = original.get("size")
        if (
            not isinstance(size_value, int)
            or isinstance(size_value, bool)
            or size_value <= 0
        ):
            original_problems.append("size")
        if not nonempty_str(original.get("filename")):
            original_problems.append("filename")
        if original_problems:
            checks.append(_r03_check(
                "REAL_SAMPLE_ORIGINAL_MISSING", False,
                f"样本 {sid}.original 缺少原始固件登记: " + ", ".join(original_problems),
                scope="sample", sample=sid, field="original",
            ))
        if not nonempty_str(raw.get("usage_restrictions")):
            checks.append(_r03_check(
                "REAL_SAMPLE_USAGE_RESTRICTIONS_MISSING", False,
                f"样本 {sid}.usage_restrictions 未登记（使用限制/许可证边界）",
                scope="sample", sample=sid, field="usage_restrictions",
            ))
        unpack = sample.unpack if isinstance(sample.unpack, dict) else {}
        missing_unpack = [key for key in REAL_UNPACK_FIELDS if not nonempty_str(unpack.get(key))]
        if missing_unpack:
            checks.append(_r03_check(
                "REAL_SAMPLE_UNPACK_METADATA_MISSING", False,
                f"样本 {sid}.unpack 缺少工具/版本/结果登记: " + ", ".join(missing_unpack),
                scope="sample", sample=sid, field="unpack",
            ))
        rootfs = nonempty_str(unpack.get("rootfs"))
        if not rootfs or not (sample.dir / rootfs).exists():
            checks.append(_r03_check(
                "REAL_SAMPLE_UNPACK_METADATA_MISSING", False,
                f"样本 {sid}.unpack.rootfs 缺失或不存在: {rootfs!r}",
                scope="sample", sample=sid, field="unpack.rootfs",
            ))
        key_files = unpack.get("key_files")
        if not isinstance(key_files, list) or not key_files:
            checks.append(_r03_check(
                "REAL_SAMPLE_UNPACK_METADATA_MISSING", False,
                f"样本 {sid}.unpack.key_files 必须是非空数组",
                scope="sample", sample=sid, field="unpack.key_files",
            ))
        else:
            declared_files = {str(meta.get("path", "")) for meta in sample.files}
            bad_key_files: list[str] = []
            for item in key_files:
                if not isinstance(item, str) or not is_plain_rel(item):
                    bad_key_files.append(str(item))
                    continue
                rel = norm_path(item)
                if rel not in declared_files or not (sample.dir / rel).is_file():
                    bad_key_files.append(str(item))
            if bad_key_files:
                checks.append(_r03_check(
                    "REAL_SAMPLE_UNPACK_METADATA_MISSING", False,
                    f"样本 {sid}.unpack.key_files 无法在 files[]/磁盘复核: "
                    + ", ".join(bad_key_files),
                    scope="sample", sample=sid, field="unpack.key_files",
                ))
        if sample.kind == "vuln" and not any(label.reviewed for label in sample.labels):
            checks.append(_r03_check(
                "REAL_VULN_LABEL_UNREVIEWED", False,
                f"漏洞样本 {sid} 没有 reviewed 标签（不得计入真实 Recall 分子）",
                scope="sample", sample=sid, field="labels",
            ))
        if sample.kind in NEGATIVE_KINDS:
            if not nonempty_str(raw.get("negative_evidence")):
                checks.append(_r03_check(
                    "REAL_SAMPLE_NEGATIVE_EVIDENCE_MISSING", False,
                    f"真实负样本 {sid} 缺少 negative_evidence（分析证据）",
                    scope="sample", sample=sid, field="negative_evidence",
                ))
            evidence_reviewer = nonempty_str(raw.get("negative_evidence_reviewer"))
            if not evidence_reviewer or not is_iso_date(raw.get("negative_evidence_reviewed_at")):
                checks.append(_r03_check(
                    "REAL_SAMPLE_NEGATIVE_EVIDENCE_UNREVIEWED", False,
                    f"真实负样本 {sid} 的 negative_evidence 缺独立复核人/复核日期",
                    scope="sample", sample=sid, field="negative_evidence_reviewer",
                ))
        for label in sample.labels:
            lraw = label.raw if isinstance(label.raw, dict) else {}
            missing_label = [
                key for key in REAL_LABEL_FIELDS if not nonempty_str(lraw.get(key))
            ]
            if not nonempty_str(label.cwe):
                missing_label.append("cwe")
            if label.reviewed:
                if not nonempty_str(lraw.get("reviewer")):
                    missing_label.append("reviewer")
                if not is_iso_date(lraw.get("reviewed_at")):
                    missing_label.append("reviewed_at")
            if missing_label:
                checks.append(_r03_check(
                    "REAL_LABEL_FIELD_MISSING", False,
                    f"样本 {sid} 标签 {label.id} 缺少字段: " + ", ".join(missing_label),
                    scope="label", sample=sid, field=",".join(missing_label),
                ))
            reviewer = nonempty_str(lraw.get("reviewer"))
            labeler = nonempty_str(lraw.get("labeler"))
            if label.reviewed and reviewer and labeler and reviewer == labeler:
                checks.append(_r03_check(
                    "REAL_LABEL_REVIEW_NOT_INDEPENDENT", False,
                    f"样本 {sid} 标签 {label.id} 的 reviewer 与 labeler 相同（复核必须独立）",
                    scope="label", sample=sid, field="reviewer",
                ))
        if sample.partition == "real-negative" and sample.kind not in NEGATIVE_KINDS:
            checks.append(_r03_check(
                "REAL_NEGATIVE_PARTITION_KIND_MISMATCH", False,
                f"real-negative 分区样本 {sid} 的 kind={sample.kind!r}，必须是 "
                + "/".join(NEGATIVE_KINDS),
                scope="sample", sample=sid, field="kind",
            ))

    blocking_codes = [
        check["code"]
        for check in checks
        if not check["ok"] and check["level"] == "blocking"
    ]
    if placeholder_value(real_firmware) or not real_samples:
        status = "REAL_DATASET_MISSING"
    elif blocking_codes:
        status = "NOT_READY"
    else:
        status = "READY"
    return _readiness_object(bench, status, checks, real_samples, kind, real_firmware)


def validate_manifest(
    manifest_path: Path, require_real: bool = False, require_ready: bool = False
) -> Bench:
    manifest_path = manifest_path.resolve()
    root = manifest_path.parent
    if not manifest_path.is_file():
        raise InputError(f"manifest 文件不存在: {manifest_path}")
    try:
        data = read_json(manifest_path)
    except json.JSONDecodeError as exc:
        raise InputError(f"manifest JSON 解析失败: {exc}") from exc
    except OSError as exc:
        raise InputError(f"manifest 读取失败: {exc}") from exc
    manifest_sha = sha256_file(manifest_path)
    issues: list[str] = []
    warnings: list[str] = []
    splits: dict[str, list[str]] = {"dev": [], "holdout": []}
    samples: list[Sample] = []
    by_id: dict[str, Sample] = {}

    if not isinstance(data, dict):
        issues.append("[schema] manifest 顶层必须是 JSON object")
        return Bench(root, manifest_path, manifest_sha, {}, samples, by_id, splits, issues, warnings)

    if data.get("schema") != SCHEMA_MANIFEST:
        issues.append(
            f"[schema] manifest schema 必须为 {SCHEMA_MANIFEST!r}，实际 {data.get('schema')!r}"
        )
    dataset = data.get("dataset")
    if not isinstance(dataset, dict):
        issues.append("[dataset] 缺少 dataset object")
        dataset = {}
    else:
        for key in ("name", "version", "created", "kind", "license", "description", "real_firmware"):
            value = dataset.get(key)
            if not isinstance(value, str) or not value.strip():
                issues.append(f"[dataset] dataset.{key} 必须是非空字符串")
        kind_value = dataset.get("kind")
        if isinstance(kind_value, str) and kind_value not in ("synthetic", "real"):
            issues.append(f"[dataset] dataset.kind 必须是 synthetic 或 real，实际 {kind_value!r}")
        created = dataset.get("created")
        if isinstance(created, str) and created.strip():
            try:
                date.fromisoformat(created.strip())
            except ValueError:
                issues.append(f"[dataset] dataset.created 不是 ISO 日期: {created!r}")
        if require_real:
            if dataset.get("kind") != "real":
                issues.append(
                    "[dataset] --require-real：dataset.kind 必须为 real，实际 "
                    f"{dataset.get('kind')!r}；真实固件基准尚未建立"
                )
            real_firmware = dataset.get("real_firmware")
            placeholder = str(real_firmware or "").strip().lower()
            if placeholder in ("", "pending", "unknown", "tbd", "none", "n/a"):
                issues.append(
                    "[dataset] --require-real：dataset.real_firmware 仍为占位值 "
                    f"{real_firmware!r}；真实固件基准尚未建立"
                )
            curation = dataset.get("curation")
            if not isinstance(curation, dict):
                issues.append("[dataset] --require-real：dataset.curation 必须是 object")
            else:
                for key in ("custodian", "review_process"):
                    if not nonempty_str(curation.get(key)):
                        issues.append(
                            f"[dataset] --require-real：dataset.curation.{key} 必须是非空字符串"
                        )
                reviewed_at = curation.get("reviewed_at")
                if reviewed_at:
                    try:
                        date.fromisoformat(str(reviewed_at))
                    except ValueError:
                        issues.append(
                            "[dataset] --require-real：dataset.curation.reviewed_at 必须是 ISO 日期"
                        )
    for key in ("rule_version", "tool_version"):
        value = data.get(key)
        if not isinstance(value, str) or not value.strip():
            issues.append(f"[schema] 缺少非空字符串 {key}")

    splits_raw = data.get("splits")
    legacy_mode = True
    partition_mode = False
    if not isinstance(splits_raw, dict):
        issues.append("[splits] 缺少 splits object")
    else:
        # 旧式 dev/holdout 与 R-03 四分区可共存；只用分区键时进入分区模式。
        legacy_mode = any(name in splits_raw for name in SPLIT_ORDER)
        partition_mode = any(name in splits_raw for name in PARTITION_ORDER)
        if not legacy_mode and not partition_mode:
            legacy_mode = True  # 保持旧错误信息：dev/holdout 必填
        names_to_check: list[str] = list(SPLIT_ORDER) if legacy_mode else []
        if partition_mode:
            names_to_check += [name for name in PARTITION_ORDER if name in splits_raw]
        for name in names_to_check:
            value = splits_raw.get(name)
            if not isinstance(value, list) or not value:
                issues.append(f"[splits] splits.{name} 必须是非空数组")
                continue
            cleaned: list[str] = []
            for item in value:
                if not isinstance(item, str) or not item.strip():
                    issues.append(f"[splits] splits.{name} 含非字符串或空 ID")
                    continue
                cleaned.append(item.strip())
            if len(set(cleaned)) != len(cleaned):
                issues.append(f"[splits] splits.{name} 含重复样本 ID")
            splits[name] = cleaned
        known_splits = set(SPLIT_ORDER) | set(PARTITION_ORDER)
        for extra in sorted(set(splits_raw) - known_splits):
            warnings.append(
                f"[splits] 忽略未知 split {extra!r}（仅支持 dev/holdout 与四分区）"
            )

    samples_raw = data.get("samples")
    if not isinstance(samples_raw, list) or not samples_raw:
        issues.append("[samples] samples 必须是非空数组")
        samples_raw = []

    seen_ids: set[str] = set()
    seen_paths: set[str] = set()
    seen_label_ids: set[str] = set()
    line_cache: dict[str, list[str]] = {}

    for idx, raw in enumerate(samples_raw):
        ctx = f"samples[{idx}]"
        if not isinstance(raw, dict):
            issues.append(f"[samples] {ctx} 必须是 object")
            continue
        sid = nonempty_str(raw.get("id"))
        if not sid:
            issues.append(f"[samples] {ctx}.id 必须是非空字符串")
            continue
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", sid):
            issues.append(f"[samples] 样本 ID 不合法（只允许字母数字 . _ -）: {sid!r}")
            continue
        if sid in seen_ids:
            issues.append(f"[samples] 重复样本 ID: {sid}")
        seen_ids.add(sid)
        sample_dir = root / "samples" / sid

        rel = raw.get("path")
        rel_norm = ""
        # 即使 path 非法也要先定义，后续 files[] 的锚点校验会用到；否则会
        # 以 UnboundLocalError 崩溃，而不是给出可读的校验问题。
        expected_prefix = f"samples/{sid}/"
        anchor_abs: Optional[Path] = None
        if not isinstance(rel, str) or not is_plain_rel(rel):
            issues.append(f"[samples] {sid}.path 必须是不含 .. 的相对路径")
        else:
            rel_norm = norm_path(rel)
            if rel_norm in seen_paths:
                issues.append(f"[samples] 重复样本路径: {rel_norm}")
            seen_paths.add(rel_norm)
            if not rel_norm.startswith(expected_prefix):
                issues.append(
                    f"[samples] {sid}.path 必须位于 {expected_prefix} 下，实际 {rel_norm}"
                )
            anchor_abs = (root / rel_norm).resolve()
            if not within(anchor_abs, root):
                issues.append(f"[samples] {sid}.path 逃出 manifest 目录: {rel_norm}")
                anchor_abs = None
            elif not anchor_abs.is_file():
                issues.append(f"[samples] {sid}.path 文件不存在: {rel_norm}")
                anchor_abs = None

        sha = raw.get("sha256")
        sha_ok = isinstance(sha, str) and bool(SHA256_RE.fullmatch(sha.strip()))
        if not sha_ok:
            issues.append(f"[samples] {sid}.sha256 必须是 64 位十六进制字符串")
            sha_norm = ""
        else:
            sha_norm = sha.strip().lower()
        size = raw.get("size")
        size_ok = is_int(size) and size >= 0
        if not size_ok:
            issues.append(f"[samples] {sid}.size 必须是非负整数")
        if anchor_abs is not None:
            actual_sha = sha256_file(anchor_abs)
            actual_size = anchor_abs.stat().st_size
            if sha_ok and actual_sha != sha_norm:
                issues.append(
                    f"[sha256] 样本 {sid} 锚点文件哈希不符: manifest={sha_norm} actual={actual_sha} path={rel_norm}"
                )
            if size_ok and actual_size != size:
                issues.append(
                    f"[size] 样本 {sid} 锚点文件大小不符: manifest={size} actual={actual_size} path={rel_norm}"
                )

        arch = nonempty_str(raw.get("arch"))
        if arch not in ARCH_ORDER:
            issues.append(f"[samples] {sid}.arch 必须是 {'/'.join(ARCH_ORDER)} 之一，实际 {arch!r}")
            arch = arch or "unknown"
        kind = nonempty_str(raw.get("kind"))
        if kind not in KIND_ORDER:
            issues.append(f"[samples] {sid}.kind 必须是 {'/'.join(KIND_ORDER)} 之一，实际 {kind!r}")
            kind = kind or "unknown"
        source = nonempty_str(raw.get("source"))
        if not source:
            issues.append(f"[samples] {sid}.source 必须是非空字符串")
            source = "unknown"
        if dataset.get("kind") == "synthetic" and source != "synthetic":
            warnings.append(f"[samples] {sid}.source={source!r}，合成数据集的样本通常为 synthetic")
        license_value = nonempty_str(raw.get("license"))
        if not license_value:
            issues.append(f"[samples] {sid}.license 必须是非空字符串")
            license_value = ""
        notes = raw.get("notes")
        if not isinstance(notes, str):
            issues.append(f"[samples] {sid}.notes 必须是字符串")
            notes = "" if notes is None else str(notes)

        declared: dict[str, dict[str, Any]] = {}
        files_for_sample: list[dict[str, Any]] = []
        files_raw = raw.get("files")
        if files_raw is None:
            warnings.append(f"[samples] {sid} 未提供 files[]，只能校验锚点文件")
            for frel in scan_files(sample_dir):
                fpath = sample_dir / frel
                files_for_sample.append(
                    {"path": frel, "sha256": sha256_file(fpath), "size": fpath.stat().st_size}
                )
        elif not isinstance(files_raw, list) or not files_raw:
            issues.append(f"[samples] {sid}.files 必须是非空数组")
        else:
            for fi, fmeta in enumerate(files_raw):
                fctx = f"{sid}.files[{fi}]"
                if not isinstance(fmeta, dict):
                    issues.append(f"[samples] {fctx} 必须是 object")
                    continue
                frel_raw = nonempty_str(fmeta.get("path"))
                if not frel_raw or not is_plain_rel(frel_raw):
                    issues.append(f"[samples] {fctx}.path 必须是不含 .. 的相对路径")
                    continue
                frel = norm_path(frel_raw)
                if frel in declared:
                    issues.append(f"[samples] {fctx}.path 重复: {frel}")
                    continue
                fpath = (sample_dir / frel).resolve()
                if not within(fpath, sample_dir.resolve()):
                    issues.append(f"[samples] {fctx}.path 逃出样本目录: {frel}")
                    continue
                if not fpath.is_file():
                    issues.append(f"[samples] {fctx}.path 文件不存在: {frel}")
                    continue
                fsha = fmeta.get("sha256")
                fsize = fmeta.get("size")
                if not isinstance(fsha, str) or not SHA256_RE.fullmatch(fsha.strip()):
                    issues.append(f"[samples] {fctx}.sha256 必须是 64 位十六进制字符串")
                    fsha = ""
                if not is_int(fsize) or fsize < 0:
                    issues.append(f"[samples] {fctx}.size 必须是非负整数")
                    fsize = 0
                actual_sha = sha256_file(fpath)
                actual_size = fpath.stat().st_size
                if fsha and actual_sha != fsha.strip().lower():
                    issues.append(
                        f"[sha256] 样本 {sid} 文件 {frel} 哈希不符: manifest={fsha.strip().lower()} actual={actual_sha}"
                    )
                if fsize and actual_size != fsize:
                    issues.append(
                        f"[size] 样本 {sid} 文件 {frel} 大小不符: manifest={fsize} actual={actual_size}"
                    )
                declared[frel] = fmeta
                files_for_sample.append(
                    {"path": frel, "sha256": actual_sha, "size": actual_size}
                )
            actual_files = set(scan_files(sample_dir))
            missing = sorted(actual_files - set(declared))
            extra = sorted(set(declared) - actual_files)
            if missing:
                issues.append(f"[files] 样本 {sid} 的 files[] 未覆盖实际文件: {missing}")
            if extra:
                issues.append(f"[files] 样本 {sid} 的 files[] 声明了不存在的文件: {extra}")
            anchor_rel = (
                rel_norm[len(expected_prefix):]
                if rel_norm.startswith(expected_prefix)
                else rel_norm
            )
            if anchor_rel and anchor_rel not in declared:
                issues.append(
                    f"[files] 样本 {sid} 的锚点未出现在 files[]: {anchor_rel}"
                )
        files_for_sample.sort(key=lambda item: item["path"])

        labels = validate_labels(
            raw.get("labels"),
            sid,
            sample_dir,
            set(declared),
            line_cache,
            seen_label_ids,
            issues,
            warnings,
        )
        if kind == "vuln" and not any(label.reviewed for label in labels):
            warnings.append(f"[labels] 漏洞样本 {sid} 没有 reviewed 标签")
        if kind in NEGATIVE_KINDS and labels:
            warnings.append(f"[labels] 负样本 {sid} 含标签，评测时按证据匹配，需人工确认语义")
        if require_real and dataset.get("kind") == "real":
            validate_real_sample(raw, sid, sample_dir, set(declared), labels, issues)

        sample = Sample(
            id=sid,
            path=rel_norm,
            sha256=sha_norm,
            size=size if size_ok else 0,
            files=files_for_sample,
            arch=arch,
            kind=kind,
            source=source,
            license=license_value,
            labels=labels,
            notes=notes,
            split="",
            dir=sample_dir,
            vendor=nonempty_str(raw.get("vendor")) or "",
            model=nonempty_str(raw.get("model")) or "",
            hardware=nonempty_str(raw.get("hardware")) or "",
            firmware_version=nonempty_str(raw.get("firmware_version")) or "",
            filesystem=nonempty_str(raw.get("filesystem")) or "",
            distribution=raw.get("distribution") if isinstance(raw.get("distribution"), dict) else {},
            unpack=raw.get("unpack") if isinstance(raw.get("unpack"), dict) else {},
            curation=dataset.get("curation") if isinstance(dataset.get("curation"), dict) else {},
            partition=nonempty_str(raw.get("partition")) or "",
            endianness=nonempty_str(raw.get("endianness")) or "",
            usage_restrictions=nonempty_str(raw.get("usage_restrictions")) or "",
            original=raw.get("original") if isinstance(raw.get("original"), dict) else {},
            negative_evidence=nonempty_str(raw.get("negative_evidence")) or "",
            negative_evidence_reviewer=nonempty_str(raw.get("negative_evidence_reviewer")) or "",
            negative_evidence_reviewed_at=nonempty_str(raw.get("negative_evidence_reviewed_at")) or "",
            acquired_at=nonempty_str(raw.get("acquired_at")) or "",
            authorization=nonempty_str(raw.get("authorization")) or "",
            raw=raw,
        )
        samples.append(sample)
        by_id[sid] = sample

    if require_real and dataset.get("kind") == "real":
        if not any(sample.kind == "vuln" for sample in samples):
            issues.append(
                "[dataset] --require-real：正式基准缺少 vuln 样本"
            )
        if not any(sample.kind in NEGATIVE_KINDS for sample in samples):
            issues.append(
                "[dataset] --require-real：正式基准缺少 safe/hard-negative 负样本"
            )
        for sample in samples:
            if sample.kind == "vuln" and not any(label.reviewed for label in sample.labels):
                issues.append(
                    f"[dataset] --require-real：漏洞样本 {sample.id} 没有 reviewed 标签"
                )

    split_of: dict[str, str] = {}
    assignment_order = [name for name in SPLIT_ORDER + PARTITION_ORDER if name in splits]
    for name in assignment_order:
        for sid in splits.get(name, []):
            if sid not in seen_ids:
                issues.append(f"[splits] splits.{name} 引用了不存在的样本 ID: {sid}")
                continue
            if sid in split_of:
                issues.append(f"[splits] 样本 {sid} 同时出现在 {split_of[sid]} 和 {name}")
                continue
            split_of[sid] = name
    for sample in samples:
        sample.split = split_of.get(sample.id, "")
        if not sample.split:
            issues.append(f"[splits] 样本 {sample.id} 未出现在 dev/holdout 中")
    if legacy_mode:
        for name in SPLIT_ORDER:
            if not splits.get(name):
                issues.append(f"[splits] split {name} 为空")

    # ---- R-03 四分区：显式 partition 优先，否则由旧划分派生 ----
    dataset_kind = dataset.get("kind")
    contract_declared = str(dataset.get("real_contract") or "").strip()
    if contract_declared and contract_declared != REAL_CONTRACT_VERSION:
        warnings.append(
            f"[dataset] 未知 real_contract {contract_declared!r}；"
            f"已知版本 {REAL_CONTRACT_VERSION!r}"
        )
    for sample in samples:
        declared_partition = sample.partition
        if declared_partition and declared_partition not in PARTITION_ORDER:
            issues.append(
                f"[PARTITION_UNKNOWN] 样本 {sample.id}.partition 必须是 "
                f"{'|'.join(PARTITION_ORDER)} 之一，实际 {declared_partition!r}"
            )
            declared_partition = ""
        if not declared_partition:
            declared_partition = derive_partition(dataset_kind, sample.split)
        sample.partition = declared_partition
    partitions: dict[str, list[str]] = {name: [] for name in PARTITION_ORDER}
    for sample in samples:
        if sample.partition:
            partitions[sample.partition].append(sample.id)

    bench = Bench(
        root=root,
        manifest_path=manifest_path,
        sha256=manifest_sha,
        data=data,
        samples=samples,
        by_id=by_id,
        splits=splits,
        issues=issues,
        warnings=warnings,
        partitions=partitions,
        readiness={},
    )
    bench.readiness = assess_real_readiness(bench)
    # --require-real 保持旧的最小登记门禁；完整 R-03 契约由
    # --require-real-ready 触发，或由 manifest 的 dataset.real_contract 显式声明。
    strict_ready = bool(require_ready) or contract_declared == REAL_CONTRACT_VERSION
    if strict_ready:
        for check in bench.readiness.get("checks", []):
            if check.get("level") == "blocking" and not check.get("ok"):
                issues.append(f"[{check['code']}] {check['detail']}")
    return bench


# ---------------------------------------------------------------------------
# findings 读取、路径解析与归一化
# ---------------------------------------------------------------------------
def build_file_index(bench: Bench) -> dict[str, list[tuple[Sample, str]]]:
    index: dict[str, list[tuple[Sample, str]]] = {}
    for sample in bench.samples:
        for meta in sample.files:
            rel = norm_path(meta.get("path", ""))
            if rel:
                index.setdefault(rel, []).append((sample, rel))
    return index


def _lookup_sample_prefix(
    bench: Bench, raw: str
) -> tuple[Optional[Sample], Optional[str]]:
    candidates: list[str] = []
    if raw.startswith("samples/"):
        candidates.append(raw[len("samples/") :])
    marker = "/samples/"
    pos = raw.rfind(marker)
    if pos >= 0:
        candidates.append(raw[pos + len(marker) :])
    for rest_all in candidates:
        sid, sep, rel = rest_all.partition("/")
        if not sep or sid not in bench.by_id:
            continue
        sample = bench.by_id[sid]
        for meta in sample.files:
            if norm_path(meta.get("path", "")) == rel:
                return sample, rel
    return None, None


def resolve_file(
    bench: Bench, index: dict[str, list[tuple[Sample, str]]], filename: str
) -> tuple[Optional[Sample], str, str]:
    raw = norm_path(filename)
    if not raw:
        return None, "", "empty"
    exact = index.get(raw, [])
    if len(exact) == 1:
        return exact[0][0], exact[0][1], "exact"
    if len(exact) > 1:
        return None, raw, "ambiguous"
    sample, rel = _lookup_sample_prefix(bench, raw)
    if sample is not None and rel is not None:
        return sample, rel, "sample-prefix"
    candidates: dict[tuple[str, str], Sample] = {}
    for key, entries in index.items():
        if raw == key or raw.endswith("/" + key):
            for sample_item, rel_item in entries:
                candidates[(sample_item.id, rel_item)] = sample_item
    if len(candidates) == 1:
        sid, rel = next(iter(candidates))
        return candidates[(sid, rel)], rel, "suffix"
    if len(candidates) > 1:
        return None, raw, "ambiguous"
    return None, raw, "out-of-scope"


def load_findings(path: Path) -> tuple[list[dict[str, Any]], str, dict[str, Any]]:
    if not path.is_file():
        raise FindingsError(f"findings 文件不存在: {path}")
    digest = sha256_file(path)
    try:
        data = read_json(path)
    except json.JSONDecodeError as exc:
        raise FindingsError(f"findings JSON 解析失败: {exc}") from exc
    except OSError as exc:
        raise FindingsError(f"findings 读取失败: {exc}") from exc
    meta: dict[str, Any] = {}
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        items = data.get("findings")
        if items is None and isinstance(data.get("results"), list):
            items = data["results"]
        if not isinstance(items, list):
            raise FindingsError("findings JSON 缺少 findings 数组")
        for key in ("tool", "schema", "version", "rule_version", "rules_source", "target"):
            value = data.get(key)
            if isinstance(value, (str, int, float)) and str(value).strip():
                meta[key] = value
    else:
        raise FindingsError("findings 顶层必须是 object 或数组")
    result: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise FindingsError(f"findings[{idx}] 必须是 object")
        result.append(item)
    return result, digest, meta


def parse_location(raw: dict[str, Any]) -> tuple[Optional[int], Optional[int]]:
    line: Optional[int] = None
    offset: Optional[int] = None
    raw_line = raw.get("line")
    if is_int(raw_line) and raw_line > 0:
        line = raw_line
    elif isinstance(raw_line, str) and raw_line.strip().isdigit():
        line = int(raw_line.strip())
    loc = raw.get("location")
    if line is None:
        if is_int(loc) and loc > 0:
            line = loc
        elif isinstance(loc, str):
            text = loc.strip()
            if text.isdigit():
                line = int(text)
            elif HEX_RE.fullmatch(text):
                try:
                    offset = int(text, 16)
                except ValueError:
                    pass

    raw_offset = raw.get("offset")
    if is_int(raw_offset) and raw_offset >= 0:
        offset = raw_offset
    elif isinstance(raw_offset, str) and raw_offset.strip():
        text = raw_offset.strip()
        try:
            offset = int(text, 16) if HEX_RE.fullmatch(text) else int(text, 10)
        except ValueError:
            pass
    return line, offset


def extract_symbol(raw: dict[str, Any]) -> str:
    for key in ("symbol", "function", "sink"):
        value = nonempty_str(raw.get(key))
        if value:
            return value
    parts: list[str] = []
    # 只从真实证据文本推断 symbol；title/rule_id 是元数据，不能当成漏洞证据。
    for key in ("pattern", "match", "evidence", "context", "snippet", "text"):
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(value.strip())
    text = "\n".join(parts)
    for name in (
        "strcpy",
        "strcat",
        "sprintf",
        "gets",
        "system",
        "popen",
        "shell_exec",
        "passthru",
        "eval",
        "exec",
        "cat",
    ):
        if re.search(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])", text, re.I):
            return name
    return ""


def finding_line_numbers(
    finding: Finding, byte_cache: dict[tuple[str, str], Optional[bytes]]
) -> tuple[list[int], bool]:
    if finding.line is not None and finding.line > 0:
        return [finding.line], False
    if finding.offset is None or finding.offset < 0:
        return [], False
    key = (finding.sample.id, finding.file)
    if key not in byte_cache:
        path = finding.sample.dir / finding.file
        try:
            byte_cache[key] = path.read_bytes()
        except OSError:
            byte_cache[key] = None
    blob = byte_cache[key]
    if blob is None or finding.offset > len(blob):
        return [], False
    return [blob[: finding.offset].count(b"\n") + 1], True


def normalize_findings(
    raw_items: list[dict[str, Any]], bench: Bench
) -> tuple[list[Finding], list[dict[str, Any]], int]:
    index = build_file_index(bench)
    findings: list[Finding] = []
    out_of_scope: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    deduplicated = 0

    for idx, raw in enumerate(raw_items):
        file_value = raw.get("file") or raw.get("file_path") or raw.get("path")
        if not isinstance(file_value, str) or not file_value.strip():
            out_of_scope.append(
                {"index": idx, "file": None, "reason": "missing-file"}
            )
            continue
        sample, rel, how = resolve_file(bench, index, file_value)
        if sample is None:
            reason = "ambiguous-relpath" if how == "ambiguous" else "file-not-in-manifest"
            out_of_scope.append(
                {"index": idx, "file": str(file_value), "reason": reason}
            )
            continue
        line, offset = parse_location(raw)
        pattern = (
            nonempty_str(raw.get("pattern"))
            or nonempty_str(raw.get("rule_id"))
            or nonempty_str(raw.get("match"))
            or "(unknown)"
        )
        pattern = pattern[:300]
        rule_id = nonempty_str(raw.get("rule_id")) or nonempty_str(raw.get("rule")) or ""
        title = nonempty_str(raw.get("title")) or ""
        symbol = extract_symbol(raw)
        category = normalize_category(
            raw.get("category") if raw.get("category") is not None else raw.get("type")
        )
        cwe = normalize_cwe(
            raw.get("cwe") if raw.get("cwe") is not None else raw.get("cwe_id")
        )
        priority = nonempty_str(raw.get("priority")) or ""
        engine = nonempty_str(raw.get("engine")) or ""
        # pattern/evidence 是匹配依据；context/snippet 是扫描器给出的源码证据。
        # title/rule_id/description 是元数据，不参与“文本包含 symbol”匹配。
        text_parts: list[str] = []
        for key in ("pattern", "evidence", "match", "context", "snippet", "text"):
            value = raw.get(key)
            if isinstance(value, str) and value.strip():
                text_parts.append(value.strip())
        text = "\n".join(dict.fromkeys(text_parts))
        line_key: Any = line if line is not None else offset
        dedupe_key = (sample.id, rel, line_key, pattern)
        if dedupe_key in seen:
            deduplicated += 1
            continue
        seen.add(dedupe_key)
        findings.append(
            Finding(
                index=idx,
                raw=raw,
                sample=sample,
                file=rel,
                line=line,
                offset=offset,
                pattern=pattern,
                text=text,
                category=category,
                rule_id=rule_id,
                title=title,
                cwe=cwe,
                symbol=symbol,
                priority=priority,
                engine=engine,
            )
        )
    return findings, out_of_scope, deduplicated


# ---------------------------------------------------------------------------
# 匹配与指标
# ---------------------------------------------------------------------------
def get_text_lines(
    bench: Bench, sample_id: str, rel: str, cache: dict[tuple[str, str], list[str]]
) -> list[str]:
    key = (sample_id, rel)
    if key not in cache:
        sample = bench.by_id.get(sample_id)
        if sample is None:
            cache[key] = []
        else:
            try:
                cache[key] = read_text_lines(sample.dir / rel)
            except (OSError, UnicodeDecodeError):
                cache[key] = []
    return cache[key]


def evaluate_match(finding: Finding, label: Label) -> dict[str, Any]:
    """按定位、类型、证据三阶段判定一个 label/finding 对。

    定位：同一文件且 finding 行号与标签行号相差不超过 3 行。
    类型：规范化类别相等，且 CWE 相等或存在已登记的父子关系。
    证据：符号名相等，或标签符号出现在 finding 的 pattern/evidence/text 中。

    匹配条件为：同一样本/文件，类型通过，且定位或证据至少一项通过。
    缺 CWE 或类别只记录为 missing，不会被当成“已验证等价”。
    """
    result: dict[str, Any] = {
        "label_id": label.id,
        "sample_id": label.sample_id,
        "finding_index": finding.index,
        "file": label.file,
        "label_line": label.line,
        "finding_line": finding.line,
        "label_category": normalize_category(label.category),
        "finding_category": normalize_category(finding.category),
        "label_cwe": normalize_cwe(label.cwe),
        "finding_cwe": normalize_cwe(finding.cwe),
        "line_distance": None,
        "location_ok": False,
        "symbol_ok": False,
        "text_ok": False,
        "evidence_ok": False,
        "category_ok": False,
        "category_relation": "not-compared",
        "cwe_ok": False,
        "cwe_relation": "not-compared",
        "type_ok": False,
        "matched": False,
        "reason": "",
    }
    if finding.sample.id != label.sample_id or finding.file != label.file:
        result["reason"] = "样本或文件不一致"
        return result

    if label.line > 0 and finding.lines:
        distance = min(abs(number - label.line) for number in finding.lines)
        result["line_distance"] = distance
        result["location_ok"] = distance <= 3

    fsym = norm_symbol(finding.symbol)
    lsym = norm_symbol(label.symbol)
    result["symbol_ok"] = bool(fsym and lsym and fsym == lsym)
    result["text_ok"] = bool(
        lsym and (lsym in norm_symbol(finding.pattern) or lsym in norm_symbol(finding.text))
    )
    result["evidence_ok"] = result["symbol_ok"] or result["text_ok"]

    result["category_ok"], result["category_relation"] = category_relation(
        label.category, finding.category
    )
    result["cwe_ok"], result["cwe_relation"] = cwe_relation(label.cwe, finding.cwe)
    result["type_ok"] = result["category_ok"] and result["cwe_ok"]

    if not result["category_ok"]:
        result["reason"] = (
            f"类型不兼容：类别 {normalize_category(label.category)} != "
            f"{normalize_category(finding.category)}"
        )
    elif not result["cwe_ok"]:
        result["reason"] = (
            f"类型不兼容：CWE {normalize_cwe(label.cwe) or '缺失'} 与 "
            f"{normalize_cwe(finding.cwe) or '缺失'} 无等价/父子关系"
        )
    elif not (result["location_ok"] or result["evidence_ok"]):
        result["reason"] = (
            f"定位与符号证据均不匹配（行差 {result['line_distance']}，"
            f"符号 {label.symbol or '缺失'!r}）"
        )
    else:
        result["matched"] = True
        stages = []
        if result["location_ok"]:
            stages.append("定位")
        if result["evidence_ok"]:
            stages.append("证据")
        result["reason"] = "匹配通过：" + "+".join(stages) + "；类型通过"
    return result


def finding_matches_label(
    finding: Finding, label: Label, label_lines: Optional[list[str]] = None
) -> bool:
    """兼容旧调用：返回三阶段判定的最终布尔结果。"""
    return bool(evaluate_match(finding, label)["matched"])


def _candidate_rank(label: Label, decision: dict[str, Any]) -> tuple[Any, ...]:
    """同一标签多个候选时按确定性顺序选：定位优先、符号优先、行差小、索引小。"""
    distance = decision.get("line_distance")
    if not isinstance(distance, int):
        distance = 10**9
    return (
        0 if decision.get("location_ok") else 1,
        0 if decision.get("symbol_ok") else 1,
        0 if decision.get("text_ok") else 1,
        distance,
        decision.get("finding_index"),
    )


def match_labels(
    bench: Bench, findings: list[Finding], labels: list[Label]
) -> tuple[dict[tuple[str, str], list[Finding]], dict[tuple[str, str], list[dict[str, Any]]]]:
    """返回接受匹配和每个标签的全部同文件判定，供报告披露未匹配原因。"""
    text_cache: dict[tuple[str, str], list[str]] = {}
    byte_cache: dict[tuple[str, str], Optional[bytes]] = {}
    for finding in findings:
        lines, _derived = finding_line_numbers(finding, byte_cache)
        finding.lines = lines
    matches: dict[tuple[str, str], list[Finding]] = {}
    decisions: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for label in labels:
        key = (label.sample_id, label.id)
        matches[key] = []
        decisions[key] = []
        get_text_lines(bench, label.sample_id, label.file, text_cache)
        for finding in findings:
            if finding.sample.id != label.sample_id or finding.file != label.file:
                continue
            decision = evaluate_match(finding, label)
            decisions[key].append(decision)
            if decision["matched"]:
                matches[key].append(finding)
        matches[key].sort(
            key=lambda item: _candidate_rank(
                label,
                next(
                    decision
                    for decision in decisions[key]
                    if decision["finding_index"] == item.index
                ),
            )
        )
    return matches, decisions


def explain_unmatched(
    label: Label, decisions: list[dict[str, Any]], candidate_count: int
) -> str:
    """为 FN 生成可审计原因：无候选、类型拒绝、定位/证据不足或被占用。"""
    if not decisions:
        return "同一文件没有 finding 候选"
    if candidate_count:
        return "存在候选 finding，但候选已被其他标签占用（同一 finding 最多贡献一个 TP）"
    type_rejected = [decision for decision in decisions if not decision["type_ok"]]
    if type_rejected:
        first = type_rejected[0]
        return (
            f"{len(type_rejected)}/{len(decisions)} 条候选类型不兼容；首条："
            + str(first.get("reason") or "类型不兼容")
        )
    return (
        f"{len(decisions)} 条候选类型通过，但定位（行差>3）与符号/文本证据均不足"
    )


def build_cases(
    bench: Bench,
    labels: list[Label],
    matches: dict[tuple[str, str], list[Finding]],
) -> tuple[list[dict[str, Any]], set[int]]:
    cases: list[dict[str, Any]] = []
    tp_ids: set[int] = set()
    # 标签顺序固定为 sample/file/line/id；候选顺序由 match_labels 的确定性
    # 排序给出。这样同一 finding 被多个标签竞争时，TP 归属不依赖输入顺序。
    for label in sorted(labels, key=lambda item: (item.sample_id, item.file, item.line, item.id)):
        sample = bench.by_id.get(label.sample_id)
        if sample is None:
            continue
        candidates = list(matches.get((label.sample_id, label.id), []))
        # 一对一匹配：一个 finding 最多贡献一个 TP，避免两个相邻标签把同一个
        # finding 重复算成两个 TP（那会虚高 recall）。
        chosen = next((item for item in candidates if item.index not in tp_ids), None)
        if chosen is not None:
            tp_ids.add(chosen.index)
            label.matched = True
            label.matched_finding_index = chosen.index
            cases.append(
                {
                    "label": label,
                    "sample": sample,
                    "tp": True,
                    "candidate_count": len(candidates),
                    "finding": chosen,
                }
            )
        else:
            label.matched = False
            label.matched_finding_index = None
            cases.append(
                {
                    "label": label,
                    "sample": sample,
                    "tp": False,
                    "candidate_count": len(candidates),
                    "finding": None,
                }
            )
    return cases, tp_ids


def collect_fp_cases(
    findings: list[Finding], negatives: list[Sample], covered_ids: set[int]
) -> list[dict[str, Any]]:
    """收集评测范围内的 FP。

    covered_ids 是所有标签（含未复核）命中过的 finding；这些 finding 已经
    有标签证据，不能因为“一标签一 TP”的分配顺序而被误判为 FP。
    """
    negative_ids = {sample.id for sample in negatives}
    result: list[dict[str, Any]] = []
    for finding in findings:
        if finding.index in covered_ids:
            continue
        if finding.sample.id in negative_ids:
            reason = "负样本中未命中任何标签"
        else:
            reason = "漏洞样本中未命中任何标签"
        result.append(
            {
                "finding": finding,
                "sample": finding.sample,
                "reason": reason,
            }
        )
    return result


def compute_metrics(
    cases: list[dict[str, Any]], fp_cases: list[dict[str, Any]], negatives: list[Sample]
) -> dict[str, Any]:
    tp = sum(1 for case in cases if case["tp"])
    fn = len(cases) - tp
    fp = len(fp_cases)
    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    negative_ids = {sample.id for sample in negatives}
    flagged = {
        case["finding"].sample.id
        for case in fp_cases
        if case["finding"].sample.id in negative_ids
    }
    tn = max(0, len(negatives) - len(flagged))
    fpr = safe_div(len(flagged), len(negatives))
    fnr = safe_div(fn, tp + fn)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "positive_labels": tp + fn,
        "negative_samples": len(negatives),
        "negative_samples_flagged": len(flagged),
        "precision": round6(precision),
        "recall": round6(recall),
        "f1": round6(f1),
        "fpr": round6(fpr),
        "fnr": round6(fnr),
    }


def group_metrics(
    cases: list[dict[str, Any]],
    fp_cases: list[dict[str, Any]],
    negatives: list[Sample],
    key_func: Any,
    sort_key: Any,
    fp_key_func: Optional[Any] = None,
    negative_key_func: Optional[Any] = None,
) -> list[dict[str, Any]]:
    keys: set[str] = set()
    for case in cases:
        keys.add(str(key_func(case)))
    if fp_key_func is not None:
        for case in fp_cases:
            keys.add(str(fp_key_func(case)))
    if negative_key_func is not None:
        for sample in negatives:
            keys.add(str(negative_key_func(sample)))
    rows: list[dict[str, Any]] = []
    for key in sorted(keys, key=sort_key):
        sub_cases = [case for case in cases if str(key_func(case)) == key]
        if fp_key_func is None:
            sub_fps = list(fp_cases)
        else:
            sub_fps = [case for case in fp_cases if str(fp_key_func(case)) == key]
        if negative_key_func is None:
            sub_negatives = list(negatives)
        else:
            sub_negatives = [
                sample
                for sample in negatives
                if str(negative_key_func(sample)) == key
            ]
        if not sub_cases and not sub_negatives and not sub_fps:
            continue
        metrics = compute_metrics(sub_cases, sub_fps, sub_negatives)
        rows.append({"key": key, **metrics})
    return rows


def macro_metrics(groups: list[dict[str, Any]]) -> dict[str, Any]:
    positive_groups = [group for group in groups if group["positive_labels"] > 0]
    negative_groups = [group for group in groups if group["negative_samples"] > 0]

    def mean_of(field: str, source: list[dict[str, Any]], zero_if_undefined: bool = False) -> Optional[float]:
        values = []
        for group in source:
            value = group.get(field)
            if value is None:
                if zero_if_undefined:
                    values.append(0.0)
            else:
                values.append(value)
        if not values:
            return None
        return round6(sum(values) / len(values))

    return {
        "groups_with_positive": len(positive_groups),
        "groups_with_negative": len(negative_groups),
        # 某类别没有 TP/FP 时 precision/F1 在数学上未定义；macro 按 0 计入，
        # 避免把“没有可判定的正例”误算成满分，抬高总体质量。
        "precision": mean_of("precision", positive_groups, zero_if_undefined=True),
        "recall": mean_of("recall", positive_groups),
        "f1": mean_of("f1", positive_groups, zero_if_undefined=True),
        "fpr": mean_of("fpr", negative_groups),
        "fnr": mean_of("fnr", positive_groups),
    }


def label_detail(label: Label, sample: Sample, **extra: Any) -> dict[str, Any]:
    result = {
        "label_id": label.id,
        "sample_id": label.sample_id,
        "split": sample.split,
        "arch": sample.arch,
        "kind": sample.kind,
        "category": label.category,
        "file": label.file,
        "line": label.line,
        "symbol": label.symbol,
        "cwe": label.cwe,
        "severity": label.severity,
        "evidence": label.evidence,
        "review": label.review,
    }
    result.update(extra)
    return result


def finding_detail(finding: Finding, **extra: Any) -> dict[str, Any]:
    result = {
        "index": finding.index,
        "sample_id": finding.sample.id,
        "sample_kind": finding.sample.kind,
        "arch": finding.sample.arch,
        "split": finding.sample.split,
        "file": finding.file,
        "line": finding.line,
        "offset": finding.offset,
        "pattern": finding.pattern,
        "category": finding.category,
        "cwe": finding.cwe,
        "rule_id": finding.rule_id,
        "priority": finding.priority,
        "engine": finding.engine,
        "symbol": finding.symbol,
    }
    result.update(extra)
    return result


def detail_block(items: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "count": len(items),
        "limit": MAX_DETAILS,
        "truncated": len(items) > MAX_DETAILS,
        "items": items[:MAX_DETAILS],
    }


def evaluate_slice(
    bench: Bench, all_findings: list[Finding], split_scope: str, strict: bool
) -> dict[str, Any]:
    selected_samples = [
        sample for sample in bench.samples if sample_matches_scope(sample, split_scope)
    ]
    sample_ids = {sample.id for sample in selected_samples}
    findings = [finding for finding in all_findings if finding.sample.id in sample_ids]
    labels = [label for sample in selected_samples for label in sample.labels]
    reviewed = [label for label in labels if label.reviewed]
    pending = [label for label in labels if not label.reviewed]
    negatives = [sample for sample in selected_samples if sample.kind in NEGATIVE_KINDS]
    matches, match_decisions = match_labels(bench, findings, labels)
    match_pairs = [decision for rows in match_decisions.values() for decision in rows]
    match_stats = {
        "pairs": len(match_pairs),
        "matched": sum(1 for decision in match_pairs if decision["matched"]),
        "rejected_by_type": sum(
            1 for decision in match_pairs if not decision["type_ok"]
        ),
        "rejected_by_location_evidence": sum(
            1 for decision in match_pairs
            if decision["type_ok"] and not decision["matched"]
        ),
    }

    cases, tp_ids = build_cases(bench, reviewed, matches)
    # 所有标签（含未复核）命中的 finding 都已有标签证据；重复命中不能被
    # 当成 FP，否则同一漏洞的多条规则输出会虚增误报。
    covered_ids = {
        finding.index
        for candidates in matches.values()
        for finding in candidates
    }
    fp_cases = collect_fp_cases(findings, negatives, covered_ids)
    micro = compute_metrics(cases, fp_cases, negatives)

    by_category = group_metrics(
        cases,
        fp_cases,
        negatives,
        lambda case: normalize_category(case["label"].category),
        category_sort_key,
        fp_key_func=lambda case: normalize_category(case["finding"].category),
    )
    by_arch = group_metrics(
        cases,
        fp_cases,
        negatives,
        lambda case: case["sample"].arch,
        arch_sort_key,
        fp_key_func=lambda case: case["sample"].arch,
        negative_key_func=lambda sample: sample.arch,
    )
    by_split = group_metrics(
        cases,
        fp_cases,
        negatives,
        lambda case: case["sample"].split,
        split_sort_key,
        fp_key_func=lambda case: case["sample"].split,
        negative_key_func=lambda sample: sample.split,
    )
    by_filesystem = group_metrics(
        cases,
        fp_cases,
        negatives,
        lambda case: case["sample"].filesystem or "unknown",
        str,
        fp_key_func=lambda case: case["sample"].filesystem or "unknown",
        negative_key_func=lambda sample: sample.filesystem or "unknown",
    )
    by_vendor = group_metrics(
        cases,
        fp_cases,
        negatives,
        lambda case: case["sample"].vendor or "unknown",
        str,
        fp_key_func=lambda case: case["sample"].vendor or "unknown",
        negative_key_func=lambda sample: sample.vendor or "unknown",
    )
    by_partition = group_metrics(
        cases,
        fp_cases,
        negatives,
        lambda case: case["sample"].partition or "unknown",
        partition_sort_key,
        fp_key_func=lambda case: case["sample"].partition or "unknown",
        negative_key_func=lambda sample: sample.partition or "unknown",
    )
    macro = macro_metrics(by_category)

    # 合成/真实两族分开算指标：匹配只做一次，这里只按分区重新分组，
    # 避免真实与合成样本混在同一个 precision/recall 里。
    families: dict[str, Any] = {}
    for family in ("synthetic", "real"):
        family_samples = [
            sample
            for sample in selected_samples
            if PARTITION_FAMILY.get(sample.partition) == family
        ]
        if not family_samples:
            families[family] = {"present": False, "samples": 0, "metrics": None}
            continue
        family_cases = [
            case
            for case in cases
            if PARTITION_FAMILY.get(case["sample"].partition) == family
        ]
        family_fp_cases = [
            case
            for case in fp_cases
            if PARTITION_FAMILY.get(case["finding"].sample.partition) == family
        ]
        family_negatives = [
            sample
            for sample in negatives
            if PARTITION_FAMILY.get(sample.partition) == family
        ]
        families[family] = {
            "present": True,
            "samples": len(family_samples),
            "metrics": compute_metrics(family_cases, family_fp_cases, family_negatives),
        }

    labels_by_review = {
        state: sum(1 for label in labels if label.review == state)
        for state in REVIEW_STATES
    }
    labels_by_review["other"] = sum(
        1 for label in labels if label.review not in REVIEW_STATES
    )

    tp_details: list[dict[str, Any]] = []
    fn_details: list[dict[str, Any]] = []
    for case in cases:
        label: Label = case["label"]
        sample: Sample = case["sample"]
        if case["tp"]:
            chosen: Finding = case["finding"]
            tp_details.append(
                label_detail(
                    label,
                    sample,
                    finding_index=chosen.index,
                    finding_line=chosen.line,
                    finding_offset=chosen.offset,
                    pattern=chosen.pattern,
                    rule_id=chosen.rule_id,
                    candidate_count=case["candidate_count"],
                )
            )
        else:
            reason = explain_unmatched(
                label,
                match_decisions.get((label.sample_id, label.id), []),
                case["candidate_count"],
            )
            fn_details.append(
                label_detail(
                    label,
                    sample,
                    candidate_count=case["candidate_count"],
                    reason=reason,
                )
            )

    fp_details = [
        finding_detail(case["finding"], reason=case["reason"])
        for case in fp_cases
    ]
    unmatched_vuln = [
        finding
        for finding in findings
        if finding.sample.kind == "vuln" and finding.index not in covered_ids
    ]
    unmatched_details = [
        finding_detail(finding, reason="漏洞样本中的 finding 未命中任何标签，已计入 FP")
        for finding in unmatched_vuln
    ]
    reviewed_match_ids = {
        finding.index
        for label in reviewed
        for finding in matches.get((label.sample_id, label.id), [])
    }
    duplicate_details = [
        finding_detail(
            finding,
            reason="命中 reviewed 标签但未计入 TP（同一标签只计一次 TP）",
        )
        for finding in findings
        if finding.index in reviewed_match_ids and finding.index not in tp_ids
    ]

    pending_details: list[dict[str, Any]] = []
    for label in pending:
        sample = bench.by_id[label.sample_id]
        candidates = matches.get((label.sample_id, label.id), [])
        pending_details.append(
            label_detail(
                label,
                sample,
                in_denominator=False,
                has_matching_finding=bool(candidates),
                matching_finding_index=candidates[0].index if candidates else None,
                reason="review 不是 reviewed，主指标不纳入 P/R 分母",
            )
        )

    provisional: Optional[dict[str, Any]] = None
    # 只有存在未复核标签时才需要敏感性分析；全部 reviewed 时它只会重复主指标。
    if not strict and pending:
        all_cases, all_tp_ids = build_cases(bench, labels, matches)
        all_fp_cases = collect_fp_cases(findings, negatives, covered_ids)
        provisional_metrics = compute_metrics(all_cases, all_fp_cases, negatives)
        provisional = {
            "authoritative": False,
            "reason": "包含 needs_review/unknown 标签，只用于敏感性分析，不得作为质量结论",
            "labels_included": len(labels),
            "metrics": provisional_metrics,
        }

    split_counts: dict[str, int] = {name: 0 for name in SPLIT_ORDER}
    partition_counts: dict[str, int] = {name: 0 for name in PARTITION_ORDER}
    for sample in selected_samples:
        split_counts[sample.split] = split_counts.get(sample.split, 0) + 1
        if sample.partition:
            partition_counts[sample.partition] = partition_counts.get(sample.partition, 0) + 1

    return {
        "scope": {
            "split": split_scope,
            "samples": len(selected_samples),
            "samples_by_split": split_counts,
            "samples_by_partition": partition_counts,
            "findings_in_scope": len(findings),
            "findings_total": len(all_findings),
            "findings_excluded_by_split": len(all_findings) - len(findings),
            "labels_total": len(labels),
            "labels_reviewed": len(reviewed),
            "labels_not_evaluable": len(pending),
            "labels_by_review": labels_by_review,
            "labels_excluded_from_metrics": len(pending),
            "negative_samples": len(negatives),
        },
        "confusion_matrix": {
            "tp": micro["tp"],
            "fp": micro["fp"],
            "fn": micro["fn"],
            "tn": micro["tn"],
        },
        "micro": micro,
        "macro": macro,
        "by_category": by_category,
        "by_arch": by_arch,
        "by_split": by_split,
        "by_partition": by_partition,
        "by_filesystem": by_filesystem,
        "by_vendor": by_vendor,
        "families": families,
        "provisional": provisional,
        "details": {
            "true_positives": detail_block(tp_details),
            "false_negatives": detail_block(fn_details),
            "false_positives": detail_block(fp_details),
            "unmatched_vulnerable_findings": detail_block(unmatched_details),
            "duplicate_reviewed_matches": detail_block(duplicate_details),
            "not_evaluable": detail_block(pending_details),
        },
        "matching": {
            "policy": {
                "location": "同一文件，行号相差不超过 3",
                "type": "规范化类别相等；CWE 相等或已登记父子关系",
                "evidence": "符号名相等，或标签符号出现在 finding 证据文本中",
                "accept": "类型通过，且定位或证据至少一项通过",
                "category_policy": CATEGORY_POLICY,
                "cwe_policy": CWE_POLICY,
                "assignment": "按定位/符号/行差/索引确定性排序，一 finding 最多一个 TP",
                "missing": "CWE 或类别缺失时按剩余维度匹配，并标记 missing，不视为已验证等价",
            },
            "stats": match_stats,
            "decisions": detail_block(match_pairs),
        },
    }


# ---------------------------------------------------------------------------
# 基线、可复现性记录与结果组装
# ---------------------------------------------------------------------------
def compare_baseline(
    baseline_path: Path,
    current: dict[str, Any],
    max_recall_drop: float,
    max_fpr_rise: float,
) -> dict[str, Any]:
    path = baseline_path.resolve()
    if not path.is_file():
        raise InputError(f"基线文件不存在: {path}")
    try:
        data = read_json(path)
    except json.JSONDecodeError as exc:
        raise InputError(f"基线 JSON 解析失败: {exc}") from exc
    except OSError as exc:
        raise InputError(f"基线读取失败: {exc}") from exc
    if not isinstance(data, dict):
        raise InputError("基线顶层必须是 object")
    if data.get("schema") != SCHEMA_RESULT:
        raise InputError(
            f"基线 schema 必须是 {SCHEMA_RESULT!r}，实际 {data.get('schema')!r}"
        )
    previous = data.get("metrics", {}).get("micro") if isinstance(data.get("metrics"), dict) else None
    if not isinstance(previous, dict):
        raise InputError("基线缺少 metrics.micro")
    for field in ("recall", "fpr", "f1"):
        value = previous.get(field)
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise InputError(f"基线 metrics.micro.{field} 必须是数值")
    current_recall = current.get("recall")
    current_fpr = current.get("fpr")
    current_f1 = current.get("f1")
    if current_recall is None or current_fpr is None:
        raise InputError("当前结果缺少 recall 或 FPR，无法与基线比较")

    recall_drop = round6(float(previous["recall"]) - float(current_recall))
    fpr_rise = round6(float(current_fpr) - float(previous["fpr"]))
    f1_change = (
        round6(float(current_f1) - float(previous["f1"]))
        if current_f1 is not None and isinstance(previous.get("f1"), (int, float))
        else None
    )
    reasons: list[str] = []
    if recall_drop is not None and recall_drop > max_recall_drop + 1e-12:
        reasons.append(
            f"recall 下降 {recall_drop:.6f} 超过阈值 {max_recall_drop:.6f}"
        )
    if fpr_rise is not None and fpr_rise > max_fpr_rise + 1e-12:
        reasons.append(f"FPR 上升 {fpr_rise:.6f} 超过阈值 {max_fpr_rise:.6f}")
    return {
        "path": str(path),
        "sha256": sha256_file(path),
        "schema": data.get("schema"),
        "previous": {
            "recall": previous["recall"],
            "fpr": previous["fpr"],
            "f1": previous.get("f1"),
        },
        "current": {
            "recall": current_recall,
            "fpr": current_fpr,
            "f1": current_f1,
        },
        "deltas": {
            "recall_drop": recall_drop,
            "fpr_rise": fpr_rise,
            "f1_change": f1_change,
        },
        "thresholds": {
            "max_recall_drop": max_recall_drop,
            "max_fpr_rise": max_fpr_rise,
        },
        "regression": bool(reasons),
        "reasons": reasons,
    }


def git_commit(root: Path) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    if completed.returncode != 0:
        return "unknown"
    value = completed.stdout.strip()
    return value if value else "unknown"


def collect_dataset_info(bench: Bench) -> dict[str, Any]:
    dataset = bench.data.get("dataset", {}) if isinstance(bench.data, dict) else {}
    kind_counts = {kind: 0 for kind in KIND_ORDER}
    arch_counts = {arch: 0 for arch in ARCH_ORDER}
    filesystem_counts: dict[str, int] = {}
    vendor_counts: dict[str, int] = {}
    label_total = 0
    reviewed = 0
    pending = 0
    categories: dict[str, int] = {}
    labels_by_review = {state: 0 for state in REVIEW_STATES}
    labels_by_review["other"] = 0
    for sample in bench.samples:
        kind_counts[sample.kind] = kind_counts.get(sample.kind, 0) + 1
        arch_counts[sample.arch] = arch_counts.get(sample.arch, 0) + 1
        fs = sample.filesystem or "unknown"
        filesystem_counts[fs] = filesystem_counts.get(fs, 0) + 1
        vendor = sample.vendor or "unknown"
        vendor_counts[vendor] = vendor_counts.get(vendor, 0) + 1
        for label in sample.labels:
            label_total += 1
            if label.reviewed:
                reviewed += 1
            else:
                pending += 1
            category = normalize_category(label.category)
            categories[category] = categories.get(category, 0) + 1
            review_state = label.review if label.review in REVIEW_STATES else "other"
            labels_by_review[review_state] += 1
    return {
        "name": dataset.get("name"),
        "version": dataset.get("version"),
        "created": dataset.get("created"),
        "kind": dataset.get("kind"),
        "license": dataset.get("license"),
        "description": dataset.get("description"),
        "real_firmware": dataset.get("real_firmware"),
        "manifest_sha256": bench.sha256,
        "manifest_path": portable_path(bench.manifest_path),
        "samples": len(bench.samples),
        "splits": {name: len(bench.splits.get(name, [])) for name in SPLIT_ORDER},
        "split_ids": {name: list(bench.splits.get(name, [])) for name in SPLIT_ORDER},
        "partitions": {
            name: len(bench.partitions.get(name, [])) for name in PARTITION_ORDER
        },
        "partition_ids": {
            name: list(bench.partitions.get(name, [])) for name in PARTITION_ORDER
        },
        "real_contract": dataset.get("real_contract"),
        "arch_counts": {key: arch_counts.get(key, 0) for key in ARCH_ORDER},
        "kind_counts": {key: kind_counts.get(key, 0) for key in KIND_ORDER},
        "filesystem_counts": {
            key: filesystem_counts[key] for key in sorted(filesystem_counts)
        },
        "vendor_counts": {key: vendor_counts[key] for key in sorted(vendor_counts)},
        "curation": dataset.get("curation"),
        "distribution": {
            sample.id: sample.distribution for sample in bench.samples
        },
        "label_counts": {
            "total": label_total,
            "reviewed": reviewed,
            "not_evaluable": pending,
        },
        "labels_by_review": labels_by_review,
        "label_categories": {
            key: categories[key]
            for key in sorted(categories, key=category_sort_key)
        },
        "rule_version": bench.data.get("rule_version"),
        "tool_version": bench.data.get("tool_version"),
    }


def collect_reproducibility(
    bench: Bench,
    findings_path: Path,
    findings_sha: str,
    findings_meta: dict[str, Any],
    parameters: dict[str, Any],
    generated_at: str,
) -> dict[str, Any]:
    try:
        script_sha = sha256_file(Path(__file__).resolve())
    except OSError:
        script_sha = "unknown"
    return {
        "manifest_sha256": bench.sha256,
        "findings_sha256": findings_sha,
        "script_sha256": script_sha,
        "git_commit": git_commit(bench.root),
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "manifest_rule_version": bench.data.get("rule_version"),
        "manifest_tool_version": bench.data.get("tool_version"),
        "findings_tool": findings_meta.get("tool"),
        "findings_schema": findings_meta.get("schema"),
        "findings_version": findings_meta.get("version"),
        "findings_rule_version": findings_meta.get("rule_version") or findings_meta.get("version"),
        "findings_rules_source": findings_meta.get("rules_source"),
        "findings_path": portable_path(findings_path),
        "generated_at": generated_at,
        "arguments": parameters,
    }


def build_result(
    bench: Bench,
    findings_path: Path,
    findings_sha: str,
    findings_meta: dict[str, Any],
    raw_total: int,
    all_findings: list[Finding],
    out_of_scope: list[dict[str, Any]],
    deduplicated: int,
    slice_result: dict[str, Any],
    baseline_result: Optional[dict[str, Any]],
    parameters: dict[str, Any],
    generated_at: str,
) -> dict[str, Any]:
    regression = baseline_result["regression"] if baseline_result else None
    reasons = baseline_result["reasons"] if baseline_result else []
    not_evaluable = slice_result["details"]["not_evaluable"]
    dataset_info = collect_dataset_info(bench)
    readiness = (
        bench.readiness
        if isinstance(bench.readiness, dict) and bench.readiness
        else assess_real_readiness(bench)
    )
    families = slice_result.get("families", {})
    synthetic_family = families.get("synthetic") or {
        "present": False,
        "samples": 0,
        "metrics": None,
    }
    real_family = families.get("real") or {"present": False, "samples": 0, "metrics": None}
    real_scope_complete = slice_result["scope"].get("split") == "all"
    real_metrics_authoritative = bool(readiness.get("ready")) and real_scope_complete
    real_dataset_block = {
        "readiness": readiness,
        "status": readiness.get("status"),
        "ready": bool(readiness.get("ready")),
        "real_samples_in_scope": real_family.get("samples", 0),
        "metrics": real_family.get("metrics"),
        "authoritative": real_metrics_authoritative,
        "authoritative_reason": (
            "真实基准契约就绪且评测范围为 all，真实指标可对外引用"
            if real_metrics_authoritative
            else "真实基准未就绪或评测范围非 all；真实指标仅作内部排查，不得宣称真实检出率"
        ),
    }
    result = {
        "schema": SCHEMA_RESULT,
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "status": "regression" if regression else "ok",
        # 合成集与真实集不得混在一个指标里；这里由 manifest.dataset.kind 决定。
        "synthetic": dataset_info.get("kind") != "real",
        "synthetic_metrics": synthetic_family.get("metrics"),
        "real_metrics": real_family.get("metrics"),
        "family_samples": {
            "synthetic": synthetic_family.get("samples", 0),
            "real": real_family.get("samples", 0),
        },
        "real_dataset": real_dataset_block,
        "regression": regression,
        "regression_reasons": reasons,
        "generated_at": generated_at,
        "dataset": dataset_info,
        "parameters": parameters,
        "validation": {
            "status": "ok",
            "strict": bool(parameters.get("strict")),
            "warnings": list(bench.warnings),
            "warning_count": len(bench.warnings),
        },
        "scope": slice_result["scope"],
        "confusion_matrix": slice_result["confusion_matrix"],
        "metrics": {
            "micro": slice_result["micro"],
            "macro": slice_result["macro"],
            "by_category": slice_result["by_category"],
            "by_arch": slice_result["by_arch"],
            "by_split": slice_result["by_split"],
            "by_partition": slice_result["by_partition"],
            "by_filesystem": slice_result["by_filesystem"],
            "by_vendor": slice_result["by_vendor"],
        },
        "provisional": slice_result["provisional"],
        "not_evaluable": not_evaluable,
        "out_of_scope": {
            **detail_block(out_of_scope),
            "note": "file 不在 manifest 样本中或路径歧义，不进入 P/R/FPR 分母",
        },
        "excluded_by_split": slice_result["scope"]["findings_excluded_by_split"],
        "findings_source": {
            "path": portable_path(findings_path),
            "sha256": findings_sha,
            "meta": findings_meta,
            "input_total": raw_total,
            "normalized_total": len(all_findings),
            "deduplicated": deduplicated,
        },
        "details": slice_result["details"],
        "matching": slice_result["matching"],
        "reproducibility": collect_reproducibility(
            bench,
            findings_path,
            findings_sha,
            findings_meta,
            parameters,
            generated_at,
        ),
        "baseline": baseline_result,
        "notes": [
            "合成集只验证评测契约与指标计算，不能推断真实固件 precision/recall/FPR。",
            "主指标只使用 review=reviewed 的标签；needs_review/unknown 单列且不进入 P/R 分母。",
            "FPR 为样本级：至少有一个 FP 的 safe/hard-negative 样本数 / 负样本总数。",
            "FP 以 finding 为单位，FN 以 reviewed 标签为单位，TN 为未误报负样本数；"
            "同一 finding 最多贡献一个 TP，同一标签只计一次 TP。",
            "findings 按 file+line+pattern 去重后再评测；out_of_scope 与 split 外 finding 不进入指标。",
            "匹配按定位（行差<=3）、类型（类别+CWE）、证据（符号/文本）三阶段；类型不通过不能靠行号命中。",
            "CWE 采用相等或已登记父子关系；CWE/类别缺失时只按剩余维度匹配并标记 missing。",
            "类别行的 FPR 分母为全部负样本，FP 按 finding.category 归组；架构/划分行按样本归组。",
            "合成集与真实集分开报告：synthetic_metrics / real_metrics 只覆盖各自分区，"
            "micro 是当前 --split 范围合计值，不能互相替代。",
            "真实指标只在真实基准契约就绪（real_dataset.ready=true）且 --split all 时标记 "
            "authoritative；否则只能作内部排查，不得宣称真实厂商固件检出率。",
            "REAL_DATASET_MISSING 表示没有真实固件数据；此时所有真实指标为 null/0，"
            "不得把 synthetic_metrics 当作真实检出率。",
            "review 不是 reviewed 的标签（needs_review/unknown/other）单列且不进入任何 "
            "P/R/FPR 分母，不强行计入。",
        ],
    }
    return result


def location_text(item: dict[str, Any]) -> str:
    file_value = str(item.get("file") or "?")
    line = item.get("line")
    if isinstance(line, int) and line > 0:
        return f"{file_value}:{line}"
    offset = item.get("offset")
    if isinstance(offset, int) and offset >= 0:
        return f"{file_value}@0x{offset:x}"
    return file_value


def render_group_table(title: str, rows: list[dict[str, Any]]) -> list[str]:
    lines = [
        f"### {title}",
        "",
        "| 分组 | TP | FP | FN | Precision | Recall | F1 | FPR | 负样本 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    if not rows:
        lines.append("| （无数据） | 0 | 0 | 0 | - | - | - | - | 0 |")
    for row in rows:
        lines.append(
            "| "
            + " | ".join(
                [
                    md_cell(row.get("key")),
                    str(row.get("tp", 0)),
                    str(row.get("fp", 0)),
                    str(row.get("fn", 0)),
                    fmt_num(row.get("precision")),
                    fmt_num(row.get("recall")),
                    fmt_num(row.get("f1")),
                    fmt_num(row.get("fpr")),
                    str(row.get("negative_samples", 0)),
                ]
            )
            + " |"
        )
    lines.append("")
    return lines


def render_report(result: dict[str, Any]) -> str:
    dataset = result["dataset"]
    scope = result["scope"]
    metrics = result["metrics"]
    micro = metrics["micro"]
    macro = metrics["macro"]
    confusion = result["confusion_matrix"]
    parameters = result["parameters"]
    details = result["details"]
    matching = result.get("matching", {})
    family_samples = result.get("family_samples") or {}
    is_real = dataset.get("kind") == "real"
    lines: list[str] = []
    lines.append(
        "# IoT 固件漏洞检测基准报告（真实固件）"
        if is_real
        else "# IoT 固件漏洞检测基准报告（合成集）"
    )
    lines.append("")
    lines.append(f"生成时间：{result['generated_at']}")
    lines.append("")
    if is_real:
        lines.append(
            "> **边界声明**：本报告的样本登记、来源、授权和标签依据来自 manifest，"
            "属于自报元数据，不等同于第三方鉴证或独立复现。指标只覆盖已登记样本，"
            "不能外推到未登记的厂商、型号或固件版本。"
        )
    else:
        lines.append(
            "> **边界声明**：本报告使用 100% 手工构造的合成 rootfs 片段，"
            "不是真实固件评测。它可以证明校验、匹配、指标和基线门禁可复现，"
            "但不能推断真实设备上的 precision/recall/FPR。"
        )
    lines.append("")
    lines.append("## 数据集简介")
    lines.append("")
    lines.append(f"- 名称：{md_cell(dataset.get('name'))}")
    lines.append(f"- 版本：{md_cell(dataset.get('version'))}")
    lines.append(
        f"- 类型：{md_cell(dataset.get('kind'))}"
        + ("（真实固件基准）" if is_real else "（合成集）")
    )
    lines.append(f"- 创建日期：{md_cell(dataset.get('created'))}")
    lines.append(f"- 许可证：{md_cell(dataset.get('license'))}")
    lines.append(f"- 真实固件：{md_cell(dataset.get('real_firmware'))}")
    lines.append(f"- 样本数：{dataset.get('samples')}")
    lines.append(
        "- 划分：dev {} 个，holdout {} 个".format(
            dataset.get("splits", {}).get("dev", 0),
            dataset.get("splits", {}).get("holdout", 0),
        )
    )
    lines.append(
        "- 四分区："
        + "，".join(
            f"{key}={value}" for key, value in (dataset.get("partitions") or {}).items()
        )
    )
    lines.append(
        "- 合成/真实样本：合成 {} 个，真实 {} 个".format(
            family_samples.get("synthetic", 0), family_samples.get("real", 0)
        )
    )
    lines.append(
        "- 架构分布："
        + "，".join(
            f"{key}={value}" for key, value in dataset.get("arch_counts", {}).items()
        )
    )
    lines.append(
        "- 文件系统分布："
        + "，".join(
            f"{key}={value}"
            for key, value in (dataset.get("filesystem_counts") or {}).items()
        )
    )
    lines.append(
        "- 厂商/来源分布："
        + "，".join(
            f"{key}={value}" for key, value in (dataset.get("vendor_counts") or {}).items()
        )
    )
    lines.append(
        "- 样本类型："
        + "，".join(
            f"{key}={value}" for key, value in dataset.get("kind_counts", {}).items()
        )
    )
    label_counts = dataset.get("label_counts", {})
    lines.append(
        "- 标签：总数 {}，reviewed {}，不可评估 {}".format(
            label_counts.get("total", 0),
            label_counts.get("reviewed", 0),
            label_counts.get("not_evaluable", 0),
        )
    )
    review_counts = dataset.get("labels_by_review") or {}
    if review_counts:
        lines.append(
            "- 标签复核状态："
            + "，".join(f"{key}={value}" for key, value in review_counts.items())
        )
    lines.append(
        "- 类别覆盖："
        + "，".join(
            f"{key}={value}" for key, value in dataset.get("label_categories", {}).items()
        )
    )
    curation = dataset.get("curation")
    if isinstance(curation, dict) and curation:
        lines.append(
            "- 复核流程："
            + "，".join(f"{key}={md_cell(value)}" for key, value in curation.items())
        )
    else:
        lines.append("- 复核流程：未登记（合成集不要求；真实基准必须登记）")
    lines.append(f"- manifest SHA-256：{dataset.get('manifest_sha256')}")
    lines.append(f"- manifest 规则/工具版本：{dataset.get('rule_version')} / {dataset.get('tool_version')}")
    lines.append("")
    lines.append("## 评测范围与参数")
    lines.append("")
    lines.append(f"- 划分：{parameters.get('split')}")
    lines.append(f"- 严格模式：{'是' if parameters.get('strict') else '否'}")
    lines.append(
        f"- 范围内样本 {scope.get('samples')} 个，reviewed 标签 {scope.get('labels_reviewed')} 个，"
        f"不可评估标签 {scope.get('labels_not_evaluable')} 个，负样本 {scope.get('negative_samples')} 个"
    )
    scope_review = scope.get("labels_by_review") or {}
    if scope_review:
        lines.append(
            "- 范围内标签复核状态："
            + "，".join(f"{key}={value}" for key, value in scope_review.items())
            + "（非 reviewed 不进入 P/R/FPR 分母）"
        )
    findings_source = result.get("findings_source", {})
    lines.append(
        f"- findings：输入 {findings_source.get('input_total')} 条，manifest 内 "
        f"{findings_source.get('normalized_total')} 条，范围内 {scope.get('findings_in_scope')} 条，"
        f"因 split 排除 {scope.get('findings_excluded_by_split')} 条"
    )
    lines.append(
        f"- findings 去重 {findings_source.get('deduplicated')} 条，"
        f"out_of_scope {result['out_of_scope'].get('count')} 条"
    )
    warnings = result.get("validation", {}).get("warnings", [])
    if warnings:
        lines.append(f"- 校验警告 {len(warnings)} 条：")
        for warning in warnings[:8]:
            lines.append(f"  - {warning}")
        if len(warnings) > 8:
            lines.append(f"  - （其余 {len(warnings) - 8} 条见 JSON validation.warnings）")
    lines.append("")
    lines.append("## 混淆矩阵与主指标")
    lines.append("")
    lines.append("| 指标 | 数值 |")
    lines.append("| --- | ---: |")
    lines.append(f"| TP | {confusion.get('tp', 0)} |")
    lines.append(f"| FP | {confusion.get('fp', 0)} |")
    lines.append(f"| FN | {confusion.get('fn', 0)} |")
    lines.append(f"| TN（负样本） | {confusion.get('tn', 0)} |")
    lines.append(f"| Precision | {fmt_num(micro.get('precision'))} |")
    lines.append(f"| Recall | {fmt_num(micro.get('recall'))} |")
    lines.append(f"| F1 | {fmt_num(micro.get('f1'))} |")
    lines.append(f"| FPR（样本级） | {fmt_num(micro.get('fpr'))} |")
    lines.append(f"| 漏报率 | {fmt_num(micro.get('fnr'))} |")
    lines.append(
        f"| 被标记负样本 | {micro.get('negative_samples_flagged', 0)} / {micro.get('negative_samples', 0)} |"
    )
    lines.append("")
    lines.append(
        "主指标仅使用 reviewed 标签。Precision = TP/(TP+FP)，Recall = TP/(TP+FN)，"
        "F1 = 2PR/(P+R)，FPR = 至少一个 FP 的负样本数 / 负样本总数，漏报率 = FN/(TP+FN)。"
        "FP 以 finding 为单位，FN 以 reviewed 标签为单位，TN 为未误报负样本数；"
        "同一 finding 最多贡献一个 TP，同一标签只计一次 TP。"
    )
    lines.append("")
    # R-03：就绪性与分族指标必须显式出现在报告里，避免把 pending 误读成已完成。
    real_dataset = result.get("real_dataset") or {}
    readiness = real_dataset.get("readiness") or {}
    lines.append("## 真实固件基准就绪性（R-03）")
    lines.append("")
    lines.append(f"- 就绪状态：{readiness.get('status', 'REAL_DATASET_MISSING')}")
    lines.append(f"- 数据集类型：{md_cell(readiness.get('dataset_kind'))}")
    lines.append(f"- 真实固件登记：{md_cell(readiness.get('real_firmware'))}")
    lines.append(f"- 真实样本数：{readiness.get('real_samples', 0)}")
    lines.append(
        "- 分区样本数："
        + "，".join(
            f"{key}={value}" for key, value in (readiness.get("partitions") or {}).items()
        )
    )
    blocking_codes = readiness.get("blocking_codes") or []
    lines.append(
        "- 阻断错误码：" + ("，".join(blocking_codes) if blocking_codes else "无")
    )
    lines.append(
        "- 真实指标权威性：{}（{}）".format(
            "可引用" if real_dataset.get("authoritative") else "不可引用",
            real_dataset.get("authoritative_reason", "真实基准未就绪"),
        )
    )
    lines.append("")
    lines.append(
        "只有 readiness.status=READY 且 --split all 时，真实指标才标记 authoritative；"
        "REAL_DATASET_MISSING 表示没有真实固件数据，不得宣称真实厂商固件漏洞检出率。"
    )
    lines.append("")
    lines.append("## 合成集与真实集分开报告")
    lines.append("")
    lines.append("| 指标族 | 样本数 | TP | FP | FN | Precision | Recall | F1 | FPR |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for family_name, family_key in (
        ("synthetic", "synthetic_metrics"),
        ("real", "real_metrics"),
    ):
        family_metrics = result.get(family_key)
        samples = family_samples.get(family_name, 0)
        if not isinstance(family_metrics, dict):
            lines.append(f"| {family_name} | {samples} | 0 | 0 | 0 | - | - | - | - |")
            continue
        lines.append(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
                family_name,
                samples,
                family_metrics.get("tp", 0),
                family_metrics.get("fp", 0),
                family_metrics.get("fn", 0),
                fmt_num(family_metrics.get("precision")),
                fmt_num(family_metrics.get("recall")),
                fmt_num(family_metrics.get("f1")),
                fmt_num(family_metrics.get("fpr")),
            )
        )
    lines.append("")
    if not family_samples.get("real"):
        lines.append(
            "本数据集没有真实固件样本（REAL_DATASET_MISSING）：未计算真实指标，"
            "上表 real 行为空，不得把 synthetic 行当作真实检出率。"
        )
    else:
        lines.append(
            "synthetic_metrics 只覆盖 synthetic-dev 分区，real_metrics 只覆盖 real-* 分区；"
            "两族不得合并宣称。"
        )
    lines.append(
        "unknown/needs_review 标签不计入任何一族的 P/R/FPR 分母，不强行计入。"
    )
    lines.append("")
    lines.extend(render_group_table("按类别", metrics.get("by_category", [])))
    lines.extend(render_group_table("按架构", metrics.get("by_arch", [])))
    lines.extend(render_group_table("按文件系统", metrics.get("by_filesystem", [])))
    lines.extend(render_group_table("按厂商/来源", metrics.get("by_vendor", [])))
    lines.extend(render_group_table("按划分", metrics.get("by_split", [])))
    lines.extend(render_group_table("按分区", metrics.get("by_partition", [])))
    lines.append("### 聚合")
    lines.append("")
    lines.append("| 聚合 | Precision | Recall | F1 | FPR |")
    lines.append("| --- | ---: | ---: | ---: | ---: |")
    lines.append(
        "| Micro | {} | {} | {} | {} |".format(
            fmt_num(micro.get("precision")),
            fmt_num(micro.get("recall")),
            fmt_num(micro.get("f1")),
            fmt_num(micro.get("fpr")),
        )
    )
    lines.append(
        "| Macro | {} | {} | {} | {} |".format(
            fmt_num(macro.get("precision")),
            fmt_num(macro.get("recall")),
            fmt_num(macro.get("f1")),
            fmt_num(macro.get("fpr")),
        )
    )
    lines.append("")
    lines.append(
        "Micro 为所有 reviewed 标签/负样本合并计算；Macro 为按类别分组的未加权平均，"
        "无 TP/FP 的类别其 precision/F1 未定义、按 0 计入。"
        "类别行的 FPR 分母为全部负样本，FP 按 finding.category 归组；"
        "架构和划分行的 FPR 按对应样本归组。"
    )
    lines.append("")
    lines.append("## 匹配策略与未匹配原因")
    lines.append("")
    policy = matching.get("policy", {})
    lines.append("| 阶段 | 规则 |")
    lines.append("| --- | --- |")
    lines.append(f"| 定位 | {md_cell(policy.get('location', '未提供'))} |")
    lines.append(f"| 类型 | {md_cell(policy.get('type', '未提供'))} |")
    lines.append(f"| 证据 | {md_cell(policy.get('evidence', '未提供'))} |")
    lines.append(f"| 接受 | {md_cell(policy.get('accept', '未提供'))} |")
    lines.append(f"| 一对多 | {md_cell(policy.get('assignment', '未提供'))} |")
    lines.append(f"| 缺失值 | {md_cell(policy.get('missing', '未提供'))} |")
    lines.append("")
    lines.append(
        "CWE 采用等价或父子关系兼容；未登记的 CWE 只按相等匹配。"
        "CWE 或类别缺失时只按剩余维度匹配，并在决策中标记 missing，不视为已验证等价。"
    )
    mstats = matching.get("stats", {})
    if mstats:
        lines.append(
            "同文件候选对 {} 个：接受 {}，类型拒绝 {}，定位/证据不足 {}。".format(
                mstats.get("pairs", 0),
                mstats.get("matched", 0),
                mstats.get("rejected_by_type", 0),
                mstats.get("rejected_by_location_evidence", 0),
            )
        )
        lines.append("")
    decision_items = matching.get("decisions", {}).get("items", [])
    if decision_items:
        lines.append("### 决策样例（前 10 对）")
        lines.append("")
        for decision in decision_items[:10]:
            lines.append(
                "- 标签 {} ↔ finding {}：定位 {}，类型 {}，证据 {}；{}".format(
                    decision.get("label_id"),
                    decision.get("finding_index"),
                    "通过" if decision.get("location_ok") else "不通过",
                    "通过" if decision.get("type_ok") else "不通过",
                    "通过" if decision.get("evidence_ok") else "不通过",
                    decision.get("reason"),
                )
            )
        lines.append("")
    lines.append(
        "未匹配原因按标签写入 false_negatives.reason；命中但被其他标签占用的 finding "
        "写入 duplicate_reviewed_matches，不计为 FP。"
    )
    lines.append("")
    if result.get("provisional"):
        provisional = result["provisional"]
        pmetrics = provisional.get("metrics", {})
        lines.append("## 敏感性分析（非权威）")
        lines.append("")
        lines.append(
            "以下指标把 needs_review/unknown 标签一并计入，仅用于观察未复核标签的影响，"
            "不得作为质量结论或基线门禁依据。"
        )
        lines.append("")
        lines.append("| 指标 | 数值 |")
        lines.append("| --- | ---: |")
        lines.append(f"| 纳入标签 | {provisional.get('labels_included', 0)} |")
        lines.append(f"| TP | {pmetrics.get('tp', 0)} |")
        lines.append(f"| FP | {pmetrics.get('fp', 0)} |")
        lines.append(f"| FN | {pmetrics.get('fn', 0)} |")
        lines.append(f"| Precision | {fmt_num(pmetrics.get('precision'))} |")
        lines.append(f"| Recall | {fmt_num(pmetrics.get('recall'))} |")
        lines.append(f"| F1 | {fmt_num(pmetrics.get('f1'))} |")
        lines.append(f"| FPR | {fmt_num(pmetrics.get('fpr'))} |")
        lines.append("")
    elif parameters.get("strict"):
        lines.append("## 敏感性分析")
        lines.append("")
        lines.append("--strict 已启用，未计算包含未复核标签的 provisional 指标。")
        lines.append("")
    lines.append("## 误报与漏报样例（各前 10 条）")
    lines.append("")
    lines.append("### 误报（FP）")
    lines.append("")
    fp_items = details.get("false_positives", {}).get("items", [])
    if not fp_items:
        lines.append("无。")
    else:
        for item in fp_items[:10]:
            lines.append(
                "- {}，样本 {}（{}），类别 {}，规则 {}；原因：{}".format(
                    location_text(item),
                    item.get("sample_id"),
                    item.get("sample_kind"),
                    item.get("category"),
                    item.get("pattern"),
                    item.get("reason"),
                )
            )
    lines.append("")
    lines.append("### 漏报（FN）")
    lines.append("")
    fn_items = details.get("false_negatives", {}).get("items", [])
    if not fn_items:
        lines.append("无。")
    else:
        for item in fn_items[:10]:
            lines.append(
                "- {}，标签 {}（{}，review={}），符号 {}；原因：{}".format(
                    location_text(item),
                    item.get("label_id"),
                    item.get("category"),
                    item.get("review"),
                    item.get("symbol"),
                    item.get("reason"),
                )
            )
    lines.append("")
    lines.append("## 无法评估的标签")
    lines.append("")
    not_evaluable = result.get("not_evaluable", {})
    ne_items = not_evaluable.get("items", [])
    if not ne_items:
        lines.append("无。")
    else:
        lines.append(
            "以下标签的 review 不是 reviewed，不计入主指标 P/R 分母"
            + ("；--strict 下全部按不可评估披露。" if parameters.get("strict") else "。")
        )
        lines.append("")
        for item in ne_items[:10]:
            matched = "有匹配 finding" if item.get("has_matching_finding") else "无匹配 finding"
            lines.append(
                "- {}，标签 {}，review={}，{}，{}".format(
                    location_text(item),
                    item.get("label_id"),
                    item.get("review"),
                    matched,
                    item.get("reason"),
                )
            )
        if not_evaluable.get("truncated"):
            lines.append(f"- 其余 {not_evaluable.get('count', 0) - 10} 条见 JSON not_evaluable.items。")
    lines.append("")
    out_scope = result.get("out_of_scope", {})
    if out_scope.get("count"):
        lines.append("## 范围外 findings")
        lines.append("")
        lines.append(
            f"共 {out_scope.get('count')} 条 finding 的 file 不在 manifest 样本中或路径歧义，"
            "未进入 P/R/FPR 分母。"
        )
        for item in out_scope.get("items", [])[:10]:
            lines.append(
                "- index {}，file {}，原因 {}".format(
                    item.get("index"), item.get("file") or "?", item.get("reason")
                )
            )
        lines.append("")
    lines.append("## 基线比较")
    lines.append("")
    baseline = result.get("baseline")
    if baseline:
        previous = baseline.get("previous", {})
        current = baseline.get("current", {})
        deltas = baseline.get("deltas", {})
        lines.append("| 指标 | 基线 | 当前 | 变化 |")
        lines.append("| --- | ---: | ---: | ---: |")
        lines.append(
            f"| Recall | {fmt_num(previous.get('recall'))} | {fmt_num(current.get('recall'))} | "
            f"下降 {fmt_num(deltas.get('recall_drop'))} |"
        )
        lines.append(
            f"| FPR | {fmt_num(previous.get('fpr'))} | {fmt_num(current.get('fpr'))} | "
            f"上升 {fmt_num(deltas.get('fpr_rise'))} |"
        )
        lines.append(
            f"| F1 | {fmt_num(previous.get('f1'))} | {fmt_num(current.get('f1'))} | "
            f"变化 {fmt_num(deltas.get('f1_change'))} |"
        )
        lines.append("")
        thresholds = baseline.get("thresholds", {})
        lines.append(
            "- 阈值：recall 最大下降 {}，FPR 最大上升 {}".format(
                thresholds.get("max_recall_drop"), thresholds.get("max_fpr_rise")
            )
        )
        lines.append(f"- 质量回归：{'是' if baseline.get('regression') else '否'}")
        lines.append(
            "- regression: {}".format("true" if baseline.get("regression") else "false")
        )
        for reason in baseline.get("reasons", []):
            lines.append(f"  - {reason}")
        lines.append("")
    else:
        lines.append("未提供 --baseline，regression = null，退出码 0。")
        lines.append("")
    lines.append("## 复现信息")
    lines.append("")
    repro = result.get("reproducibility", {})
    lines.append(f"- manifest SHA-256：{repro.get('manifest_sha256')}")
    lines.append(f"- findings SHA-256：{repro.get('findings_sha256')}")
    lines.append(f"- 评测脚本 SHA-256：{repro.get('script_sha256')}")
    lines.append(f"- git commit：{repro.get('git_commit')}")
    lines.append(
        "- Python：{} {}（{}）".format(
            repro.get("python_implementation"),
            repro.get("python_version"),
            repro.get("platform"),
        )
    )
    lines.append(
        "- manifest 规则/工具版本：{} / {}".format(
            repro.get("manifest_rule_version"), repro.get("manifest_tool_version")
        )
    )
    lines.append(
        "- findings 工具/版本/规则：{} / {} / {}".format(
            repro.get("findings_tool"),
            repro.get("findings_version"),
            repro.get("findings_rule_version"),
        )
    )
    lines.append(f"- 生成时间（UTC）：{repro.get('generated_at')}")
    lines.append("")
    lines.append("运行参数：")
    lines.append("")
    lines.append("~~~text")
    lines.append("python scripts/bench_eval.py " + " ".join(sys.argv[1:]))
    lines.append("~~~")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(
        "真实基准状态：{}；REAL_DATASET_MISSING 时不得宣称真实厂商固件漏洞检出率。".format(
            readiness.get("status", "REAL_DATASET_MISSING")
        )
    )
    lines.append("")
    lines.append(
        "本报告由 bench_eval.py {} 生成。合成集不是真实固件评测；"
        "接入真实固件后必须重新标注、重新计算指标并单独报告。".format(TOOL_VERSION)
    )
    lines.append("")
    return "\n".join(lines)


def console_summary(result: dict[str, Any], json_path: Optional[Path], md_path: Optional[Path]) -> None:
    dataset = result["dataset"]
    scope = result["scope"]
    micro = result["metrics"]["micro"]
    print(
        "基准校验通过：{} 个样本（dev {} / holdout {}），{} 个 reviewed 标签，{} 个负样本".format(
            dataset.get("samples"),
            dataset.get("splits", {}).get("dev", 0),
            dataset.get("splits", {}).get("holdout", 0),
            scope.get("labels_reviewed"),
            scope.get("negative_samples"),
        )
    )
    partitions = dataset.get("partitions") or {}
    if partitions:
        print(
            "四分区样本："
            + "，".join(f"{key}={value}" for key, value in partitions.items())
        )
    findings_source = result.get("findings_source", {})
    print(
        "评测范围：split={}，findings 输入 {} 条，manifest 内 {} 条，范围内 {} 条，"
        "去重 {} 条，out_of_scope {} 条".format(
            scope.get("split"),
            findings_source.get("input_total"),
            findings_source.get("normalized_total"),
            scope.get("findings_in_scope"),
            findings_source.get("deduplicated"),
            result["out_of_scope"].get("count"),
        )
    )
    if micro.get("precision") is None:
        print("主指标：无可计算的正样本或 findings，Precision=N/A")
    else:
        print(
            "主指标：TP={} FP={} FN={} precision={} recall={} F1={} FPR={}".format(
                micro.get("tp"),
                micro.get("fp"),
                micro.get("fn"),
                fmt_num(micro.get("precision")),
                fmt_num(micro.get("recall")),
                fmt_num(micro.get("f1")),
                fmt_num(micro.get("fpr")),
            )
        )
    real_dataset = result.get("real_dataset") or {}
    readiness = real_dataset.get("readiness") or {}
    if readiness:
        print(
            "真实基准就绪性：{}（real_samples={}，authoritative={}）".format(
                readiness.get("status"),
                readiness.get("real_samples"),
                real_dataset.get("authoritative"),
            )
        )
        blocking = readiness.get("blocking_codes") or []
        if blocking:
            print("  阻断错误码：" + "，".join(str(code) for code in blocking))
        if readiness.get("status") == "REAL_DATASET_MISSING":
            print("  REAL_DATASET_MISSING：真实固件基准尚未建立，不得宣称真实检出率")
    families = result.get("family_samples") or {}
    if families:
        print("分族指标（合成/真实分开报告，不可互相替代）：")
        for family in ("synthetic", "real"):
            label = "合成集" if family == "synthetic" else "真实集"
            family_metrics = (
                result.get("synthetic_metrics")
                if family == "synthetic"
                else result.get("real_metrics")
            )
            count = families.get(family, 0)
            if not family_metrics:
                print(f"  {label}：{count} 个样本，无指标（真实集可能为 REAL_DATASET_MISSING）")
                continue
            print(
                "  {}：{} 个样本，recall={} F1={} FPR={}".format(
                    label,
                    count,
                    fmt_num(family_metrics.get("recall")),
                    fmt_num(family_metrics.get("f1")),
                    fmt_num(family_metrics.get("fpr")),
                )
            )
    if result.get("provisional"):
        pmetrics = result["provisional"].get("metrics", {})
        print(
            "敏感性分析（非权威）：recall={} F1={}（纳入 {} 个未复核标签）".format(
                fmt_num(pmetrics.get("recall")),
                fmt_num(pmetrics.get("f1")),
                result["provisional"].get("labels_included"),
            )
        )
    if result.get("regression") is None:
        print("质量门禁：未提供基线，regression=null，退出码 0")
    elif result.get("regression"):
        print("质量门禁：检测到质量回归，退出码 3")
    else:
        print("质量门禁：未发现质量回归，退出码 0")
    if json_path is not None:
        print(f"JSON 结果：{json_path.resolve()}")
    if md_path is not None:
        print(f"Markdown 报告：{md_path.resolve()}")


def _add_eval_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--manifest", type=Path, required=True, help="bench manifest JSON 路径")
    parser.add_argument(
        "--findings",
        type=Path,
        required=True,
        help="sink_scan 或兼容格式的 findings JSON 路径",
    )
    parser.add_argument(
        "--split",
        choices=SPLIT_SCOPE_CHOICES,
        default="all",
        help="只评测指定划分或分区（dev/holdout 兼容旧值；也可用 synthetic-dev/real-dev/real-holdout/real-negative；默认 all）",
    )
    parser.add_argument(
        "--out", type=Path, help="输出目录，自动写 bench-result.json 与 bench-report.md"
    )
    parser.add_argument("--json", type=Path, help="JSON 结果路径（覆盖 --out 默认值）")
    parser.add_argument("--md", type=Path, help="Markdown 报告路径（覆盖 --out 默认值）")
    parser.add_argument(
        "--baseline", type=Path, help="之前的 bench-result JSON，用于质量门禁比较"
    )
    parser.add_argument(
        "--max-recall-drop",
        type=float,
        default=0.05,
        help="允许的 recall 最大下降（默认 0.05）",
    )
    parser.add_argument(
        "--max-fpr-rise",
        type=float,
        default=0.02,
        help="允许的 FPR 最大上升（默认 0.02）",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="严格模式：未复核标签全部按不可评估披露，不计算 provisional 指标",
    )
    parser.add_argument(
        "--require-real",
        action="store_true",
        help="只接受真实固件基准；合成集或 real_firmware=pending 时校验失败",
    )
    parser.add_argument(
        "--require-real-ready",
        action="store_true",
        help="启用 R-03 完整真实基准契约（四分区、≥2 架构/厂商、Holdout 隔离、独立复核等），并隐含 --require-real",
    )
    parser.add_argument("--quiet", action="store_true", help="不输出常规摘要")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bench_eval.py",
        description=(
            "IoT 固件漏洞检测合成基准评测器：校验 bench manifest、匹配 findings 与标签、"
            "计算 P/R/F1/FPR、输出可复现 JSON 与中文 Markdown 报告。"
        ),
        epilog=(
            "示例：\n"
            "  python scripts/bench_eval.py evaluate --manifest assets/bench/manifest.json "
            "--findings layer1.json --split all --out out/bench\n"
            "  python scripts/bench_eval.py validate --manifest assets/bench/manifest.json\n"
            "为兼容旧脚本，省略 evaluate 直接传 --manifest/--findings 也可运行。"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {TOOL_VERSION}")
    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
        metavar="{evaluate,validate}",
    )

    evaluate = subparsers.add_parser(
        "evaluate",
        help="校验基准集并评测 findings（默认命令）",
        description="校验 bench manifest，匹配 findings 与标签，计算指标并写出 JSON/Markdown。",
        epilog=(
            "示例：python scripts/bench_eval.py evaluate --manifest assets/bench/manifest.json "
            "--findings layer1.json --out out/bench"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_eval_arguments(evaluate)

    validate = subparsers.add_parser(
        "validate",
        help="只校验基准集（manifest、哈希、标签证据）",
        description="只执行基准集契约校验，不读取 findings，不计算指标。",
    )
    validate.add_argument("--manifest", type=Path, required=True, help="bench manifest JSON 路径")
    validate.add_argument(
        "--require-real",
        action="store_true",
        help="只接受真实固件基准；合成集或 real_firmware=pending 时校验失败",
    )
    validate.add_argument(
        "--require-real-ready",
        action="store_true",
        help="启用 R-03 完整真实基准契约（四分区、≥2 架构/厂商、Holdout 隔离、独立复核等），并隐含 --require-real",
    )
    validate.add_argument(
        "--json",
        type=Path,
        help="把校验结果（含机器可读错误码与就绪状态）写成 JSON",
    )
    validate.add_argument("--quiet", action="store_true", help="不输出常规摘要")
    return parser


def print_validation_failure(issues: list[str]) -> None:
    print("基准集校验失败，发现 {} 个问题：".format(len(issues)), file=sys.stderr)
    for issue in issues[:MAX_PRINT_ISSUES]:
        print(f"  - {issue}", file=sys.stderr)
    if len(issues) > MAX_PRINT_ISSUES:
        print(
            f"  - 其余 {len(issues) - MAX_PRINT_ISSUES} 个问题已省略",
            file=sys.stderr,
        )


def configure_stdio() -> None:
    """Windows 管道默认可能是 GBK；统一改成 UTF-8，保证中文帮助/摘要可被测试脚本读取。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass


def issue_codes(issues: list[str]) -> list[str]:
    """从 issue 文案前缀提取机器可读错误码（形如 [REAL_DATASET_MISSING]），去重保序。"""
    codes: list[str] = []
    for issue in issues:
        text = str(issue).strip()
        if not text.startswith("["):
            continue
        end = text.find("]")
        if end <= 1:
            continue
        code = text[1:end]
        if not code.isupper() or not code.replace("_", "").isalnum():
            continue
        if code not in codes:
            codes.append(code)
    return codes


def build_validation_payload(
    bench: Bench,
    ok: bool,
    issues: list[str],
    warnings: list[str],
) -> dict[str, Any]:
    dataset = bench.data.get("dataset")
    if not isinstance(dataset, dict):
        dataset = {}
    return {
        "schema": SCHEMA_VALIDATION,
        "ok": ok,
        "manifest": portable_path(bench.manifest_path),
        "manifest_sha256": bench.sha256,
        "dataset": {
            "name": dataset.get("name"),
            "version": dataset.get("version"),
            "kind": dataset.get("kind"),
            "real_firmware": dataset.get("real_firmware"),
            "real_contract": dataset.get("real_contract"),
        },
        "samples": len(bench.samples),
        "partitions": {
            name: len(bench.partitions.get(name, [])) for name in PARTITION_ORDER
        },
        "issues": list(issues),
        "issue_codes": issue_codes(issues),
        "warnings": list(warnings),
        "readiness": bench.readiness,
    }


def write_validation_json(path: Optional[Path], payload: dict[str, Any]) -> bool:
    if path is None:
        return True
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    except OSError as exc:
        print(f"[错误] 写校验结果失败: {exc}", file=sys.stderr)
        return False
    return True


def run_validate(args: argparse.Namespace) -> int:
    require_ready = bool(getattr(args, "require_real_ready", False))
    json_path: Optional[Path] = getattr(args, "json", None)
    try:
        bench = validate_manifest(
            args.manifest,
            require_real=bool(args.require_real) or require_ready,
            require_ready=require_ready,
        )
    except InputError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        write_validation_json(
            json_path,
            {
                "schema": SCHEMA_VALIDATION,
                "ok": False,
                "manifest": portable_path(args.manifest),
                "issues": [str(exc)],
                "issue_codes": [],
                "warnings": [],
                "readiness": None,
            },
        )
        return 1
    if bench.issues:
        print_validation_failure(bench.issues)
        write_validation_json(
            json_path,
            build_validation_payload(bench, False, bench.issues, bench.warnings),
        )
        return 1
    if not args.quiet:
        dataset = bench.data.get("dataset") or {}
        print(
            "基准集校验通过：{} 个样本（dev {} / holdout {}），"
            "{} 个标签（reviewed {}），{} 个负样本".format(
                len(bench.samples),
                len(bench.splits.get("dev", [])),
                len(bench.splits.get("holdout", [])),
                sum(len(sample.labels) for sample in bench.samples),
                sum(1 for sample in bench.samples for label in sample.labels if label.reviewed),
                sum(1 for sample in bench.samples if sample.kind in NEGATIVE_KINDS),
            ),
        )
        partitions = bench.partitions or {}
        if partitions:
            print(
                "四分区样本："
                + "，".join(f"{name}={len(ids)}" for name, ids in partitions.items())
            )
        print(f"数据集：{dataset.get('name')} {dataset.get('version')}（{dataset.get('kind')}）")
        readiness = bench.readiness or {}
        if readiness:
            print(
                "真实基准就绪性：{}（real_samples={}，ready={}）".format(
                    readiness.get("status"),
                    readiness.get("real_samples"),
                    readiness.get("ready"),
                )
            )
            blocking = readiness.get("blocking_codes") or []
            if blocking:
                print("阻断错误码：" + "，".join(str(code) for code in blocking))
        print(f"manifest：{args.manifest.resolve()}")
        if bench.warnings:
            print("校验警告：", file=sys.stderr)
            for warning in bench.warnings[:MAX_PRINT_ISSUES]:
                print(f"  - {warning}", file=sys.stderr)
            if len(bench.warnings) > MAX_PRINT_ISSUES:
                print(
                    f"  - 其余 {len(bench.warnings) - MAX_PRINT_ISSUES} 条警告已省略",
                    file=sys.stderr,
                )
    write_validation_json(
        json_path,
        build_validation_payload(bench, True, [], bench.warnings),
    )
    if json_path is not None and not args.quiet:
        print(f"校验结果 JSON：{json_path.resolve()}")
    return 0


def run_evaluate(args: argparse.Namespace) -> int:
    require_ready = bool(getattr(args, "require_real_ready", False))
    try:
        bench = validate_manifest(
            args.manifest,
            require_real=bool(args.require_real) or require_ready,
            require_ready=require_ready,
        )
    except InputError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 1
    if bench.issues:
        print_validation_failure(bench.issues)
        return 1
    if not args.quiet and bench.warnings:
        print("校验警告：", file=sys.stderr)
        for warning in bench.warnings[:MAX_PRINT_ISSUES]:
            print(f"  - {warning}", file=sys.stderr)
        if len(bench.warnings) > MAX_PRINT_ISSUES:
            print(
                f"  - 其余 {len(bench.warnings) - MAX_PRINT_ISSUES} 条警告已省略",
                file=sys.stderr,
            )

    try:
        raw_findings, findings_sha, findings_meta = load_findings(args.findings)
        findings, out_of_scope, deduplicated = normalize_findings(raw_findings, bench)
    except FindingsError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"[错误] 读取 findings 失败: {exc}", file=sys.stderr)
        return 1

    parameters = {
        "manifest": portable_path(args.manifest),
        "findings": portable_path(args.findings),
        "split": args.split,
        "strict": bool(args.strict),
        "require_real": bool(args.require_real),
        "require_real_ready": require_ready,
        "baseline": portable_path(args.baseline) if args.baseline else None,
        "max_recall_drop": args.max_recall_drop,
        "max_fpr_rise": args.max_fpr_rise,
    }
    slice_result = evaluate_slice(bench, findings, args.split, args.strict)
    baseline_result: Optional[dict[str, Any]] = None
    if args.baseline is not None:
        try:
            baseline_result = compare_baseline(
                args.baseline,
                slice_result["micro"],
                args.max_recall_drop,
                args.max_fpr_rise,
            )
        except InputError as exc:
            print(f"[错误] 基线比较失败: {exc}", file=sys.stderr)
            return 1

    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    result = build_result(
        bench,
        args.findings,
        findings_sha,
        findings_meta,
        len(raw_findings),
        findings,
        out_of_scope,
        deduplicated,
        slice_result,
        baseline_result,
        parameters,
        generated_at,
    )
    exit_code = 3 if result["regression"] else 0
    result["exit_code"] = exit_code

    json_path: Optional[Path] = args.json
    md_path: Optional[Path] = args.md
    if args.out is not None:
        if json_path is None:
            json_path = args.out / "bench-result.json"
        if md_path is None:
            md_path = args.out / "bench-report.md"

    try:
        if json_path is not None:
            json_path.parent.mkdir(parents=True, exist_ok=True)
            json_path.write_text(
                json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
                newline="\n",
            )
        if md_path is not None:
            md_path.parent.mkdir(parents=True, exist_ok=True)
            md_path.write_text(
                render_report(result).rstrip("\n") + "\n",
                encoding="utf-8",
                newline="\n",
            )
    except OSError as exc:
        print(f"[错误] 写输出失败: {exc}", file=sys.stderr)
        return 1

    if not args.quiet:
        console_summary(result, json_path, md_path)
    return exit_code


def main(argv: Optional[list[str]] = None) -> int:
    configure_stdio()
    parser = build_parser()
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw:
        parser.print_help()
        return 2
    if raw[0] in ("evaluate", "validate"):
        pass
    elif raw[0] in ("-h", "--help", "--version"):
        pass
    else:
        raw = ["evaluate"] + raw
    args = parser.parse_args(raw)
    if args.command == "validate":
        return run_validate(args)
    if not math.isfinite(args.max_recall_drop) or args.max_recall_drop < 0:
        parser.error("--max-recall-drop 必须是大于等于 0 的有限数")
    if not math.isfinite(args.max_fpr_rise) or args.max_fpr_rise < 0:
        parser.error("--max-fpr-rise 必须是大于等于 0 的有限数")
    return run_evaluate(args)


if __name__ == "__main__":
    raise SystemExit(main())
