#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Evidence 三层独立验证器（R-02）。

为什么需要它
------------
contracts.py（Schema 层）只保证 Evidence 的字段形状；board_transitions.py
原有的 supports 语义检查（Semantic 层）只保证「声称的判据与 kind/details 相符」。
两者都允许一条证据只写一句「sink 可达」就升到 confirmed——分析者自述变成了事实。

R-02 要求第三条腿：Artifact-backed。每个 supports[] 条目必须独立绑定原始
产物（details.artifact），记录产物哈希、工具名/版本、固件与目标二进制哈希，
以及该 kind 必需的精确定位材料；验证器必须能重算产物 SHA256 并交叉核对，而不
是相信 Evidence 的自述。

三层验证
--------
1. Schema：evidence/1.1、supports 结构、criterion/kind 非空、details 为对象。
2. Semantic：按 criterion 检查必需 details（沿用/扩展到 CRITERION_SUPPORT
   的 required / min_path / sinks / any_of 规则）。
3. Artifact-backed：details.artifact 必须给出 id 或 path、64 位 sha256、
   tool、tool_version、firmware_sha256、target_sha256 以及 kind 对应材料；
   给了 path 且给了 artifact_root 时必须重算 SHA256 并核对。

fail-closed 语义（调用方 board_transitions 的 confirmed 集成即采用此语义）
--------------------------------------------------------------------------
* 没有 details.artifact → ARTIFACT_MISSING，不得升级；
* 元数据缺失/格式错、工具是模型/代理/人工 → ARTIFACT_INVALID；
* 只有 artifact.id、没有 artifact_root、产物文件不存在或不可读 →
  ARTIFACT_UNVERIFIABLE，同样不得升级（不能把「无法复核」写成 confirmed）；
* 只有所有 supports 条目都通过三层验证，整体才是 ok / EVIDENCE_VERIFIED。

API
---
    verify_evidence(evidence, artifact_root=None, required_criteria=None,
                    criterion_specs=None, expected_firmware_sha256=None,
                    expected_target_sha256=None, check_file_hashes=True,
                    require_file_binding=True)
        -> {ok, status, code, errors[], checked[], unverifiable[],
            evidence_id, required_criteria, artifacts[]}

    is_untrusted_tool(name) -> bool       # 模型/代理/人工工具名判定（供调用方复用）

命令行（人工复核用）
--------------------
    python scripts/evidence_verify.py --evidence ev.json \\
        --artifact-root artifacts/ --vuln-type command-injection --json out.json

退出码：0 通过；1 结构/语义/产物无效；2 用法/IO 错误；3 无法独立复核（blocked）。
纯标准库，Python 3.10+。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

VERIFIER_VERSION = "1.0"
VERIFIER_SCHEMA = "evidence-verify/1.0"
EVIDENCE_SCHEMA = "evidence/1.1"
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
DEFAULT_MIN_PATH = 2
HASH_CHUNK = 1024 * 1024

#: 不得作为独立产物来源的工具名（小写 token 判定）。模型、代理、人工记录只能
#: 作为辅助上下文；它们签发的 artifact 不能单独把候选升为 confirmed。
UNTRUSTED_TOOL_TOKENS = frozenset({
    "llm", "agent", "agents", "manual", "self", "human", "model", "models",
    "ai", "assistant", "chatgpt", "gpt", "gpt3", "gpt4", "gpt4o", "gpt5",
    "claude", "gemini", "deepseek", "qwen", "copilot", "bot",
})
UNTRUSTED_TOOL_SUBSTRINGS = ("chatgpt", "deepseek", "claude", "gemini")
PLACEHOLDER_VERSIONS = frozenset({"", "-", "?", "unknown", "n/a", "na", "none",
                                  "null", "tbd", "todo"})

#: kind → artifact 必需材料。required 里的每个键都必须存在且通过类型校验；
#: one_of 表示多组备选，至少一组满足；any_of 表示至少一个键存在。
#:
#: 前六种来自 R-02 的最低材料要求；其余是 CRITERION_SUPPORT 矩阵里已存在的
#: kind 的扩展，避免其余判据没有独立材料规则而造成 silent 放行或功能空洞。
KIND_MATERIALS: Dict[str, Dict[str, Any]] = {
    # R-02 明确列出的六种
    "call-path": {"required": ("cfg_nodes", "cfg_edges", "function", "offset")},
    "input-origin": {"one_of": (("request_id",), ("config_record",)),
                     "required": ("field", "propagation")},
    "sink-execution": {"required": ("trace_event", "function", "argv")},
    "network-reachability": {"required": ("listen", "request", "response",
                                          "service")},
    "command-execution": {"required": ("trace_event", "command", "process")},
    "static-match": {"required": ("rule_id", "match_location", "tool")},
    # CRITERION_SUPPORT 中的其余 kind
    "input-length": {"required": ("length", "trace_event")},
    "memory-write": {"required": ("address", "trace_event")},
    "crash": {"required": ("trace_event",), "any_of": ("signal", "pc", "control")},
    "control": {"required": ("trace_event",), "any_of": ("pc", "control")},
    "path-input": {"one_of": (("request_id",), ("config_record",)),
                   "required": ("field", "requested_path")},
    "path-traversal": {"required": ("requested_path", "resolved_path")},
    "file-access": {"required": ("accessed_path",)},
    "credential": {"required": ("location", "value_sha256")},
    "credential-effective": {"required": ("mechanism",)},
    "credential-quality": {"required": ("reason",)},
    "endpoint": {"required": ("endpoint",)},
    "auth-bypass": {"required": ("expected", "observed")},
    "unauthorized-access": {"required": ("resource",)},
    "request": {"required": ("request_record",)},
    "connect": {"required": ("connect_record",)},
    "parser-input": {"required": ("parser", "origin_record")},
    "gadget": {"required": ("gadget",)},
    "claim": {"required": ("claim",)},
    "scope": {"required": ("scope",)},
}

#: 没有传入 criterion_specs 时使用的判据必需 details（沿用 CRITERION_SUPPORT 的
#: required）。调用方（board_transitions）会传入更精确的 spec，覆盖此默认表。
DEFAULT_CRITERION_REQUIRED: Dict[str, Tuple[str, ...]] = {
    "sink_reachable": ("path",),
    "user_controlled_input": ("origin", "field"),
    "command_execution": ("sink", "argv"),
    "input_length_unbounded": ("length",),
    "memory_write": ("address",),
    "crash_or_control": (),
    "user_controlled_path": ("path", "origin"),
    "traversal_reaches_file": ("requested", "resolved"),
    "file_access": ("path",),
    "credential_present": ("location", "value_sha256"),
    "credential_effective": ("mechanism",),
    "not_placeholder": ("reason",),
    "protected_endpoint_reachable": ("endpoint",),
    "check_bypassed": ("expected", "observed"),
    "unauthorized_access": ("resource",),
    "url_controlled": ("origin", "field"),
    "request_issued": ("target",),
    "target_reachable": ("target",),
    "untrusted_data_reaches_parser": ("parser", "origin"),
    "gadget_or_type_confusion": ("gadget",),
    "code_execution": ("sink",),
    "evidence_supports_claim": ("claim",),
    "scope_matched": ("scope",),
}

#: supports.details 与 artifact 中应一致的字段（独立记录不能自相矛盾）。
#: (details 键, artifact 键)；比较时做大小写无关归一化。
DETAIL_ARTIFACT_EQUIV: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "call-path": (("function", "function"),),
    "input-origin": (("field", "field"),),
    "command-execution": (("command", "command"), ("argv", "argv")),
    "sink-execution": (("argv", "argv"),),
    "static-match": (("rule_id", "rule_id"),
                     ("match_location", "match_location")),
    "path-input": (("path", "requested_path"),),
    "path-traversal": (("requested", "requested_path"),
                       ("resolved", "resolved_path")),
    "file-access": (("path", "accessed_path"),),
    "credential": (("value_sha256", "value_sha256"),),
    "input-length": (("length", "length"),),
    "memory-write": (("address", "address"),),
    "parser-input": (("parser", "parser"),),
    "auth-bypass": (("expected", "expected"), ("observed", "observed")),
}


# ── 小工具 ────────────────────────────────────────────────────────────────

def _present(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, tuple, dict, set)):
        return bool(value)
    return True


def _norm(value: Any) -> Any:
    """把 list/dict/标量归一成可比较结构（字符串小写、去首尾空白）。"""
    if isinstance(value, str):
        return value.strip().lower()
    if isinstance(value, (list, tuple)):
        return tuple(_norm(x) for x in value)
    if isinstance(value, dict):
        try:
            return json.dumps(value, ensure_ascii=False, sort_keys=True)
        except (TypeError, ValueError):
            return repr(value)
    return value


def _tool_tokens(name: str) -> List[str]:
    return [t for t in re.split(r"[^a-z0-9]+", str(name).strip().lower()) if t]


def is_untrusted_tool(name: Any) -> bool:
    """工具名是否属于模型/代理/人工来源（不得作为独立产物来源）。"""
    if not isinstance(name, str) or not name.strip():
        return True
    tokens = _tool_tokens(name)
    if not tokens:
        return True
    if any(t in UNTRUSTED_TOOL_TOKENS for t in tokens):
        return True
    compact = "".join(tokens)
    return any(s in compact for s in UNTRUSTED_TOOL_SUBSTRINGS)


def _err(layer: str, code: str, path: str, message: str,
         severity: str = "invalid") -> Dict[str, str]:
    return {"layer": layer, "code": code, "path": path,
            "message": message, "severity": severity}


def _edge_pair(edge: Any) -> Optional[Tuple[str, str]]:
    if isinstance(edge, (list, tuple)) and len(edge) == 2:
        a, b = edge
    elif isinstance(edge, dict):
        a = edge.get("from", edge.get("src", edge.get("caller")))
        b = edge.get("to", edge.get("dst", edge.get("callee")))
    else:
        return None
    if isinstance(a, str) and a and isinstance(b, str) and b:
        return (a, b)
    return None


def _material_ok(key: str, value: Any) -> Tuple[bool, str]:
    """检查 artifact 材料键的类型/形状；返回 (是否合法, 期望描述)。"""
    if key == "cfg_nodes":
        ok = (isinstance(value, list) and len(value) >= 2
              and all(isinstance(x, str) and x for x in value))
        return ok, "至少 2 个非空字符串节点的数组"
    if key == "cfg_edges":
        if not isinstance(value, list) or not value:
            return False, "至少 1 条边的数组（[from,to] 或 {from,to}）"
        return all(_edge_pair(e) is not None for e in value), \
            "边数组（[from,to] 或 {from,to}）"
    if key == "function":
        return isinstance(value, str) and bool(value.strip()), "非空函数名/地址字符串"
    if key == "offset":
        if isinstance(value, bool):
            return False, "非负整数或非空字符串偏移"
        return ((isinstance(value, int) and value >= 0)
                or (isinstance(value, str) and bool(value.strip()))), \
            "非负整数或非空字符串偏移"
    if key == "request_id":
        return ((isinstance(value, str) and bool(value.strip()))
                or (isinstance(value, int) and not isinstance(value, bool))), \
            "非空请求 ID"
    if key == "config_record":
        return ((isinstance(value, str) and bool(value.strip()))
                or (isinstance(value, dict) and bool(value))), "配置记录"
    if key == "field":
        return isinstance(value, str) and bool(value.strip()), "非空字段名"
    if key == "propagation":
        return _present(value), "非空传播/数据流记录"
    if key == "trace_event":
        if isinstance(value, str):
            return bool(value.strip()), "Trace 事件字符串"
        if isinstance(value, dict) and value:
            return any(_present(value.get(k)) for k in
                       ("type", "event", "sink", "name", "syscall")), \
                "含 type/event/sink/name/syscall 的 Trace 事件对象"
        return False, "Trace 事件字符串或对象"
    if key == "argv":
        return (isinstance(value, list) and bool(value)
                and all(isinstance(x, str) and x for x in value)), "非空字符串数组"
    if key in ("listen", "request", "response"):
        return (isinstance(value, (str, dict, list)) and bool(value)), \
            "非空监听/请求/响应记录"
    if key == "service":
        return isinstance(value, (str, dict)) and bool(value), "服务身份记录"
    if key == "command":
        if isinstance(value, str):
            return bool(value.strip()), "命令字符串"
        return (isinstance(value, list) and bool(value)
                and all(isinstance(x, str) and x for x in value)), \
            "命令字符串或非空字符串数组"
    if key == "process":
        return ((isinstance(value, str) and bool(value.strip()))
                or (isinstance(value, int) and not isinstance(value, bool))
                or (isinstance(value, dict) and bool(value))), "进程信息"
    if key == "rule_id":
        return isinstance(value, str) and bool(value.strip()), "非空规则 ID"
    if key == "match_location":
        return ((isinstance(value, str) and bool(value.strip()))
                or (isinstance(value, dict) and bool(value))), "匹配位置"
    if key == "tool":
        return isinstance(value, str) and bool(value.strip()), "非空工具名"
    if key in ("length", "address"):
        if isinstance(value, bool):
            return False, "非负整数或非空字符串"
        return ((isinstance(value, int) and value >= 0)
                or (isinstance(value, str) and bool(value.strip()))), \
            "非负整数或非空字符串"
    if key == "value_sha256":
        return isinstance(value, str) and bool(HEX64.match(value)), "64 位十六进制 sha256"
    if key in ("signal", "pc", "control", "expected", "observed", "resource",
               "target", "parser", "gadget", "claim", "scope",
               "requested_path", "resolved_path", "accessed_path", "endpoint",
               "mechanism", "reason", "location", "origin_record", "origin"):
        return _present(value), "非空记录"
    if key == "request_record":
        return _present(value), "非空请求记录"
    if key == "connect_record":
        return _present(value), "非空连接记录"
    return _present(value), "非空记录"


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(HASH_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_under_root(root: str, path: str) -> Tuple[Optional[str], Optional[str]]:
    """把 artifact.path 解析到 artifact_root 之下；越界返回 (None, 错误码)。"""
    root_real = os.path.realpath(root)
    target = path if os.path.isabs(path) else os.path.join(root_real, path)
    target_real = os.path.realpath(target)
    try:
        common = os.path.commonpath([os.path.normcase(root_real),
                                     os.path.normcase(target_real)])
    except ValueError:  # Windows 不同盘符无法比较
        return None, "ARTIFACT_PATH_ESCAPE"
    if os.path.normcase(common) != os.path.normcase(root_real):
        return None, "ARTIFACT_PATH_ESCAPE"
    return target_real, None


# ── 三层验证 ──────────────────────────────────────────────────────────────

def _check_semantics(criterion: str, spec: Optional[Mapping[str, Any]],
                     details: Mapping[str, Any], base: str,
                     errors: List[Dict[str, str]]) -> bool:
    """Semantic 层：按 criterion 检查必需 details，镜像 _support_status 规则。"""
    before = len(errors)
    if not isinstance(details, dict):
        errors.append(_err("semantic", "EVIDENCE_DETAILS_INVALID",
                           f"{base}.details", "details 必须是 JSON 对象"))
        return False
    if isinstance(spec, Mapping):
        required = tuple(spec.get("required") or ())
        min_path = int(spec.get("min_path", DEFAULT_MIN_PATH) or DEFAULT_MIN_PATH)
        sinks = tuple(spec.get("sinks") or ())
        any_of = tuple(spec.get("any_of") or ())
    else:
        required = DEFAULT_CRITERION_REQUIRED.get(criterion, ())
        min_path = DEFAULT_MIN_PATH
        sinks = ()
        any_of = ()
    for key in required:
        if not _present(details.get(key)):
            errors.append(_err("semantic", "EVIDENCE_SEMANTICS_MISSING",
                               f"{base}.details.{key}",
                               f"判据 {criterion} 需要 details.{key}；"
                               "只有字段名/陈述没有观察项不能算语义成立"))
    path = details.get("path")
    if "path" in required and _present(path):
        if not isinstance(path, list) or len(path) < min_path:
            errors.append(_err("semantic", "EVIDENCE_SEMANTICS_PATH",
                               f"{base}.details.path",
                               f"path 必须是长度 >= {min_path} 的字符串数组"))
        elif any(not isinstance(x, str) or not x for x in path):
            errors.append(_err("semantic", "EVIDENCE_SEMANTICS_PATH",
                               f"{base}.details.path",
                               "path 元素必须是非空字符串"))
    if sinks and _present(details.get("sink")) \
            and details.get("sink") not in sinks:
        errors.append(_err("semantic", "EVIDENCE_SEMANTICS_SINK",
                           f"{base}.details.sink",
                           f"sink 必须是 {list(sinks)} 之一"))
    if "argv" in required and _present(details.get("argv")):
        argv = details.get("argv")
        if not isinstance(argv, list) or not argv \
                or any(not isinstance(x, str) or not x for x in argv):
            errors.append(_err("semantic", "EVIDENCE_SEMANTICS_ARGV",
                               f"{base}.details.argv", "argv 必须是非空字符串数组"))
    if any_of and not any(_present(details.get(k)) for k in any_of):
        errors.append(_err("semantic", "EVIDENCE_SEMANTICS_ANY_OF",
                           f"{base}.details",
                           f"details 需要 {list(any_of)} 中至少一项"))
    return len(errors) == before


def _check_artifact_metadata(artifact: Mapping[str, Any], evidence: Mapping[str, Any],
                             expected_fw: Optional[str], expected_target: Optional[str],
                             base: str, errors: List[Dict[str, str]],
                             checked: List[str]) -> None:
    """Artifact 层（元数据）：哈希/工具/版本/固件/目标/身份。"""
    art = f"{base}.details.artifact"
    sha = artifact.get("sha256")
    if not isinstance(sha, str) or not HEX64.match(sha):
        errors.append(_err("artifact", "ARTIFACT_SHA256_INVALID", f"{art}.sha256",
                           "artifact.sha256 必须是 64 位十六进制"))
    else:
        checked.append(f"{art}.sha256 格式合法")
    size = artifact.get("size")
    if size is not None:
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            errors.append(_err("artifact", "ARTIFACT_SIZE_INVALID", f"{art}.size",
                               "artifact.size 必须是非负整数"))
    tool = artifact.get("tool")
    if not isinstance(tool, str) or not tool.strip():
        errors.append(_err("artifact", "ARTIFACT_TOOL_MISSING", f"{art}.tool",
                           "artifact.tool 必须是非空字符串（产物采集/解析工具）"))
    elif is_untrusted_tool(tool):
        errors.append(_err("artifact", "ARTIFACT_TOOL_UNTRUSTED", f"{art}.tool",
                           f"工具 {tool!r} 属于模型/代理/人工来源，不能作为独立"
                           "产物来源；手工记录只能作辅助"))
    else:
        checked.append(f"{art}.tool 可信：{tool}")
    version = artifact.get("tool_version")
    if not isinstance(version, str) or not version.strip():
        errors.append(_err("artifact", "ARTIFACT_TOOL_VERSION_MISSING",
                           f"{art}.tool_version",
                           "artifact.tool_version 必须是非空字符串"))
    elif version.strip().lower() in PLACEHOLDER_VERSIONS:
        errors.append(_err("artifact", "ARTIFACT_TOOL_VERSION_INVALID",
                           f"{art}.tool_version",
                           f"tool_version {version!r} 是占位值，必须有真实版本"))
    else:
        checked.append(f"{art}.tool_version 已记录：{version}")
    art_fw = artifact.get("firmware_sha256")
    if not isinstance(art_fw, str) or not art_fw:
        errors.append(_err("artifact", "ARTIFACT_FIRMWARE_SHA256_MISSING",
                           f"{art}.firmware_sha256",
                           "artifact 必须记录固件 SHA256"))
    elif not HEX64.match(art_fw):
        errors.append(_err("artifact", "ARTIFACT_FIRMWARE_SHA256_INVALID",
                           f"{art}.firmware_sha256",
                           "artifact.firmware_sha256 必须是 64 位十六进制"))
    else:
        ev_fw = evidence.get("firmware_sha256")
        if isinstance(ev_fw, str) and HEX64.match(ev_fw) \
                and ev_fw.lower() != art_fw.lower():
            errors.append(_err("artifact", "ARTIFACT_FIRMWARE_MISMATCH",
                               f"{art}.firmware_sha256",
                               "产物绑定的固件 SHA256 与 Evidence 不一致"))
        elif expected_fw and art_fw.lower() != expected_fw.lower():
            errors.append(_err("artifact", "ARTIFACT_FIRMWARE_MISMATCH",
                               f"{art}.firmware_sha256",
                               "产物绑定的固件 SHA256 与候选/策略不一致"))
        else:
            checked.append(f"{art}.firmware_sha256 与固件一致")
    art_tgt = artifact.get("target_sha256")
    if not isinstance(art_tgt, str) or not art_tgt:
        errors.append(_err("artifact", "ARTIFACT_TARGET_SHA256_MISSING",
                           f"{art}.target_sha256",
                           "artifact 必须记录目标二进制 SHA256"))
    elif not HEX64.match(art_tgt):
        errors.append(_err("artifact", "ARTIFACT_TARGET_SHA256_INVALID",
                           f"{art}.target_sha256",
                           "artifact.target_sha256 必须是 64 位十六进制"))
    else:
        ev_tgt = evidence.get("target_sha256")
        if isinstance(ev_tgt, str) and HEX64.match(ev_tgt) \
                and ev_tgt.lower() != art_tgt.lower():
            errors.append(_err("artifact", "ARTIFACT_TARGET_MISMATCH",
                               f"{art}.target_sha256",
                               "产物绑定的目标二进制 SHA256 与 Evidence 不一致"))
        if expected_target and art_tgt.lower() != expected_target.lower():
            errors.append(_err("artifact", "ARTIFACT_TARGET_MISMATCH",
                               f"{art}.target_sha256",
                               "产物绑定的目标二进制 SHA256 与候选/策略不一致"))
    aid = artifact.get("id")
    apath = artifact.get("path")
    if aid is not None and (not isinstance(aid, str) or not aid.strip()):
        errors.append(_err("artifact", "ARTIFACT_ID_INVALID", f"{art}.id",
                           "artifact.id 必须是非空字符串"))
    if apath is not None and (not isinstance(apath, str) or not apath.strip()):
        errors.append(_err("artifact", "ARTIFACT_PATH_INVALID", f"{art}.path",
                           "artifact.path 必须是非空字符串"))
    if not _present(aid) and not _present(apath):
        errors.append(_err("artifact", "ARTIFACT_IDENTITY_MISSING", art,
                           "artifact 必须提供 id 或 path 至少一个，否则无法定位原始产物",
                           severity="missing"))


def _check_kind_materials(kind: str, artifact: Mapping[str, Any], base: str,
                          errors: List[Dict[str, str]],
                          checked: List[str]) -> bool:
    """Artifact 层：kind 必需材料。"""
    rule = KIND_MATERIALS.get(kind)
    art = f"{base}.details.artifact"
    before = len(errors)
    if rule is None:
        errors.append(_err("schema", "EVIDENCE_KIND_UNSUPPORTED",
                           f"{base}.kind",
                           f"kind {kind!r} 没有可独立复核的材料规则，拒绝"))
        return False
    for key in rule.get("required", ()):
        value = artifact.get(key)
        ok, desc = _material_ok(key, value)
        if not _present(value):
            errors.append(_err("artifact", "ARTIFACT_KIND_MATERIAL_MISSING",
                               f"{art}.{key}",
                               f"kind={kind} 需要 artifact.{key}（{desc}）"))
        elif not ok:
            errors.append(_err("artifact", "ARTIFACT_KIND_MATERIAL_INVALID",
                               f"{art}.{key}",
                               f"artifact.{key} 格式非法；需要 {desc}"))
    groups = rule.get("one_of", ())
    if groups and not any(
            any(_present(artifact.get(k)) and _material_ok(k, artifact.get(k))[0]
                for k in group)
            for group in groups):
        errors.append(_err("artifact", "ARTIFACT_KIND_MATERIAL_MISSING",
                           f"{art}.{groups[0][0]}",
                           f"kind={kind} 需要 {[list(g) for g in groups]} "
                           f"中至少一项来源记录"))
    any_of = rule.get("any_of", ())
    if any_of and not any(_present(artifact.get(k)) for k in any_of):
        errors.append(_err("artifact", "ARTIFACT_KIND_MATERIAL_MISSING",
                           f"{art}.{any_of[0]}",
                           f"kind={kind} 需要 {list(any_of)} 中至少一项"))
    if len(errors) == before:
        checked.append(f"{base}.artifact 材料满足 kind={kind}")
        return True
    return False


def _check_artifact_cross(kind: str, details: Mapping[str, Any],
                          artifact: Mapping[str, Any], evidence: Mapping[str, Any],
                          base: str, errors: List[Dict[str, str]],
                          checked: List[str]) -> None:
    """Artifact 层：supports.details 与 artifact 的交叉核对（不能自相矛盾）。"""
    art = f"{base}.details.artifact"
    before = len(errors)
    for dkey, akey in DETAIL_ARTIFACT_EQUIV.get(kind, ()):
        dval = details.get(dkey)
        aval = artifact.get(akey)
        if not _present(dval) or not _present(aval):
            continue
        if dkey == "value_sha256" and isinstance(dval, str) \
                and isinstance(aval, str):
            equal = dval.lower() == aval.lower()
        else:
            equal = _norm(dval) == _norm(aval)
        if not equal:
            errors.append(_err("artifact", f"ARTIFACT_{akey.upper()}_MISMATCH",
                               f"{art}.{akey}",
                               f"artifact.{akey} 与 supports.details.{dkey} 不一致"))
    if kind == "call-path":
        nodes = artifact.get("cfg_nodes")
        edges = artifact.get("cfg_edges")
        path = details.get("path")
        if isinstance(nodes, list) and isinstance(path, list):
            node_set = {x for x in nodes if isinstance(x, str)}
            missing = [x for x in path
                       if isinstance(x, str) and x not in node_set]
            if missing:
                errors.append(_err("artifact", "ARTIFACT_CFG_NODE_MISSING",
                                   f"{art}.cfg_nodes",
                                   f"调用路径节点不在 cfg_nodes 中：{missing[:3]}"))
        if isinstance(edges, list) and isinstance(path, list):
            edge_set = set()
            for edge in edges:
                pair = _edge_pair(edge)
                if pair:
                    edge_set.add(pair)
            absent = []
            for a, b in zip(path, path[1:]):
                if isinstance(a, str) and isinstance(b, str) \
                        and (a, b) not in edge_set:
                    absent.append([a, b])
            if absent:
                errors.append(_err("artifact", "ARTIFACT_CFG_EDGE_MISSING",
                                   f"{art}.cfg_edges",
                                   f"调用路径相邻节点在 cfg_edges 中不存在：{absent[:3]}"))
    if kind == "sink-execution":
        sink = details.get("sink")
        if isinstance(sink, str) and sink.strip():
            want = sink.strip().lower()
            observed: List[str] = []
            if _present(artifact.get("sink")):
                observed.append(str(artifact["sink"]).strip().lower())
            trace = artifact.get("trace_event")
            if isinstance(trace, dict):
                for key in ("sink", "type", "event", "name", "syscall"):
                    if _present(trace.get(key)):
                        observed.append(str(trace[key]).strip().lower())
            elif isinstance(trace, str):
                observed.append(trace.strip().lower())
            argv = artifact.get("argv")
            if isinstance(argv, list) and argv and isinstance(argv[0], str):
                observed.append(os.path.basename(argv[0].strip()).lower())
            if not observed:
                errors.append(_err("artifact", "ARTIFACT_TRACE_EVENT_MISSING",
                                   f"{art}.trace_event",
                                   "Trace 中没有 sink 执行事件，不能确认 sink_executed"))
            elif not any(want == o or want in o for o in observed):
                errors.append(_err("artifact", "ARTIFACT_SINK_NOT_IN_TRACE",
                                   f"{art}.trace_event",
                                   f"Trace 事件 {observed[:4]} 中没有 sink={sink!r} "
                                   "的执行记录"))
    if kind == "static-match":
        filt = evidence.get("filter")
        rule_id = details.get("rule_id")
        art_rule = artifact.get("rule_id")
        if isinstance(filt, dict) and _present(filt.get("rule_id")):
            fr = str(filt["rule_id"])
            if _present(rule_id) and str(rule_id) != fr:
                errors.append(_err("artifact", "ARTIFACT_RULE_MISMATCH",
                                   f"{base}.details.rule_id",
                                   "supports.details.rule_id 与 evidence.filter.rule_id 不一致"))
            if _present(art_rule) and str(art_rule) != fr:
                errors.append(_err("artifact", "ARTIFACT_RULE_MISMATCH",
                                   f"{art}.rule_id",
                                   "artifact.rule_id 与 evidence.filter.rule_id 不一致"))
    if len(errors) == before:
        checked.append(f"{base}.artifact 与 details 交叉核对一致（kind={kind}）")


def _check_file_binding(artifact: Mapping[str, Any], base: str,
                        artifact_root: Optional[str], check_file_hashes: bool,
                        require_file_binding: bool,
                        errors: List[Dict[str, str]], checked: List[str]) -> Dict[str, Any]:
    """Artifact 层：path 指向真实文件时重算 SHA256（fail-closed）。"""
    art = f"{base}.details.artifact"
    aid = artifact.get("id")
    apath = artifact.get("path")
    sha = artifact.get("sha256")
    info: Dict[str, Any] = {
        "artifact_id": aid if isinstance(aid, str) else None,
        "artifact_path": apath if isinstance(apath, str) else None,
        "sha256": sha.lower() if isinstance(sha, str) else None,
        "file_verified": False,
        "file": None,
    }
    if not _present(apath):
        if require_file_binding:
            errors.append(_err("artifact", "ARTIFACT_ID_ONLY", art,
                               "只有 artifact.id 没有 path，无法重算产物 SHA256；"
                               "fail-closed 语义下视为不可独立复核",
                               severity="unverifiable"))
        else:
            checked.append(f"{art} 仅提供 id（调用方允许不复核文件）")
        return info
    if not isinstance(artifact_root, str) or not artifact_root.strip():
        if require_file_binding:
            errors.append(_err("artifact", "ARTIFACT_ROOT_MISSING", art,
                               "未提供 artifact_root，无法把 artifact.path 解析到"
                               "产物根目录并重算 SHA256；fail-closed 语义下"
                               "confirmed 必须提供产物根目录",
                               severity="unverifiable"))
        else:
            checked.append(f"{art}.path 未核对（未提供 artifact_root）")
        return info
    root = os.path.realpath(artifact_root)
    if not os.path.isdir(root):
        errors.append(_err("artifact", "ARTIFACT_ROOT_MISSING", art,
                           f"artifact_root 目录不存在：{artifact_root!r}",
                           severity="unverifiable"))
        return info
    target, resolve_error = _resolve_under_root(root, apath)
    if resolve_error:
        errors.append(_err("artifact", "ARTIFACT_PATH_ESCAPE", f"{art}.path",
                           "artifact.path 越出 artifact_root，拒绝读取根目录外文件"))
        return info
    assert target is not None
    info["file"] = target
    if not os.path.isfile(target):
        errors.append(_err("artifact", "ARTIFACT_FILE_NOT_FOUND", f"{art}.path",
                           f"产物文件不存在：{target}（原始产物缺失时只能降级或"
                           "blocked，不能确认）", severity="unverifiable"))
        return info
    if check_file_hashes and isinstance(sha, str) and HEX64.match(sha):
        try:
            actual = _sha256_file(target)
        except OSError as exc:
            errors.append(_err("artifact", "ARTIFACT_FILE_UNREADABLE", f"{art}.path",
                               f"无法读取产物文件重算 SHA256：{exc}",
                               severity="unverifiable"))
            return info
        if actual.lower() != sha.lower():
            errors.append(_err("artifact", "ARTIFACT_SHA256_MISMATCH", f"{art}.path",
                               "产物 SHA256 与 artifact.sha256 不一致："
                               f"记录 {sha.lower()}，实际 {actual.lower()}"))
            return info
        info["file_verified"] = True
        checked.append(f"{art}.sha256 已重算并匹配（{target}）")
    elif not check_file_hashes:
        checked.append(f"{art}.path 存在但按调用方要求未重算 SHA256")
    size = artifact.get("size")
    if isinstance(size, int) and not isinstance(size, bool) and size >= 0:
        try:
            actual_size = os.path.getsize(target)
        except OSError as exc:
            errors.append(_err("artifact", "ARTIFACT_FILE_UNREADABLE", f"{art}.path",
                               f"无法读取产物大小：{exc}", severity="unverifiable"))
            return info
        if actual_size != size:
            errors.append(_err("artifact", "ARTIFACT_SIZE_MISMATCH", f"{art}.size",
                               f"产物大小不一致：记录 {size}，实际 {actual_size}"))
    return info


def _final(errors: List[Dict[str, str]], checked: List[str],
           artifacts: List[Dict[str, Any]], evidence_id: Optional[str],
           required_criteria: Optional[List[str]]) -> Dict[str, Any]:
    severities = {e.get("severity") for e in errors}
    if "invalid" in severities:
        status = "invalid"
        code = ("EVIDENCE_INVALID"
                if any(e.get("layer") == "schema" for e in errors)
                else "ARTIFACT_INVALID")
    elif "unverifiable" in severities:
        status, code = "unverifiable", "ARTIFACT_UNVERIFIABLE"
    elif "missing" in severities:
        status, code = "missing", "ARTIFACT_MISSING"
    else:
        status, code = "ok", "EVIDENCE_VERIFIED"
    unverifiable = [e for e in errors if e.get("severity") == "unverifiable"]
    return {
        "ok": status == "ok",
        "status": status,
        "code": code,
        "verifier": VERIFIER_SCHEMA,
        "evidence_id": evidence_id,
        "required_criteria": required_criteria or [],
        "errors": errors,
        "checked": checked,
        "unverifiable": unverifiable,
        "artifacts": artifacts,
    }


def verify_evidence(evidence: Any, artifact_root: Optional[str] = None,
                    required_criteria: Optional[Sequence[str]] = None,
                    criterion_specs: Optional[Mapping[str, Mapping[str, Any]]] = None,
                    expected_firmware_sha256: Optional[str] = None,
                    expected_target_sha256: Optional[str] = None,
                    check_file_hashes: bool = True,
                    require_file_binding: bool = True) -> Dict[str, Any]:
    """对一条 Evidence 做 Schema / Semantic / Artifact-backed 三层独立验证。

    参数：
      evidence                   —— 完整 evidence/1.1 对象
      artifact_root              —— 产物根目录；artifact.path 相对它解析（或绝对
                                    路径时必须位于其下），并重算 SHA256
      required_criteria          —— 只验证这些判据（None 表示全部 supports）
      criterion_specs            —— criterion -> {kinds, required, min_path,
                                    sinks, any_of, types}；board_transitions 传入
                                    自己的 CRITERION_SUPPORT 条目
      expected_firmware_sha256   —— 候选/策略绑定的固件哈希，交叉核对
      expected_target_sha256     —— 候选/策略绑定的目标二进制哈希，交叉核对
      check_file_hashes          —— 是否重算文件 SHA256（默认 True）
      require_file_binding       —— fail-closed：没有 artifact_root / 只有 id /
                                    文件缺失 → unverifiable（默认 True）
    """
    errors: List[Dict[str, str]] = []
    checked: List[str] = []
    artifacts: List[Dict[str, Any]] = []

    if not isinstance(evidence, dict):
        errors.append(_err("schema", "EVIDENCE_INVALID", "evidence",
                           "Evidence 必须是 JSON 对象"))
        return _final(errors, checked, artifacts, None, None)
    ev_id = evidence.get("evidence_id")
    if not isinstance(ev_id, str) or not ev_id:
        errors.append(_err("schema", "EVIDENCE_ID_INVALID", "evidence.evidence_id",
                           "evidence_id 必须是非空字符串"))
        ev_id = None
    schema = evidence.get("schema")
    if schema != EVIDENCE_SCHEMA:
        errors.append(_err("schema", "EVIDENCE_SCHEMA",
                           "evidence.schema",
                           f"必须是 {EVIDENCE_SCHEMA}；其他格式不能用于确认"))
    if expected_firmware_sha256 is not None and (
            not isinstance(expected_firmware_sha256, str)
            or not HEX64.match(expected_firmware_sha256)):
        errors.append(_err("schema", "EXPECTED_FIRMWARE_INVALID",
                           "expected_firmware_sha256",
                           "expected_firmware_sha256 必须是 64 位十六进制"))
    if expected_target_sha256 is not None and (
            not isinstance(expected_target_sha256, str)
            or not HEX64.match(expected_target_sha256)):
        errors.append(_err("schema", "EXPECTED_TARGET_INVALID",
                           "expected_target_sha256",
                           "expected_target_sha256 必须是 64 位十六进制"))

    criteria: Optional[List[str]] = None
    if required_criteria is not None:
        if isinstance(required_criteria, str):
            raw_criteria: Sequence[Any] = [required_criteria]
        else:
            raw_criteria = list(required_criteria)
        criteria = []
        for item in raw_criteria:
            if not isinstance(item, str) or not item.strip():
                errors.append(_err("schema", "EVIDENCE_CRITERION_INVALID",
                                   "required_criteria",
                                   "required_criteria 必须是非空字符串数组"))
                continue
            criteria.append(item)
        if not criteria:
            criteria = None

    specs: Mapping[str, Mapping[str, Any]] = criterion_specs or {}
    exp_fw = expected_firmware_sha256.lower() if isinstance(
        expected_firmware_sha256, str) else None
    exp_tgt = expected_target_sha256.lower() if isinstance(
        expected_target_sha256, str) else None

    supports = evidence.get("supports")
    seen = set()
    if supports is None:
        if criteria:
            errors.append(_err("schema", "EVIDENCE_CRITERION_MISSING", "evidence.supports",
                               "Evidence 没有 supports，无法为任何判据提供独立观察",
                               severity="missing"))
    elif not isinstance(supports, list) or not supports:
        errors.append(_err("schema", "EVIDENCE_SUPPORTS_INVALID", "evidence.supports",
                           "supports 必须是非空数组"))
    else:
        for index, entry in enumerate(supports):
            base = f"supports[{index}]"
            if not isinstance(entry, dict):
                errors.append(_err("schema", "EVIDENCE_SUPPORT_INVALID", base,
                                   "supports 条目必须是 JSON 对象"))
                continue
            criterion = entry.get("criterion")
            kind = entry.get("kind")
            if not isinstance(criterion, str) or not criterion.strip():
                errors.append(_err("schema", "EVIDENCE_CRITERION_INVALID",
                                   f"{base}.criterion",
                                   "criterion 必须是非空字符串"))
                continue
            if not isinstance(kind, str) or not kind.strip():
                errors.append(_err("schema", "EVIDENCE_KIND_INVALID", f"{base}.kind",
                                   "kind 必须是非空字符串"))
                continue
            if criteria is not None and criterion not in criteria:
                continue
            seen.add(criterion)
            details = entry.get("details")
            if details is None:
                details = {}
            if not isinstance(details, dict):
                errors.append(_err("schema", "EVIDENCE_DETAILS_INVALID",
                                   f"{base}.details", "details 必须是 JSON 对象"))
                continue
            spec = specs.get(criterion)
            if spec is not None and not isinstance(spec, Mapping):
                errors.append(_err("schema", "CRITERION_SPEC_INVALID",
                                   f"criterion_specs.{criterion}",
                                   "criterion_spec 必须是对象"))
                spec = None
            if isinstance(spec, Mapping) and spec.get("kinds"):
                allowed = tuple(str(x) for x in spec["kinds"])
                if kind not in allowed:
                    errors.append(_err("schema", "EVIDENCE_KIND_NOT_ALLOWED",
                                       f"{base}.kind",
                                       f"判据 {criterion} 只接受 kind={list(allowed)}，"
                                       f"收到 {kind!r}"))
                    continue
            spec_ok = _check_semantics(criterion, spec, details, base, errors)
            artifact = details.get("artifact")
            if not isinstance(artifact, dict) or not artifact:
                errors.append(_err("artifact", "ARTIFACT_MISSING",
                                   f"{base}.details.artifact",
                                   f"判据 {criterion} 没有 details.artifact；"
                                   "没有原始产物不能确认关键判据",
                                   severity="missing"))
                continue
            _check_artifact_metadata(artifact, evidence, exp_fw, exp_tgt,
                                     base, errors, checked)
            kind_ok = _check_kind_materials(kind, artifact, base, errors, checked)
            _check_artifact_cross(kind, details, artifact, evidence, base,
                                  errors, checked)
            info = _check_file_binding(artifact, base, artifact_root,
                                       check_file_hashes, require_file_binding,
                                       errors, checked)
            info.update({"criterion": criterion, "kind": kind})
            artifacts.append(info)
            if spec_ok and kind_ok:
                checked.append(f"{base} 三层验证完成（criterion={criterion}, "
                               f"kind={kind}）")

    if criteria:
        for criterion in criteria:
            if criterion not in seen:
                errors.append(_err("schema", "EVIDENCE_CRITERION_MISSING",
                                   f"supports[criterion={criterion}]",
                                   f"Evidence 没有为判据 {criterion} 声明 supports",
                                   severity="missing"))

    return _final(errors, checked, artifacts, ev_id, criteria)


# ── 命令行（人工复核） ────────────────────────────────────────────────────

def _load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _load_board_specs(vuln_type: str) -> Tuple[Dict[str, Any], List[str]]:
    """复用 board_transitions 的 CRITERION_SUPPORT / required_criteria。"""
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import board_transitions  # noqa: PLC0415 - 仅 CLI 需要，避免模块级循环导入
    specs = board_transitions.CRITERION_SUPPORT.get(vuln_type) or {}
    rule = board_transitions.VERIFICATION_RULES.get(vuln_type) or {}
    return dict(specs), list(rule.get("required_criteria") or ())


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Evidence 三层验证（Schema / Semantic / Artifact-backed，R-02）")
    ap.add_argument("--evidence", required=True, help="evidence/1.1 JSON 文件")
    ap.add_argument("--artifact-root", help="原始产物根目录")
    ap.add_argument("--criterion", action="append", default=None,
                    help="只验证指定判据（可多次）")
    ap.add_argument("--vuln-type", help="按 board_transitions 的判据矩阵加载判据")
    ap.add_argument("--specs", help="criterion_specs JSON 文件（{criterion: spec}）")
    ap.add_argument("--firmware-sha256", help="候选/策略绑定的固件 SHA256")
    ap.add_argument("--target-sha256", help="候选/策略绑定的目标二进制 SHA256")
    ap.add_argument("--no-file-hash", action="store_true",
                    help="不重算产物 SHA256（仅人工排查用，board 集成不会这样调用）")
    ap.add_argument("--json", dest="json_out", help="把结果写到 JSON 文件")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    try:
        evidence = _load_json(args.evidence)
    except (OSError, ValueError) as exc:
        print(f"[evidence-verify] 无法读取证据：{exc}", file=sys.stderr)
        return 2
    specs: Dict[str, Any] = {}
    criteria = list(args.criterion) if args.criterion else None
    try:
        if args.specs:
            loaded = _load_json(args.specs)
            if not isinstance(loaded, dict):
                raise ValueError("--specs 必须是对象 {criterion: spec}")
            specs = loaded
        elif args.vuln_type:
            specs, required = _load_board_specs(args.vuln_type)
            if criteria is None:
                criteria = required
    except (OSError, ValueError, ImportError) as exc:
        print(f"[evidence-verify] 无法加载判据规则：{exc}", file=sys.stderr)
        return 2

    result = verify_evidence(
        evidence,
        artifact_root=args.artifact_root,
        required_criteria=criteria,
        criterion_specs=specs,
        expected_firmware_sha256=args.firmware_sha256,
        expected_target_sha256=args.target_sha256,
        check_file_hashes=not args.no_file_hash,
    )
    if args.json_out:
        try:
            with open(args.json_out, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(result, fh, ensure_ascii=False, indent=2)
                fh.write("\n")
        except OSError as exc:
            print(f"[evidence-verify] 无法写出结果：{exc}", file=sys.stderr)
            return 2
    if not args.quiet:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    if result["ok"]:
        return 0
    if result["status"] == "unverifiable":
        return 3
    return 1


if __name__ == "__main__":
    sys.exit(main())
