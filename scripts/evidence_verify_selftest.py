#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R-02 独立测试：Evidence 三层验证与原始产物绑定。

运行
----
    python scripts/evidence_verify_selftest.py

覆盖（全部使用临时目录与合成小文件；仓库内不写真实证据/固件）：
  1. 合法 artifact：Schema / Semantic / Artifact-backed 三层通过，文件 SHA256 重算匹配；
  2. 无 artifact：ARTIFACT_MISSING（fail-closed，不允许凭 Evidence 自述确认）；
  3. SHA256 不符 / size 不符 / artifact.path 越界：ARTIFACT_INVALID；
  4. 固件 SHA256 / 目标二进制 SHA256 与 Evidence 或候选不一致：ARTIFACT_INVALID；
  5. call-path 的 CFG 节点缺失、CFG 边缺失：ARTIFACT_INVALID；
  6. input-origin 只有字段名、没有 request/config 来源记录：ARTIFACT_INVALID；
  7. sink-execution 的 Trace 不含 sink 执行事件：ARTIFACT_INVALID；
  8. artifact.tool 为 llm/agent/manual/self/人工 等模型/代理/人工来源：拒绝；
  9. 原始产物缺失 / 只有 artifact.id / 没有 artifact_root：unverifiable（blocked）；
 10. board_transitions.confirmed 集成：MISSING / INVALID / UNVERIFIABLE / 通过，
     validated 仍不强制 artifact（回归），既有语义错误码优先于产物错误；
 11. evidence_verify.py 命令行退出码 0 / 1 / 3。

退出码：0 全部通过；1 存在失败。
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import traceback
from typing import Any, Dict, List

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import evidence_verify as EV  # noqa: E402
import board_transitions as BT  # noqa: E402

FW = "a" * 64
TGT = "b" * 64
FW_OTHER = "c" * 64
TGT_OTHER = "d" * 64
RUN = "R02-SELFTEST-RUN"
EID = "E-R02-1"

ALL_CRITERIA = ["sink_reachable", "user_controlled_input", "command_execution"]
SPECS = BT.CRITERION_SUPPORT["command-injection"]

_PASS = 0
_FAIL = 0
_FAILURES: List[str] = []


# ── 断言小工具 ────────────────────────────────────────────────────────────

def check(name: str, cond: Any, detail: str = "") -> None:
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print("PASS  " + name)
    else:
        _FAIL += 1
        _FAILURES.append(name)
        msg = "FAIL  " + name
        if detail:
            msg += "  [" + detail + "]"
        print(msg)


def eq(name: str, actual: Any, expected: Any) -> None:
    check(name, actual == expected, "expected=%r actual=%r" % (expected, actual))


def _codes(result: Dict[str, Any]) -> List[str]:
    return [str(e.get("code")) for e in (result.get("errors") or [])]


def _clone(obj: Any) -> Any:
    return json.loads(json.dumps(obj))


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ── 合成产物 / 证据 ───────────────────────────────────────────────────────

def _write(root: str, rel: str, payload: bytes) -> str:
    path = os.path.join(root, rel)
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(payload)
    return path


def _artifact(root: str, rel: str, payload: bytes,
              extra: Dict[str, Any]) -> Dict[str, Any]:
    _write(root, rel, payload)
    art: Dict[str, Any] = {
        "id": "ART-" + rel.replace("/", "-").replace(os.sep, "-"),
        "path": rel,
        "sha256": _sha(payload),
        "size": len(payload),
        "tool": "qiling",
        "tool_version": "1.4.6",
        "firmware_sha256": FW,
        "target_sha256": TGT,
    }
    art.update(extra)
    return art


def _supports(root: str) -> List[Dict[str, Any]]:
    cfg = _artifact(root, "cfg/callpath.bin", b"cfg:main->handle_upnp->execve\n", {
        "cfg_nodes": ["main", "handle_upnp", "execve"],
        "cfg_edges": [["main", "handle_upnp"], ["handle_upnp", "execve"]],
        "function": "execve",
        "offset": "0x4010",
    })
    origin = _artifact(root, "http/request.bin",
                       b"GET /cgi-bin/upnp?cmd=id HTTP/1.0\n", {
                           "request_id": "req-7",
                           "field": "cmd",
                           "propagation": ["query.cmd", "handler.arg",
                                           "execve.argv"],
                       })
    sink = _artifact(
        root, "trace/execve.jsonl",
        b'{"type":"execve","sink":"execve","argv":["/bin/sh","-c","id"]}\n',
        {"trace_event": {"type": "execve", "sink": "execve", "pid": 4242},
         "function": "execve",
         "argv": ["/bin/sh", "-c", "id"]})
    return [
        {"criterion": "sink_reachable", "kind": "call-path",
         "details": {"path": ["main", "handle_upnp", "execve"],
                     "function": "execve", "artifact": cfg}},
        {"criterion": "user_controlled_input", "kind": "input-origin",
         "details": {"origin": "HTTP query", "field": "cmd",
                     "artifact": origin}},
        {"criterion": "command_execution", "kind": "sink-execution",
         "details": {"sink": "execve", "argv": ["/bin/sh", "-c", "id"],
                     "artifact": sink}},
    ]


def _evidence(root: str) -> Dict[str, Any]:
    return {
        "schema": "evidence/1.1",
        "evidence_id": EID,
        "run_id": RUN,
        "firmware_sha256": FW,
        "target_sha256": TGT,
        "type": "emulation",
        "status": "parsed",
        "observed_at": "2026-11-19T12:00:00Z",
        "source": {"type": "emulation", "tool": "qiling",
                   "tool_version": "1.4.6"},
        "event": {"type": "execve", "trigger": True},
        "supports": _supports(root),
    }


def _verify(ev: Any, root: Any = None, criteria: Any = None,
            specs: Any = None, fw: Any = FW, tgt: Any = TGT) -> Dict[str, Any]:
    return EV.verify_evidence(
        ev,
        artifact_root=root,
        required_criteria=ALL_CRITERIA if criteria is None else criteria,
        criterion_specs=SPECS if specs is None else specs,
        expected_firmware_sha256=fw,
        expected_target_sha256=tgt,
    )


def _expect(prefix: str, ev: Any, root: Any, status: str, code: str,
            codes_any: Any = (), criteria: Any = None, specs: Any = None,
            fw: Any = FW, tgt: Any = TGT) -> Dict[str, Any]:
    res = _verify(ev, root, criteria=criteria, specs=specs, fw=fw, tgt=tgt)
    eq(prefix + " status=" + status, res.get("status"), status)
    check(prefix + " ok=False", res.get("ok") is False,
          "code=%r" % (res.get("code"),))
    eq(prefix + " code=" + code, res.get("code"), code)
    if codes_any:
        got = _codes(res)
        check(prefix + " 错误码含 " + "/".join(codes_any),
              all(c in got for c in codes_any), "actual=%r" % (got,))
    return res


# ── 第 1 部分：验证器三层检查 ─────────────────────────────────────────────

def run_verifier_tests(root: str) -> None:
    print("\n[1] evidence_verify 三层验证（Schema / Semantic / Artifact）")
    ev = _evidence(root)

    res = _verify(ev, root)
    eq("L01 合法 artifact status=ok", res.get("status"), "ok")
    check("L02 合法 artifact ok=True", res.get("ok") is True,
          "code=%r" % (res.get("code"),))
    eq("L03 合法 artifact code=EVIDENCE_VERIFIED", res.get("code"),
       "EVIDENCE_VERIFIED")
    eq("L04 合法 artifact 无 errors", res.get("errors"), [])
    eq("L05 三个判据各有一条产物记录",
       [a.get("criterion") for a in (res.get("artifacts") or [])],
       ALL_CRITERIA)
    check("L06 每条产物都已重算文件 SHA256",
          all(a.get("file_verified") is True
              for a in (res.get("artifacts") or [])),
          repr([(a.get("criterion"), a.get("file_verified"))
                for a in (res.get("artifacts") or [])]))
    check("L07 checked 覆盖三层与文件哈希",
          len(res.get("checked") or []) >= 6, repr(res.get("checked")))
    check("L08 required_criteria 回显", res.get("required_criteria") ==
          ALL_CRITERIA, repr(res.get("required_criteria")))

    # 无 artifact：不得凭 Evidence 自述确认
    ev_no_art = _clone(ev)
    for item in ev_no_art["supports"]:
        item["details"].pop("artifact", None)
    _expect("L10 无 artifact", ev_no_art, root, "missing", "ARTIFACT_MISSING",
            codes_any=("ARTIFACT_MISSING",))

    # SHA256 不符 / 大小不符
    ev_bad_sha = _clone(ev)
    ev_bad_sha["supports"][0]["details"]["artifact"]["sha256"] = "0" * 64
    _expect("L11 SHA256 不符", ev_bad_sha, root, "invalid",
            "ARTIFACT_INVALID", codes_any=("ARTIFACT_SHA256_MISMATCH",))

    ev_bad_size = _clone(ev)
    ev_bad_size["supports"][1]["details"]["artifact"]["size"] += 7
    _expect("L12 size 不符", ev_bad_size, root, "invalid",
            "ARTIFACT_INVALID", codes_any=("ARTIFACT_SIZE_MISMATCH",))

    # 固件 / 目标二进制绑定不符
    ev_bad_fw = _clone(ev)
    ev_bad_fw["supports"][0]["details"]["artifact"]["firmware_sha256"] = FW_OTHER
    _expect("L13 产物绑定其他固件", ev_bad_fw, root, "invalid",
            "ARTIFACT_INVALID", codes_any=("ARTIFACT_FIRMWARE_MISMATCH",))

    ev_bad_tgt = _clone(ev)
    ev_bad_tgt["supports"][2]["details"]["artifact"]["target_sha256"] = TGT_OTHER
    _expect("L14 产物绑定其他目标二进制", ev_bad_tgt, root, "invalid",
            "ARTIFACT_INVALID", codes_any=("ARTIFACT_TARGET_MISMATCH",))

    _expect("L15 候选固件与产物不符", ev, root, "invalid",
            "ARTIFACT_INVALID", codes_any=("ARTIFACT_FIRMWARE_MISMATCH",),
            fw=FW_OTHER)

    # CFG 节点 / 边缺失
    ev_cfg_node = _clone(ev)
    ev_cfg_node["supports"][0]["details"]["artifact"]["cfg_nodes"] = \
        ["main", "other"]
    _expect("L16 CFG 节点缺失", ev_cfg_node, root, "invalid",
            "ARTIFACT_INVALID", codes_any=("ARTIFACT_CFG_NODE_MISSING",))

    ev_cfg_edge = _clone(ev)
    ev_cfg_edge["supports"][0]["details"]["artifact"]["cfg_edges"] = \
        [["main", "handle_upnp"]]
    _expect("L17 CFG 边缺失", ev_cfg_edge, root, "invalid",
            "ARTIFACT_INVALID", codes_any=("ARTIFACT_CFG_EDGE_MISSING",))

    # 只有字段名，没有来源记录
    ev_field_only = _clone(ev)
    ev_field_only["supports"][1]["details"].pop("origin", None)
    _expect("L18 input-origin 缺 origin 来源", ev_field_only, root, "invalid",
            "ARTIFACT_INVALID", codes_any=("EVIDENCE_SEMANTICS_MISSING",))

    ev_no_source = _clone(ev)
    ev_no_source["supports"][1]["details"]["artifact"].pop("request_id", None)
    _expect("L19 input-origin 无 request/config 记录", ev_no_source, root,
            "invalid", "ARTIFACT_INVALID",
            codes_any=("ARTIFACT_KIND_MATERIAL_MISSING",))

    # Trace 不含 sink 执行事件
    ev_no_sink = _clone(ev)
    ev_no_sink["supports"][2]["details"]["artifact"]["trace_event"] = \
        {"type": "open", "name": "/etc/passwd"}
    _expect("L20 Trace 无 sink 执行事件", ev_no_sink, root, "invalid",
            "ARTIFACT_INVALID", codes_any=("ARTIFACT_SINK_NOT_IN_TRACE",))

    ev_no_trace = _clone(ev)
    ev_no_trace["supports"][2]["details"]["artifact"].pop("trace_event", None)
    _expect("L21 Trace 事件缺失", ev_no_trace, root, "invalid",
            "ARTIFACT_INVALID",
            codes_any=("ARTIFACT_KIND_MATERIAL_MISSING",))

    # LLM / 代理 / 人工自证
    for tool in ("llm", "agent", "manual", "self", "human", "人工"):
        ev_llm = _clone(ev)
        for item in ev_llm["supports"]:
            item["details"]["artifact"]["tool"] = tool
        _expect("L22 LLM 自证拒绝 tool=" + tool, ev_llm, root, "invalid",
                "ARTIFACT_INVALID",
                codes_any=("ARTIFACT_TOOL_UNTRUSTED",))
    check("L23 is_untrusted_tool 判定模型/代理/人工",
          all(EV.is_untrusted_tool(t) for t in
              ("llm", "agent", "manual", "self", "human", "人工", "gpt-4")))
    check("L24 is_untrusted_tool 不误伤真实工具",
          not any(EV.is_untrusted_tool(t) for t in
                  ("qiling", "angr", "Ghidra", "rizin", "gdb")))

    # 原始产物缺失 / 只有 id / 没有 artifact_root => unverifiable（blocked）
    ev_missing = _clone(ev)
    ev_missing["supports"][2]["details"]["artifact"]["path"] = \
        "trace/not-found.jsonl"
    _expect("L30 产物文件缺失 blocked", ev_missing, root, "unverifiable",
            "ARTIFACT_UNVERIFIABLE", codes_any=("ARTIFACT_FILE_NOT_FOUND",))

    ev_id_only = _clone(ev)
    ev_id_only["supports"][0]["details"]["artifact"].pop("path", None)
    _expect("L31 只有 artifact.id blocked", ev_id_only, root, "unverifiable",
            "ARTIFACT_UNVERIFIABLE", codes_any=("ARTIFACT_ID_ONLY",))

    _expect("L32 没有 artifact_root blocked", ev, None, "unverifiable",
            "ARTIFACT_UNVERIFIABLE", codes_any=("ARTIFACT_ROOT_MISSING",))

    _expect("L33 artifact_root 不存在 blocked", ev,
            os.path.join(root, "no-such-dir"), "unverifiable",
            "ARTIFACT_UNVERIFIABLE", codes_any=("ARTIFACT_ROOT_MISSING",))

    ev_escape = _clone(ev)
    ev_escape["supports"][0]["details"]["artifact"]["path"] = \
        "../../escape.bin"
    _expect("L34 产物路径越界", ev_escape, root, "invalid",
            "ARTIFACT_INVALID", codes_any=("ARTIFACT_PATH_ESCAPE",))

    # metadata 格式
    ev_bad_sha_fmt = _clone(ev)
    ev_bad_sha_fmt["supports"][0]["details"]["artifact"]["sha256"] = "xyz"
    _expect("L35 sha256 格式非法", ev_bad_sha_fmt, root, "invalid",
            "ARTIFACT_INVALID", codes_any=("ARTIFACT_SHA256_INVALID",))

    ev_bad_ver = _clone(ev)
    ev_bad_ver["supports"][1]["details"]["artifact"]["tool_version"] = "unknown"
    _expect("L36 工具版本占位值", ev_bad_ver, root, "invalid",
            "ARTIFACT_INVALID",
            codes_any=("ARTIFACT_TOOL_VERSION_INVALID",))

    # schema 层
    res = _verify("not-an-object", root)
    eq("L37 非对象证据 status=invalid", res.get("status"), "invalid")
    eq("L38 非对象证据 code=EVIDENCE_INVALID", res.get("code"),
       "EVIDENCE_INVALID")

    ev_bad_schema = _clone(ev)
    ev_bad_schema["schema"] = "evidence/1.0"
    _expect("L39 旧 schema 拒绝", ev_bad_schema, root, "invalid",
            "EVIDENCE_INVALID", codes_any=("EVIDENCE_SCHEMA",))

    ev_kind_bad = _clone(ev)
    ev_kind_bad["supports"][0]["kind"] = "memory-write"
    _expect("L40 判据 kind 不匹配", ev_kind_bad, root, "invalid",
            "EVIDENCE_INVALID", codes_any=("EVIDENCE_KIND_NOT_ALLOWED",))

    _expect("L41 判据不在 supports 中", ev, root, "missing",
            "ARTIFACT_MISSING", codes_any=("EVIDENCE_CRITERION_MISSING",),
            criteria=["memory_write"])
    check("L42 合法证据 unverifiable 列表为空",
          _verify(ev, root).get("unverifiable") == [])


# ── 第 2 部分：board_transitions confirmed 集成 ───────────────────────────

def _candidate() -> Dict[str, Any]:
    return {"candidate_id": "C-R02", "status": "pending_dynamic_validation",
            "category": "command-injection", "run_id": RUN,
            "firmware_sha256": FW, "target_sha256": TGT}


def _policy(root: Any, with_root: bool = True,
            overrides: Any = None) -> Dict[str, Any]:
    pol: Dict[str, Any] = {
        "vuln_type": "command-injection",
        "target_sha256": TGT,
        "criteria": {c: True for c in ALL_CRITERIA},
        "criterion_evidence": {c: [EID] for c in ALL_CRITERIA},
    }
    if with_root:
        pol["artifact_root"] = root
    if overrides:
        pol.update(overrides)
    return pol


def _board(ev: Any, root: Any = None, to_state: str = "confirmed",
           with_root: bool = True, overrides: Any = None) -> Dict[str, Any]:
    return BT.validate_transition(
        _candidate(), to_state, evidence=[ev],
        policy=_policy(root, with_root=with_root, overrides=overrides),
        run_id=RUN, firmware_sha256=FW)


def _board_expect(prefix: str, ev: Any, code: str, status: str,
                  root: Any = None, with_root: bool = True,
                  overrides: Any = None) -> Dict[str, Any]:
    res = _board(ev, root, with_root=with_root, overrides=overrides)
    eq(prefix + " code=" + code, res.get("code"), code)
    check(prefix + " ok=False", res.get("ok") is False,
          "code=%r" % (res.get("code"),))
    eq(prefix + " artifact_status=" + status, res.get("artifact_status"),
       status)
    return res


def run_board_tests(root: str) -> None:
    print("\n[2] board_transitions confirmed 集成（R-02 产物绑定）")
    ev = _evidence(root)

    res = _board(ev, root)
    eq("B01 合法产物 allowed", res.get("ok"), True)
    eq("B02 合法产物 code=OK", res.get("code"), "OK")
    bindings = res.get("artifact_bindings") or []
    eq("B03 confirmed 记录 3 条产物绑定",
       [b.get("criterion") for b in bindings], ALL_CRITERIA)
    check("B04 绑定均为 artifact_status=ok",
          all(b.get("artifact_status") == "ok" for b in bindings),
          repr([(b.get("criterion"), b.get("artifact_status"))
                for b in bindings]))
    check("B05 绑定记录 evidence_id",
          all(b.get("evidence_id") == EID for b in bindings))

    ev_no_art = _clone(ev)
    for item in ev_no_art["supports"]:
        item["details"].pop("artifact", None)
    _board_expect("B10 无 artifact 拒绝", ev_no_art,
                  "CONFIRM_ARTIFACT_MISSING", "missing", root)

    ev_bad_sha = _clone(ev)
    ev_bad_sha["supports"][0]["details"]["artifact"]["sha256"] = "0" * 64
    res = _board_expect("B11 SHA 不符拒绝", ev_bad_sha,
                        "CONFIRM_ARTIFACT_INVALID", "invalid", root)
    check("B12 错误上下文含 artifact 错误码",
          "ARTIFACT_SHA256_MISMATCH"
          in [e.get("code") for e in (res.get("errors") or [])],
          repr([e.get("code") for e in (res.get("errors") or [])]))
    eq("B13 错误上下文含判据", res.get("criterion"), "sink_reachable")
    eq("B14 错误上下文含 evidence_id", res.get("evidence_id"), EID)

    _board_expect("B15 无 artifact_root 拒绝（fail-closed）", ev,
                  "CONFIRM_ARTIFACT_UNVERIFIABLE", "unverifiable", root,
                  with_root=False)

    ev_missing = _clone(ev)
    ev_missing["supports"][2]["details"]["artifact"]["path"] = \
        "trace/not-found.jsonl"
    res = _board_expect("B16 产物文件缺失拒绝", ev_missing,
                        "CONFIRM_ARTIFACT_UNVERIFIABLE", "unverifiable", root)
    check("B17 缺失错误为 ARTIFACT_FILE_NOT_FOUND",
          "ARTIFACT_FILE_NOT_FOUND"
          in [e.get("code") for e in (res.get("errors") or [])],
          repr([e.get("code") for e in (res.get("errors") or [])]))

    ev_id_only = _clone(ev)
    ev_id_only["supports"][1]["details"]["artifact"].pop("path", None)
    _board_expect("B18 只有 id 拒绝", ev_id_only,
                  "CONFIRM_ARTIFACT_UNVERIFIABLE", "unverifiable", root)

    ev_llm = _clone(ev)
    for item in ev_llm["supports"]:
        item["details"]["artifact"]["tool"] = "llm"
    _board_expect("B19 LLM 自证拒绝", ev_llm,
                  "CONFIRM_ARTIFACT_INVALID", "invalid", root)

    ev_manual = _clone(ev)
    ev_manual["supports"][1]["details"]["artifact"]["tool"] = "manual"
    _board_expect("B20 人工记录不能单独确认", ev_manual,
                  "CONFIRM_ARTIFACT_INVALID", "invalid", root)

    ev_bad_fw = _clone(ev)
    ev_bad_fw["supports"][0]["details"]["artifact"]["firmware_sha256"] = \
        FW_OTHER
    _board_expect("B21 绑定其他固件拒绝", ev_bad_fw,
                  "CONFIRM_ARTIFACT_INVALID", "invalid", root)

    ev_bad_tgt = _clone(ev)
    ev_bad_tgt["supports"][2]["details"]["artifact"]["target_sha256"] = \
        TGT_OTHER
    _board_expect("B22 绑定其他目标二进制拒绝", ev_bad_tgt,
                  "CONFIRM_ARTIFACT_INVALID", "invalid", root)

    # 既有语义错误码必须优先于产物检查（错误顺序回归，此时还未进入产物层）
    ev_sem = _clone(ev)
    ev_sem["supports"][0]["kind"] = "memory-write"
    res = _board(ev_sem, root)
    eq("B23 既有语义错误码优先", res.get("code"), "CONFIRM_CRITERION_SEMANTICS")
    check("B24 语义失败时未执行产物检查",
          res.get("ok") is False and res.get("artifact_status") is None,
          repr((res.get("ok"), res.get("artifact_status"))))

    # validated 不强制 artifact：R-02 只收紧 confirmed
    res = _board(ev_no_art, None, to_state="validated", with_root=False)
    eq("B30 validated 不要求 artifact（回归）", res.get("ok"), True)
    eq("B31 validated 成功 code=OK", res.get("code"), "OK")
    eq("B32 validated 无产物绑定", res.get("artifact_bindings"), [])

    _board_expect("B33 artifact_root 类型非法", ev,
                  "CONFIRM_ARTIFACT_INVALID", "invalid", root,
                  overrides={"artifact_root": 123})
    _board_expect("B34 artifact_root 目录不存在", ev,
                  "CONFIRM_ARTIFACT_UNVERIFIABLE", "unverifiable",
                  root, overrides={"artifact_root":
                                   os.path.join(root, "nope-dir")})

    # 无产物时不能把候选升成 confirmed：终态未写入由调用方决定
    res = _board(ev_no_art, root)
    check("B35 confirmed 失败时不会返回 from/to 允许标志",
          res.get("ok") is False and res.get("to") == "confirmed",
          repr((res.get("ok"), res.get("to"))))


# ── 第 3 部分：命令行退出码 ───────────────────────────────────────────────

def run_cli_tests(root: str, tmp: str) -> None:
    print("\n[3] evidence_verify.py 命令行")
    ev = _evidence(root)
    ev_bad_sha = _clone(ev)
    ev_bad_sha["supports"][0]["details"]["artifact"]["sha256"] = "0" * 64
    ev_missing = _clone(ev)
    ev_missing["supports"][2]["details"]["artifact"]["path"] = \
        "trace/not-found.jsonl"
    script = os.path.join(HERE, "evidence_verify.py")

    cases = [
        ("C01 合法证据退出码 0", ev, 0),
        ("C02 SHA 不符退出码 1", ev_bad_sha, 1),
        ("C03 产物缺失退出码 3", ev_missing, 3),
    ]
    for name, payload, want in cases:
        tag = name.split()[0]
        ev_path = os.path.join(tmp, tag + "-evidence.json")
        out_path = os.path.join(tmp, tag + "-result.json")
        with open(ev_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False)
        proc = subprocess.run(
            [sys.executable, script, "--evidence", ev_path,
             "--artifact-root", root, "--vuln-type", "command-injection",
             "--firmware-sha256", FW, "--target-sha256", TGT,
             "--json", out_path, "--quiet"],
            capture_output=True, text=True,
            cwd=os.path.dirname(root))
        eq(name, proc.returncode, want)
        if proc.returncode != want:
            print("      stderr=" + (proc.stderr or "")[:500])
        if os.path.isfile(out_path):
            with open(out_path, "r", encoding="utf-8") as fh:
                payload_out = json.load(fh)
            eq(name + " 结果文件 ok", payload_out.get("ok"), want == 0)


# ── 入口 ──────────────────────────────────────────────────────────────────

def main() -> int:
    global _FAIL
    tmp = tempfile.mkdtemp(prefix="r02-evidence-")
    try:
        root = os.path.join(tmp, "artifacts")
        os.makedirs(root, exist_ok=True)
        run_verifier_tests(root)
        run_board_tests(root)
        run_cli_tests(root, tmp)
    except Exception:  # noqa: BLE001 - 测试脚本自身异常也必须报失败
        traceback.print_exc()
        _FAIL += 1
        _FAILURES.append("测试脚本异常中断")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    total = _PASS + _FAIL
    print("\n" + "=" * 66)
    print("R-02 evidence 三层验证独立测试")
    print("通过: %d   失败: %d   总断言: %d" % (_PASS, _FAIL, total))
    if _FAILURES:
        print("失败项：")
        for name in _FAILURES:
            print("  - " + name)
        return 1
    print("全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
