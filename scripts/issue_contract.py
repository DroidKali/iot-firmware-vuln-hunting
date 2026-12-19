#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""issue tracker 离线契约（M13-03）。

把 docs/agents/issue-tracker.md 的关键操作收敛到
docs/agents/issue-tracker.contract.json，并在不写 GitHub 的前提下验证：

* manifest 的结构与不变量（权限、确认、最低版本、API fallback、写后回读）；
* issue-tracker.md 与 manifest 的关键命令双向同步；
* preflight() 通过可替换的 gh 命令做只读预检（--version / auth status / repo view）；
* readback_matches() / evaluate_write() 判定写后回读，回读不一致不能报告成功。

本模块只调用 gh 的只读预检命令，不执行创建、修改、关闭 issue 的命令。
纯标准库，Python 3.10+。

用法：
    python scripts/issue_contract.py   # 只做 manifest + 文档同步校验，不调用 gh
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any, Dict, List, Optional, Sequence, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

MANIFEST_REL = os.path.join("docs", "agents", "issue-tracker.contract.json")
DOC_REL = os.path.join("docs", "agents", "issue-tracker.md")

SCHEMA_VERSION = "issue-tracker-contract/1.0"
REPOSITORY = "DroidKali/iot-firmware-vuln-hunting"
PERMISSIONS = ["READ", "TRIAGE", "WRITE", "MAINTAIN", "ADMIN"]
WRITE_PERMISSIONS = ["TRIAGE", "WRITE", "MAINTAIN", "ADMIN"]
PREFLIGHT_IDS = ["gh-version", "gh-auth", "repo-permission", "repo-target"]

_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_GH_VERSION_RE = re.compile(r"gh version\s+(\d+\.\d+\.\d+)")


def manifest_path(root: Optional[str] = None) -> str:
    return os.path.join(root or ROOT, MANIFEST_REL)


def doc_path(root: Optional[str] = None) -> str:
    return os.path.join(root or ROOT, DOC_REL)


def load_manifest(root: Optional[str] = None) -> Dict[str, Any]:
    with open(manifest_path(root), encoding="utf-8") as fh:
        return json.load(fh)


def load_doc(root: Optional[str] = None) -> str:
    with open(doc_path(root), encoding="utf-8") as fh:
        return fh.read()


def _version_tuple(value: str) -> Optional[Tuple[int, int, int]]:
    m = _VERSION_RE.match(value or "")
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def version_at_least(actual: str, required: Optional[str]) -> bool:
    """actual >= required；required 为空表示无下限；有下限时任一版本格式非法返回 False。"""
    if not required:
        return True
    a, r = _version_tuple(actual), _version_tuple(required)
    return a is not None and r is not None and a >= r


def _is_gh_command_list(value: Any) -> bool:
    return (isinstance(value, list)
            and all(isinstance(c, str) and c.startswith("gh ") for c in value))


def validate_manifest(manifest: Any) -> List[str]:
    """检查 manifest 的结构与不变量；返回错误消息列表，空列表表示通过。"""
    errs: List[str] = []
    if not isinstance(manifest, dict):
        return ["manifest 必须是 JSON 对象"]

    def need(ok: bool, msg: str) -> None:
        if not ok:
            errs.append(msg)

    need(manifest.get("schema_version") == SCHEMA_VERSION,
         "schema_version 应为 " + SCHEMA_VERSION)
    need(manifest.get("repository") == REPOSITORY,
         "repository 应为 " + REPOSITORY)
    need(manifest.get("doc") == "docs/agents/issue-tracker.md",
         "doc 应为 docs/agents/issue-tracker.md")
    need(manifest.get("permissions") == PERMISSIONS,
         "permissions 应为 " + "/".join(PERMISSIONS))
    need(manifest.get("write_permissions") == WRITE_PERMISSIONS,
         "write_permissions 应为 " + "/".join(WRITE_PERMISSIONS))

    pre = manifest.get("preflight")
    if not isinstance(pre, list) or len(pre) != 4:
        errs.append("preflight 应为 4 条")
    else:
        need([p.get("id") if isinstance(p, dict) else None for p in pre] == PREFLIGHT_IDS,
             "preflight id 顺序应为 " + ", ".join(PREFLIGHT_IDS))
        for i, p in enumerate(pre):
            need(isinstance(p, dict) and isinstance(p.get("command"), str)
                 and p["command"].startswith("gh "),
                 f"preflight[{i}].command 必须以 gh 开头")

    ops = manifest.get("operations")
    if not isinstance(ops, list):
        errs.append("operations 应为列表")
        ops = []
    need(len(ops) == 10, f"operations 应为 10 个，当前 {len(ops)}")
    seen = set()
    reads = writes = 0
    for i, op in enumerate(ops):
        tag = f"operations[{i}]"
        if not isinstance(op, dict):
            errs.append(tag + " 必须是对象")
            continue
        oid = op.get("id")
        if not isinstance(oid, str) or not oid:
            errs.append(tag + ".id 缺失")
        elif oid in seen:
            errs.append("operations id 重复: " + oid)
        else:
            seen.add(oid)
        kind = op.get("kind")
        if kind not in ("read", "write"):
            errs.append(tag + ".kind 必须是 read/write")
        cmds = op.get("commands")
        if not (isinstance(cmds, list) and cmds and _is_gh_command_list(cmds)):
            errs.append(tag + ".commands 必须是非空 gh 命令列表")
        fb = op.get("api_fallbacks")
        if not _is_gh_command_list(fb):
            errs.append(tag + ".api_fallbacks 必须是 gh 命令列表")
            fb = []
        rb = op.get("readback")
        if not isinstance(rb, list):
            errs.append(tag + ".readback 必须是列表")
            rb = []
        mv = op.get("min_gh_version")
        if mv is not None:
            if not isinstance(mv, str) or not _VERSION_RE.match(mv):
                errs.append(tag + ".min_gh_version 必须是 x.y.z")
            if not fb:
                errs.append(tag + " 有 min_gh_version 但没有 api_fallbacks")
        if kind == "read":
            reads += 1
            need(op.get("min_permission") == "READ",
                 tag + ".min_permission 应为 READ")
        elif kind == "write":
            writes += 1
            need(op.get("min_permission") == "TRIAGE",
                 tag + ".min_permission 应为 TRIAGE")
            need(op.get("requires_repo_confirmation") is True,
                 tag + " 写操作必须 requires_repo_confirmation")
            need(op.get("requires_intent_confirmation") is True,
                 tag + " 写操作必须 requires_intent_confirmation")
            need(bool(rb), tag + " 写操作必须有 readback")
    need(reads == 3, f"读操作应为 3 个，当前 {reads}")
    need(writes == 7, f"写操作应为 7 个，当前 {writes}")

    ds = manifest.get("doc_sync")
    if not isinstance(ds, dict):
        errs.append("doc_sync 应为对象")
    else:
        for key in ("generic_mentions", "extra_commands"):
            val = ds.get(key)
            need(isinstance(val, list) and all(isinstance(x, str) for x in val),
                 f"doc_sync.{key} 应为字符串列表")
    return errs


def _doc_gh_commands(doc_text: str) -> List[str]:
    """取文档声明的 gh 命令：行内代码 + fenced 代码块中的 gh 行。"""
    found: List[str] = []
    in_fence = False
    for line in doc_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            continue
        if not in_fence:
            continue
        candidate = stripped[2:].strip() if stripped.startswith("$ ") else stripped
        if candidate == "gh" or candidate.startswith("gh "):
            found.append(candidate)
    for span in re.findall(r"`([^`\n]+)`", doc_text):
        if span == "gh" or span.startswith("gh "):
            found.append(span)
    return found


def doc_sync_errors(manifest: Dict[str, Any], doc_text: str) -> List[str]:
    """双向检查：manifest 命令都在文档里；文档里的 gh 代码片段都在 manifest 里。"""
    errs: List[str] = []
    known = set()
    for p in manifest.get("preflight") or []:
        if isinstance(p, dict) and isinstance(p.get("command"), str):
            known.add(p["command"])
    for op in manifest.get("operations") or []:
        if not isinstance(op, dict):
            continue
        for key in ("commands", "api_fallbacks", "readback"):
            for c in op.get(key) or []:
                if isinstance(c, str):
                    known.add(c)
    for c in sorted(known):
        if c not in doc_text:
            errs.append("文档缺少 manifest 命令: " + c)
    ds = manifest.get("doc_sync") or {}
    allowed = (set(known) | set(ds.get("generic_mentions") or [])
               | set(ds.get("extra_commands") or []))
    for span in _doc_gh_commands(doc_text):
        if span not in allowed:
            errs.append("文档里的 gh 命令未登记到 manifest: " + span)
    return errs


def _gh_call(gh_cmd: Sequence[str], args: Sequence[str],
             env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    full = list(gh_cmd) + list(args)
    proc_env = os.environ.copy()
    proc_env.setdefault("GH_PROMPT_DISABLED", "1")
    if env:
        proc_env.update(env)
    try:
        p = subprocess.run(full, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=30, env=proc_env)
    except FileNotFoundError:
        return {"rc": 127, "out": "", "err": "gh not found", "missing": True}
    except subprocess.TimeoutExpired:
        return {"rc": 124, "out": "", "err": "gh timeout", "missing": False}
    except OSError as exc:
        return {"rc": 126, "out": "", "err": str(exc), "missing": False}
    return {"rc": p.returncode, "out": p.stdout or "", "err": p.stderr or "",
            "missing": False}


def probe(gh_cmd: Optional[Sequence[str]] = None,
          env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """只读探测 gh：版本、登录状态、目标仓库与 viewerPermission。"""
    cmd = list(gh_cmd) if gh_cmd else ["gh"]
    errors: List[str] = []
    version: Optional[str] = None
    auth_ok = False
    repository: Optional[str] = None
    permission: Optional[str] = None

    rv = _gh_call(cmd, ["--version"], env)
    if rv["missing"]:
        errors.append("cli_missing")
    elif rv["rc"] != 0:
        errors.append("cli_version_failed")
    else:
        mm = _GH_VERSION_RE.search(rv["out"] + "\n" + rv["err"])
        if mm:
            version = mm.group(1)
        else:
            errors.append("cli_version_unreadable")

    if not errors:
        ra = _gh_call(cmd, ["auth", "status"], env)
        auth_ok = ra["rc"] == 0
        if not auth_ok:
            errors.append("not_authenticated")

    if not errors:
        rr = _gh_call(cmd, ["repo", "view", "--json",
                            "nameWithOwner,viewerPermission"], env)
        if rr["rc"] != 0:
            errors.append("repo_view_failed")
        else:
            try:
                data = json.loads(rr["out"])
            except (ValueError, TypeError):
                data = None
            if not isinstance(data, dict):
                errors.append("repo_view_invalid")
            else:
                repository = data.get("nameWithOwner")
                permission = data.get("viewerPermission")
                if not isinstance(repository, str) or not repository:
                    errors.append("repo_unknown")
                if permission not in PERMISSIONS:
                    errors.append("unknown_permission")

    return {"gh_version": version, "auth_ok": auth_ok,
            "repository": repository, "viewer_permission": permission,
            "errors": errors}


def _find_operation(manifest: Dict[str, Any],
                    operation_id: str) -> Optional[Dict[str, Any]]:
    for op in manifest.get("operations") or []:
        if isinstance(op, dict) and op.get("id") == operation_id:
            return op
    return None


def _deny(operation_id: str, reason: str) -> Dict[str, Any]:
    return {"operation": operation_id, "decision": "deny", "mode": None,
            "ok": False, "reasons": [reason]}


def preflight(operation_id: str, *, gh_cmd: Optional[Sequence[str]] = None,
              env: Optional[Dict[str, str]] = None,
              intent_confirmed: bool = False,
              repo_confirmed: bool = False,
              manifest: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """只读预检 + 门禁判定，返回 decision=allow|fallback|deny。

    write 操作额外要求 intent_confirmed 与 repo_confirmed 为 True；
    只读操作不需要这两个确认。
    """
    m = manifest if manifest is not None else load_manifest()
    op = _find_operation(m, operation_id)
    if op is None:
        return _deny(operation_id, "unknown_operation")
    out: Dict[str, Any] = {"operation": operation_id, "decision": "deny",
                           "mode": None, "ok": False, "reasons": []}

    p = probe(gh_cmd, env)
    out.update({"gh_version": p["gh_version"], "repository": p["repository"],
                "viewer_permission": p["viewer_permission"]})
    if p["errors"]:
        out["reasons"] = list(p["errors"])
        return out

    reasons: List[str] = []
    if p["repository"] != m.get("repository"):
        reasons.append("wrong_repo")
    perm = p["viewer_permission"]
    if perm not in (m.get("permissions") or []):
        reasons.append("unknown_permission")
    if op.get("kind") == "write":
        if perm not in (m.get("write_permissions") or []):
            reasons.append("permission_denied")
        if not intent_confirmed:
            reasons.append("intent_not_confirmed")
        if not repo_confirmed:
            reasons.append("repo_not_confirmed")
    if reasons:
        out["reasons"] = reasons
        return out

    minv = op.get("min_gh_version")
    if minv and not version_at_least(p["gh_version"] or "", minv):
        out["reasons"] = ["cli_too_old"]
        if op.get("api_fallbacks"):
            out["decision"] = "fallback"
            out["mode"] = "api"
            out["ok"] = True
        return out

    out["decision"] = "allow"
    out["mode"] = "cli"
    out["ok"] = True
    return out


def readback_matches(expected: Any, actual: Any) -> bool:
    """expected 是实际回读的字段子集；空/缺失一律不匹配。"""
    if not expected:
        return False
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return False
        return all(k in actual and actual[k] == v for k, v in expected.items())
    return expected == actual


def evaluate_write(operation_id: str, *, gh_cmd: Optional[Sequence[str]] = None,
                   env: Optional[Dict[str, str]] = None,
                   intent_confirmed: bool = False,
                   repo_confirmed: bool = False,
                   expected: Any = None, actual: Any = None,
                   manifest: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """写门禁：预检通过且回读一致才返回 ok=True。"""
    m = manifest if manifest is not None else load_manifest()
    op = _find_operation(m, operation_id)
    if op is None:
        return _deny(operation_id, "unknown_operation")
    if op.get("kind") != "write":
        return _deny(operation_id, "not_write_operation")
    out = preflight(operation_id, gh_cmd=gh_cmd, env=env,
                    intent_confirmed=intent_confirmed,
                    repo_confirmed=repo_confirmed, manifest=m)
    if not out.get("ok"):
        return out
    if not readback_matches(expected, actual):
        out = dict(out)
        out["ok"] = False
        out["decision"] = "deny"
        out["reasons"] = list(out.get("reasons") or []) + ["readback_mismatch"]
    return out


def main() -> int:
    manifest = load_manifest()
    errs = validate_manifest(manifest) + doc_sync_errors(manifest, load_doc())
    if errs:
        print("issue-contract: FAIL")
        for err in errs:
            print(" - " + err)
        return 1
    print(f"issue-contract: PASS ({len(manifest.get('operations') or [])} operations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
