#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bench_source_selftest.py —— Source Adapter 层自测（离线、纯标准库）。

覆盖计划 §3 / §12 M1 的验收点：
  - 受限 YAML 的合法语法、malformed 语法、超长/超深输入拒绝；
  - IoTVulBench / IoT-vulhub / IoTPwnBench 三个适配器的扫描输出与 bench-source-candidates/1.0 schema；
  - 路径遍历、符号链接/junction 逃逸、单文件体积上限的错误降级；
  - 无固件案例（firmware_present=false、reproduction_case_only=true）、八类材料分类、
    流式 SHA256 正确性、路径统一用 /；
  - .git/config 与 HEAD 来源读取（只读文件，不执行 git 命令）；
  - CLI 行为：-h/--help rc0，无参数/坏参数 rc2，--json 到 stdout，--out 写文件；
  - 源码断言：适配器不联网、不启动子进程、不执行仓库脚本、不删除文件。

用法：
    python scripts/bench_source_selftest.py [-v] [--keep] [--filter 子串]

退出码：
    0 全部通过；1 存在失败；2 命令行参数错误。

注意：测试全部在临时目录夹具中进行，不访问网络，不读取真实固件仓库。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import traceback

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import bench_source_common as common
import adapter_iotvulbench as iotvulbench_adapter
import adapter_iot_vulhub as iot_vulhub_adapter
import adapter_iotpwnbench as iotpwnbench_adapter

SCRIPTS = ("bench_source_common.py", "adapter_iotvulbench.py",
           "adapter_iot_vulhub.py", "adapter_iotpwnbench.py")
ADAPTER_SCRIPTS = ("adapter_iotvulbench.py", "adapter_iot_vulhub.py",
                   "adapter_iotpwnbench.py")
MARKER = "OUTSIDE-SECRET-MARKER-9f3a77c1"
WINDOWS = os.name == "nt"

WORK = None
KEEP_FILES = False
DIR_LINKS = []


class TestFailure(AssertionError):
    """单条断言失败（由测试框架捕获并计为失败）。"""


class TestSkipped(Exception):
    """环境不支持（例如无权限创建目录链接）时跳过。"""


def expect(condition, message):
    if not condition:
        raise TestFailure(message)


def expect_eq(actual, expected, message):
    if actual != expected:
        raise TestFailure("%s（期望 %r，实际 %r）" % (message, expected, actual))


def expect_in(needle, haystack, message):
    if needle not in haystack:
        raise TestFailure("%s（%r 不在 %r 中）" % (message, needle, haystack))


def expect_raises(exc_type, func, code=None, label=""):
    """执行 func，要求抛出 exc_type；code 不为 None 时同时校验 .code。"""
    name = label or getattr(func, "__name__", "call")
    try:
        func()
    except exc_type as exc:
        if code is not None:
            expect_eq(getattr(exc, "code", None), code,
                      "%s: 异常 code 不符（异常文本: %s）" % (name, exc))
        return exc
    except Exception as exc:  # noqa: BLE001 - 记录任意异常类型便于排查
        raise TestFailure("%s: 期望 %s，实际抛出 %s: %s"
                          % (name, exc_type.__name__, type(exc).__name__, exc))
    raise TestFailure("%s: 期望抛出 %s，但没有抛出异常" % (name, exc_type.__name__))


def fixture_dir(name):
    """在临时根目录下创建（或复用）夹具目录，返回绝对路径。"""
    path = os.path.join(WORK, name)
    os.makedirs(path, exist_ok=True)
    return path


def write_text(base, rel, text):
    path = os.path.join(base, *rel.split("/"))
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return path


def write_bytes(base, rel, data):
    path = os.path.join(base, *rel.split("/"))
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)
    return path


def add_git_metadata(repo, url="https://example.invalid/IoTVulBench.git",
                     commit="a" * 40, branch="main", extra_remotes=None):
    """只写 .git/config、.git/HEAD、refs 文件，绝不执行 git。"""
    lines = ["[core]", "\trepositoryformatversion = 0"]
    remotes = [("origin", url)] + list(extra_remotes or [])
    for name, remote_url in remotes:
        lines.append('[remote "%s"]' % name)
        lines.append("\turl = %s" % remote_url)
    write_text(repo, ".git/config", "\n".join(lines) + "\n")
    write_text(repo, ".git/HEAD", "ref: refs/heads/%s\n" % branch)
    write_text(repo, ".git/refs/heads/%s" % branch, commit + "\n")
    return commit


def create_dir_link(link_path, target_path):
    """创建目录链接：Windows 用 junction（无需特权），其他平台用 symlink。"""
    parent = os.path.dirname(link_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if os.path.isdir(link_path):
        DIR_LINKS.append(link_path)
        return True
    if WINDOWS:
        try:
            subprocess.run(["cmd", "/c", "mklink", "/J", link_path, target_path],
                           capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            pass
        if os.path.isdir(link_path):
            DIR_LINKS.append(link_path)
            return True
    try:
        os.symlink(target_path, link_path, target_is_directory=True)
    except OSError:
        return False
    DIR_LINKS.append(link_path)
    return True


def cleanup_work():
    for link in reversed(DIR_LINKS):
        try:
            if os.path.islink(link):
                os.unlink(link)
            elif os.path.isdir(link):
                os.rmdir(link)
        except OSError:
            pass
    if WORK and not KEEP_FILES:
        shutil.rmtree(WORK, ignore_errors=True)


def run_cli(script, args, timeout=240):
    """在脚本目录下以子进程运行 CLI，统一 UTF-8 解码。"""
    command = [sys.executable, os.path.join(SCRIPT_DIR, script)] + [str(item) for item in args]
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(command, cwd=SCRIPT_DIR, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout, env=env)


def scan_via_cli(script, repo, extra=(), label=""):
    proc = run_cli(script, ["scan", "--repo", repo, "--json"] + list(extra))
    tag = label or script
    expect_eq(proc.returncode, 0, "%s: scan --json 应 rc0，stderr=%s"
              % (tag, proc.stderr.strip()[:800]))
    try:
        document = json.loads(proc.stdout)
    except ValueError as exc:
        raise TestFailure("%s: stdout 不是合法 JSON: %s；前 400 字符: %r"
                          % (tag, exc, proc.stdout[:400]))
    return document, proc


def scan_inproc(module, repo, **kwargs):
    document = module.scan(root=repo, **kwargs)
    return document


def assert_document_schema(document, label):
    """校验 bench-source-candidates/1.0 的固定 schema 与字段语义。"""
    expect(isinstance(document, dict), "%s: 顶层应为 dict" % label)
    expect_eq(document.get("schema"), common.SCHEMA, "%s: 顶层 schema 不符" % label)
    for key in ("adapter", "adapter_version", "source", "candidates", "warnings", "errors"):
        expect_in(key, document, "%s: 缺少顶层字段 %s" % (label, key))
    expect(isinstance(document["adapter"], str) and document["adapter"],
           "%s: adapter 应为非空字符串" % label)
    expect_eq(document["adapter_version"], common.ADAPTER_VERSION,
              "%s: adapter_version 不符" % label)
    expect(isinstance(document["candidates"], list), "%s: candidates 应为 list" % label)
    expect(isinstance(document["warnings"], list), "%s: warnings 应为 list" % label)
    expect(isinstance(document["errors"], list), "%s: errors 应为 list" % label)
    for entry in document["warnings"] + document["errors"]:
        expect(isinstance(entry, dict), "%s: warning/error 条目应为 dict" % label)
        expect(isinstance(entry.get("code"), str) and entry.get("code"),
               "%s: warning/error 缺少 code（%r）" % (label, entry))
    source = document["source"]
    expect(isinstance(source, dict), "%s: source 应为 dict" % label)
    for key in ("repo_url", "commit", "root"):
        expect_in(key, source, "%s: source 缺少字段 %s" % (label, key))
    expect(isinstance(source["root"], str) and os.path.isabs(source["root"]),
           "%s: source.root 应为绝对路径（%r）" % (label, source.get("root")))
    expect("\\" not in source["root"], "%s: source.root 不应含反斜杠（%r）"
           % (label, source["root"]))
    seen_ids = set()
    for index, candidate in enumerate(document["candidates"]):
        where = "%s.candidates[%d]" % (label, index)
        for key in ("candidate_id", "source_path", "title", "materials",
                    "firmware_present", "reproduction_case_only", "labels", "notes"):
            expect_in(key, candidate, "%s: 缺少字段 %s" % (where, key))
        candidate_id = candidate["candidate_id"]
        expect(isinstance(candidate_id, str) and candidate_id,
               "%s: candidate_id 应为非空字符串" % where)
        expect(candidate_id not in seen_ids,
               "%s: candidate_id 重复（%r）" % (where, candidate_id))
        seen_ids.add(candidate_id)
        source_path = candidate["source_path"]
        expect(isinstance(source_path, str) and source_path,
               "%s: source_path 应为非空字符串" % where)
        expect("\\" not in source_path, "%s: source_path 应使用 /（%r）" % (where, source_path))
        expect(not source_path.startswith("/"), "%s: source_path 应为相对路径（%r）"
               % (where, source_path))
        expect(".." not in source_path.split("/"),
               "%s: source_path 不应含 ..（%r）" % (where, source_path))
        expect(isinstance(candidate["title"], str), "%s: title 应为 str" % where)
        expect(isinstance(candidate["labels"], list), "%s: labels 应为 list" % where)
        expect(isinstance(candidate["notes"], list), "%s: notes 应为 list" % where)
        materials = candidate["materials"]
        expect(isinstance(materials, list), "%s: materials 应为 list" % where)
        expect_eq(candidate["firmware_present"], common.has_firmware_material(materials),
                  "%s: firmware_present 与 materials 不一致" % where)
        expect_eq(candidate["reproduction_case_only"], not candidate["firmware_present"],
                  "%s: reproduction_case_only 与 firmware_present 不一致" % where)
        for material_index, material in enumerate(materials):
            mwhere = "%s.materials[%d]" % (where, material_index)
            for key in ("kind", "path", "sha256", "size"):
                expect_in(key, material, "%s: 缺少字段 %s" % (mwhere, key))
            expect_in(material["kind"], common.MATERIAL_KIND_SET,
                      "%s: 非法材料 kind（%r）" % (mwhere, material["kind"]))
            mpath = material["path"]
            expect(isinstance(mpath, str) and mpath, "%s: path 应为非空字符串" % mwhere)
            expect("\\" not in mpath, "%s: path 应使用 /（%r）" % (mwhere, mpath))
            expect(not mpath.startswith("/"), "%s: path 应为相对路径（%r）" % (mwhere, mpath))
            expect(".." not in mpath.split("/"), "%s: path 不应含 ..（%r）" % (mwhere, mpath))
            expect(isinstance(material["sha256"], str)
                   and re.fullmatch(r"[0-9a-f]{64}", material["sha256"]) is not None,
                   "%s: sha256 应为 64 位小写十六进制（%r）"
                   % (mwhere, material["sha256"]))
            expect(isinstance(material["size"], int) and material["size"] >= 0,
                   "%s: size 应为非负整数（%r）" % (mwhere, material["size"]))
    problems = common.validate_document(document)
    expect(not problems, "%s: validate_document 报告问题: %s"
           % (label, "; ".join(str(item) for item in problems[:6])))


def candidate_by_path(document, suffix):
    matches = [item for item in document["candidates"]
               if item["source_path"].replace("\\", "/").rstrip("/") == suffix
               or item["source_path"].endswith(suffix)]
    expect(matches, "未找到 source_path 以 %r 结尾的候选（实际: %r）"
           % (suffix, [item["source_path"] for item in document["candidates"]]))
    return matches[0]


def material_kind_map(candidate):
    """返回 {源码相对路径: kind}，便于断言材料分类。"""
    return dict((item["path"], item["kind"]) for item in candidate["materials"])


# ───────────────────────────── 测试用例 ─────────────────────────────

def test_help_rc0():
    """四个 CLI 的 -h/--help 都必须 rc0，并输出 usage。"""
    for script in SCRIPTS:
        for flag in ("-h", "--help"):
            proc = run_cli(script, [flag])
            expect_eq(proc.returncode, 0, "%s %s 应 rc0（stderr=%s）"
                      % (script, flag, proc.stderr.strip()[:600]))
            output = (proc.stdout + proc.stderr).lower()
            expect_in("usage", output, "%s %s 输出应包含 usage" % (script, flag))
    print("    - %d 个脚本 x 2 个帮助参数全部 rc0" % len(SCRIPTS))


def test_usage_errors_rc2():
    """无参数、坏子命令、坏参数、缺 --out/--json 都应 rc2。"""
    for script in ADAPTER_SCRIPTS:
        proc = run_cli(script, [])
        expect_eq(proc.returncode, 2, "%s 无参数应 rc2（实际 %d）" % (script, proc.returncode))
        proc = run_cli(script, ["bogus-command"])
        expect_eq(proc.returncode, 2, "%s 坏子命令应 rc2（实际 %d）"
                  % (script, proc.returncode))
        proc = run_cli(script, ["scan", "--repo", SCRIPT_DIR])
        expect_eq(proc.returncode, 2, "%s scan 缺少 --out/--json 应 rc2（实际 %d）"
                  % (script, proc.returncode))
        proc = run_cli(script, ["scan", "--repo", SCRIPT_DIR, "--json", "--bad-option"])
        expect_eq(proc.returncode, 2, "%s 坏参数应 rc2（实际 %d）"
                  % (script, proc.returncode))
    common_proc = run_cli("bench_source_common.py", [])
    expect_eq(common_proc.returncode, 2, "bench_source_common.py 无参数应 rc2")
    bad_proc = run_cli("bench_source_common.py", ["bogus"])
    expect_eq(bad_proc.returncode, 2, "bench_source_common.py 坏子命令应 rc2")
    yaml_proc = run_cli("bench_source_common.py", ["yaml"])
    expect_eq(yaml_proc.returncode, 2, "bench_source_common.py yaml 缺 --file 应 rc2")
    print("    - 无参数/坏参数退出码均为 2")


def test_restricted_yaml_valid():
    """合法 YAML：注释、缩进 map、列表、引号标量、基本嵌套都应按预期解析。"""
    good = (
        "# 顶部注释\n"
        "name: \"Demo & Router\"   # 行尾注释\n"
        "vendor: Acme Corp\n"
        "spec:\n"
        "  version: 1.2.3\n"
        "  flags:\n"
        "    - a\n"
        "    - 'b c'\n"
        "  nested:\n"
        "    enabled: true\n"
        "empty:\n"
        "listtop:\n"
        "  - one\n"
        "  - two\n"
        "url: https://example.invalid/a:b\n"
        "hash: va#lue\n"
    )
    data = common.parse_restricted_yaml(good)
    expect_eq(data["name"], "Demo & Router", "引号标量解析失败")
    expect_eq(data["vendor"], "Acme Corp", "普通标量解析失败")
    expect_eq(data["spec"]["version"], "1.2.3", "嵌套 map 解析失败")
    expect_eq(data["spec"]["flags"], ["a", "b c"], "列表解析失败")
    expect_eq(data["spec"]["nested"]["enabled"], True, "布尔标量解析失败")
    expect(data["empty"] is None, "空值应解析为 None")
    expect_eq(data["listtop"], ["one", "two"], "块列表解析失败")
    expect_eq(data["url"], "https://example.invalid/a:b", "含冒号的标量解析失败")
    expect_eq(data["hash"], "va#lue", "无空格 # 不应被当作注释")
    expect_eq(common.parse_restricted_yaml("- a\n- b\n"), ["a", "b"], "顶层列表解析失败")

    base = fixture_dir("yaml-valid")
    file_path = write_text(base, "detail.yml", good)
    expect_eq(common.load_restricted_yaml_file(file_path), data, "文件入口应与字符串入口一致")

    # 合法 detail.yml 在适配器中应产出标题、厂商等字段，且无 YAML 错误
    repo = fixture_dir("ivb-valid-detail")
    add_git_metadata(repo)
    write_text(repo, "deviceA/detail.yml",
               "name: Demo Router RCE\nvendor: Acme Corp\nmodel: RT-1\n"
               "firmware: fw.bin\nversion: 1.0.3\ncve: CVE-2025-0001\n"
               "description: 演示用描述\npayload: poc.py\n")
    write_bytes(repo, "deviceA/fw.bin", b"hsqs" + b"\x00" * 8)
    write_bytes(repo, "deviceA/poc.py", b"print(1)\n")
    document, _ = scan_via_cli("adapter_iotvulbench.py", repo)
    assert_document_schema(document, "iotvulbench-valid-detail")
    candidate = candidate_by_path(document, "deviceA")
    expect_eq(candidate["title"], "Demo Router RCE", "适配器标题字段解析失败")
    expect_eq(candidate["firmware_present"], True, "声明了 firmware 应 firmware_present=true")
    expect_eq(candidate["reproduction_case_only"], False, "有固件不应是 reproduction_case_only")


def test_restricted_yaml_rejects():
    """malformed/不受支持的 YAML 片段必须抛 RestrictedYamlError，并带稳定错误码。"""
    cases = [
        ("YAML_ANCHOR", "name: &a x\n"),
        ("YAML_ALIAS", "name: *a\n"),
        ("YAML_TAG", "name: !!str x\n"),
        ("YAML_MULTI_DOCUMENT", "---\nname: x\n---\nname: y\n"),
        ("YAML_FLOW_OBJECT", "a: {b: 1}\n"),
        ("YAML_FLOW_SEQUENCE", "a: [1, 2]\n"),
        ("YAML_BLOCK_SCALAR", "a: |\n  text\n"),
        ("YAML_TAB_INDENT", "a:\n\tb: 1\n"),
        ("YAML_UNTERMINATED_QUOTE", "name: \"abc\n"),
        ("YAML_DUPLICATE_KEY", "a: 1\na: 2\n"),
    ]
    for code, text in cases:
        expect_raises(common.RestrictedYamlError,
                      lambda value=text: common.parse_restricted_yaml(value),
                      code=code, label="YAML 片段 %r" % text)
    deep_lines = ["root:"]
    for index in range(1, 40):
        deep_lines.append("  " * index + "level%d:" % index)
    deep_lines.append("  " * 40 + "leaf: x")
    expect_raises(common.RestrictedYamlError,
                  lambda: common.parse_restricted_yaml("\n".join(deep_lines) + "\n"),
                  code="YAML_TOO_DEEP", label="超深嵌套")

    # 适配器遇到 malformed detail.yml：记 error 并降级，不崩溃、不把 PoC 当固件
    repo = fixture_dir("ivb-bad-yaml")
    add_git_metadata(repo)
    write_text(repo, "caseAnchor/detail.yml", "name: &anchor bad\npoc: poc.py\n")
    write_bytes(repo, "caseAnchor/poc.py", b"print(1)\n")
    document, _ = scan_via_cli("adapter_iotvulbench.py", repo)
    assert_document_schema(document, "iotvulbench-bad-yaml")
    error_codes = [entry["code"] for entry in document["errors"]]
    expect_in("YAML_ANCHOR", error_codes, "malformed detail.yml 应记录 YAML_ANCHOR error")
    candidate = candidate_by_path(document, "caseAnchor")
    expect_eq(candidate["firmware_present"], False, "YAML 解析失败时不应伪造固件")
    expect_eq(candidate["reproduction_case_only"], True,
              "YAML 解析失败时应标记 reproduction_case_only")
    print("    - 11 类非法 YAML 输入全部按错误码拒绝，适配器降级不崩溃")


def test_yaml_limits():
    """超长文件与超长单行必须被拒绝（防止解析器被撑爆）。"""
    base = fixture_dir("yaml-limits")
    huge = "a: " + "x" * (common.YAML_MAX_BYTES + 64) + "\n"
    huge_path = write_text(base, "huge.yml", huge)
    expect_raises(common.RestrictedYamlError,
                  lambda: common.load_restricted_yaml_file(huge_path),
                  code="YAML_TOO_LARGE", label="超长 YAML 文件")
    long_line = "a: " + "y" * (common.YAML_MAX_LINE_CHARS + 16) + "\n"
    long_line_path = write_text(base, "longline.yml", long_line)
    expect_raises(common.RestrictedYamlError,
                  lambda: common.load_restricted_yaml_file(long_line_path),
                  code="YAML_LINE_TOO_LONG", label="超长 YAML 单行")
    print("    - YAML_MAX_BYTES=%d、YAML_MAX_LINE_CHARS=%d 均生效"
          % (common.YAML_MAX_BYTES, common.YAML_MAX_LINE_CHARS))


def test_adapter_malformed_detail():
    """空 detail.yml、顶层不是 map、声明路径缺失都应降级为 warning/error 而不崩溃。"""
    repo = fixture_dir("ivb-malformed-detail")
    add_git_metadata(repo)
    write_text(repo, "caseEmpty/detail.yml", "")
    write_text(repo, "caseList/detail.yml", "- a\n- b\n")
    write_text(repo, "caseMissing/detail.yml",
               "name: Missing Firmware\nvendor: Acme\nfirmware: distributed-only.bin\n")
    document, _ = scan_via_cli("adapter_iotvulbench.py", repo)
    assert_document_schema(document, "iotvulbench-malformed-detail")
    warning_codes = [entry["code"] for entry in document["warnings"]]
    expect_in("DETAIL_EMPTY", warning_codes, "空 detail.yml 应记录 DETAIL_EMPTY warning")
    expect_in("DETAIL_NOT_MAPPING", warning_codes, "顶层非 map 应记录 DETAIL_NOT_MAPPING warning")
    expect_in("DECLARED_PATH_NOT_FOUND", warning_codes,
              "声明文件不存在应记录 DECLARED_PATH_NOT_FOUND warning")
    for suffix in ("caseEmpty", "caseList", "caseMissing"):
        candidate = candidate_by_path(document, suffix)
        expect_eq(candidate["firmware_present"], False,
                  "%s: 无固件时 firmware_present 必须 false" % suffix)
        expect_eq(candidate["reproduction_case_only"], True,
                  "%s: 无固件时 reproduction_case_only 必须 true" % suffix)
        expect(isinstance(candidate["title"], str) and candidate["title"],
               "%s: title 必须是非空字符串（可回退目录名）" % suffix)
    print("    - 3 类字段缺失/异常 detail.yml 均降级成功")


def test_git_provenance():
    """.git/config 与 HEAD 只读文件解析：remote URL、HEAD commit，不做 git 调用。"""
    repo = fixture_dir("ivb-git")
    commit = add_git_metadata(repo, url="https://example.invalid/origin.git",
                              commit="c" * 40,
                              extra_remotes=[("upstream",
                                              "https://example.invalid/upstream.git")])
    write_text(repo, "case/detail.yml", "name: Git Case\n")
    document, _ = scan_via_cli("adapter_iotvulbench.py", repo)
    assert_document_schema(document, "iotvulbench-git")
    expect_eq(document["source"]["commit"], commit, "HEAD commit 读取错误")
    expect_eq(document["source"]["repo_url"], "https://example.invalid/origin.git",
              "remote origin URL 读取错误")
    expect_eq(document["source"].get("head_ref"), "refs/heads/main", "HEAD ref 读取错误")

    provenance = common.read_git_provenance(repo)
    expect_eq(provenance["commit"], commit, "read_git_provenance commit 不符")
    expect_eq([item["name"] for item in provenance["remotes"]], ["origin", "upstream"],
              "read_git_provenance remotes 解析不符")
    expect_eq(provenance["remote_url"], "https://example.invalid/origin.git",
              "read_git_provenance 应优先 origin")

    config_text = open(os.path.join(repo, ".git", "config"), encoding="utf-8").read()
    remotes = common.parse_git_config_remotes(config_text)
    expect_eq([item["url"] for item in remotes],
              ["https://example.invalid/origin.git", "https://example.invalid/upstream.git"],
              "parse_git_config_remotes 顺序/内容不符")

    override, _ = scan_via_cli("adapter_iotvulbench.py", repo,
                               extra=("--repo-url", "https://example.invalid/override.git"))
    expect_eq(override["source"]["repo_url"], "https://example.invalid/override.git",
              "--repo-url 覆盖 remote URL 失败")

    no_git = fixture_dir("hub-no-git")
    write_text(no_git, "CVE-2025-9999/README.md", "no git metadata\n")
    hub_document = scan_inproc(iot_vulhub_adapter, no_git)
    assert_document_schema(hub_document, "iot-vulhub-no-git")
    expect_eq(hub_document["source"]["commit"], "", "无 .git 时 commit 必须为空字符串")
    no_git_codes = [entry["code"] for entry in hub_document["warnings"]]
    expect_in("GIT_METADATA_MISSING", no_git_codes, "无 .git 应记录 GIT_METADATA_MISSING")
    print("    - remote/HEAD 只读解析、--repo-url 覆盖、缺 .git 告警均正确")


def test_path_traversal():
    """detail.yml 里的 ../ 与绝对路径必须被拒绝，outside 文件不得进入结果。"""
    repo = fixture_dir("ivb-traversal")
    add_git_metadata(repo)
    outside = fixture_dir("outside-traversal")
    write_bytes(outside, "secret.bin", MARKER.encode("utf-8"))
    outside_name = os.path.basename(outside)
    write_text(repo, "vendorT/detail.yml",
               "name: Traversal Case\nfirmware: ../../%s/secret.bin\n" % outside_name)
    write_text(repo, "vendorA/detail.yml",
               "name: Absolute Case\nfirmware: C:/Windows/notepad.exe\n")
    document, proc = scan_via_cli("adapter_iotvulbench.py", repo)
    assert_document_schema(document, "iotvulbench-traversal")
    error_codes = [entry["code"] for entry in document["errors"]]
    expect_in("PATH_TRAVERSAL", error_codes, "包含 .. 的声明路径应记录 PATH_TRAVERSAL")
    expect_in("PATH_ABSOLUTE", error_codes, "绝对路径声明应记录 PATH_ABSOLUTE")
    for candidate in document["candidates"]:
        for material in candidate["materials"]:
            expect("secret.bin" not in material["path"],
                   "越界文件不得进入 materials（%r）" % material["path"])
    expect(MARKER not in proc.stdout, "越界文件内容/标记不得出现在输出中")
    traversal_candidate = candidate_by_path(document, "vendorT")
    expect_eq(traversal_candidate["firmware_present"], False,
              "路径遍历失败后不应有固件")
    expect_eq(traversal_candidate["reproduction_case_only"], True,
              "路径遍历失败后应标记 reproduction_case_only")
    expect_raises(common.PathSafetyError, lambda: common.to_repo_rel("../escape"),
                  code="PATH_TRAVERSAL", label="to_repo_rel ..")
    expect_raises(common.PathSafetyError, lambda: common.to_repo_rel("C:/Windows/x"),
                  code="PATH_ABSOLUTE", label="to_repo_rel 绝对路径")
    expect_raises(common.PathSafetyError, lambda: common.to_repo_rel("a/../b"),
                  code="PATH_TRAVERSAL", label="to_repo_rel 中间 ..")
    for rel in common.iter_repo_files(repo):
        expect("\\" not in rel, "iter_repo_files 输出应使用 /（%r）" % rel)
    print("    - ../、绝对路径被拒绝，越界标记未出现在输出中")


def test_symlink_escape():
    """仓库内指向仓库外的符号链接/junction 不得被跟随，材料与 hash 不得泄漏。"""
    repo = fixture_dir("ivb-link")
    add_git_metadata(repo)
    outside = fixture_dir("outside-link")
    write_bytes(outside, "secret.bin", MARKER.encode("utf-8"))
    link = os.path.join(repo, "vendorS", "linked")
    if not create_dir_link(link, outside):
        raise TestSkipped("当前环境无法创建目录链接（symlink/junction 均失败）")
    expect(common.is_link_like(link), "目录链接应被 is_link_like 识别")
    write_text(repo, "vendorS/detail.yml",
               "name: Link Escape Case\nfirmware: linked/secret.bin\n")
    expect_raises(common.PathSafetyError,
                  lambda: common.safe_repo_path(repo, "vendorS/linked/secret.bin",
                                                must_exist=True),
                  code="SYMLINK_REJECTED", label="safe_repo_path 链接逃逸")
    document, proc = scan_via_cli("adapter_iotvulbench.py", repo)
    assert_document_schema(document, "iotvulbench-link")
    error_codes = [entry["code"] for entry in document["errors"]]
    expect_in("SYMLINK_REJECTED", error_codes, "经 junction 的材料路径应记录 SYMLINK_REJECTED")
    warning_codes = [entry["code"] for entry in document["warnings"]]
    expect_in("SYMLINK_SKIPPED", warning_codes, "遍历时应跳过链接目录并记录 SYMLINK_SKIPPED")
    for candidate in document["candidates"]:
        for material in candidate["materials"]:
            expect("linked/secret.bin" not in material["path"],
                   "链接目标文件不得进入 materials（%r）" % material["path"])
    expect(MARKER not in proc.stdout, "链接目标内容/标记不得出现在输出中")
    expect_eq(candidate_by_path(document, "vendorS")["firmware_present"], False,
              "链接逃逸后不应有固件")

    hub = fixture_dir("hub-link")
    write_text(hub, "README.md", "root readme\n")
    write_text(hub, "CVE-2025-7777/README.md", "desc\n")
    hub_link = os.path.join(hub, "CVE-2025-7777", "ext")
    if not create_dir_link(hub_link, outside):
        raise TestSkipped("当前环境无法创建目录链接（vulhub 一侧）")
    hub_document = scan_inproc(iot_vulhub_adapter, hub)
    assert_document_schema(hub_document, "iot-vulhub-link")
    hub_warning_codes = [entry["code"] for entry in hub_document["warnings"]]
    expect_in("SYMLINK_SKIPPED", hub_warning_codes, "vulhub 扫描应跳过链接目录")
    hub_candidate = candidate_by_path(hub_document, "CVE-2025-7777")
    for material in hub_candidate["materials"]:
        expect("/ext/" not in "/" + material["path"].lstrip("/"),
               "链接目录内文件不得进入 materials（%r）" % material["path"])
    expect(MARKER not in json.dumps(hub_document, ensure_ascii=False),
           "链接目标标记不得出现在 JSON 输出中")


def test_no_firmware_cases():
    """只有 PoC/EXP/文档/空目录时：firmware_present=false、reproduction_case_only=true。"""
    repo = fixture_dir("ivb-no-firmware")
    add_git_metadata(repo)
    write_text(repo, "pocOnly/detail.yml",
               "name: PoC Only\nvendor: Acme\npoc: poc.py\ndescription: 仅复现脚本\n")
    write_bytes(repo, "pocOnly/poc.py", b"print(1)\n")
    document, _ = scan_via_cli("adapter_iotvulbench.py", repo)
    assert_document_schema(document, "iotvulbench-no-firmware")
    candidate = candidate_by_path(document, "pocOnly")
    expect_eq(candidate["firmware_present"], False, "只有 PoC 时 firmware_present 必须 false")
    expect_eq(candidate["reproduction_case_only"], True,
              "只有 PoC 时 reproduction_case_only 必须 true")
    kinds = set(material["kind"] for material in candidate["materials"])
    expect_eq(kinds, {"documentation", "poc"}, "只有 PoC 的候选材料分类不符")
    for kind in common.FIRMWARE_KINDS:
        expect(kind not in kinds, "PoC/文档不得被当成 %s" % kind)

    hub = fixture_dir("hub-no-firmware")
    write_text(hub, "README.md", "root\n")
    write_text(hub, "CVE-2025-0002/README.md", "desc\n")
    write_bytes(hub, "CVE-2025-0002/exp.py", b"print(2)\n")
    os.makedirs(os.path.join(hub, "EMPTY-CASE"), exist_ok=True)
    hub_document = scan_inproc(iot_vulhub_adapter, hub)
    assert_document_schema(hub_document, "iot-vulhub-no-firmware")
    exp_candidate = candidate_by_path(hub_document, "CVE-2025-0002")
    expect_eq(set(material["kind"] for material in exp_candidate["materials"]),
              {"documentation", "exp"}, "只有 EXP 的候选材料分类不符")
    expect_eq(exp_candidate["firmware_present"], False, "只有 EXP 时 firmware_present 必须 false")
    expect_eq(exp_candidate["reproduction_case_only"], True,
              "只有 EXP 时 reproduction_case_only 必须 true")
    empty_candidate = candidate_by_path(hub_document, "EMPTY-CASE")
    expect_eq(empty_candidate["materials"], [], "空目录候选 materials 应为空")
    expect_eq(empty_candidate["firmware_present"], False, "空目录候选 firmware_present 必须 false")
    expect_eq(empty_candidate["reproduction_case_only"], True,
              "空目录候选 reproduction_case_only 必须 true")

    rootfs_hub = fixture_dir("hub-rootfs-only")
    write_bytes(rootfs_hub, "CASE-X/rootfs/root.squashfs", b"hsqs" + b"\x00" * 16)
    rootfs_document = scan_inproc(iot_vulhub_adapter, rootfs_hub)
    rootfs_candidate = candidate_by_path(rootfs_document, "CASE-X")
    expect_eq(set(material["kind"] for material in rootfs_candidate["materials"]),
              {"rootfs"}, "rootfs 材料分类不符")
    expect_eq(rootfs_candidate["firmware_present"], True,
              "rootfs 属于固件材料，firmware_present 应为 true")
    expect_eq(rootfs_candidate["reproduction_case_only"], False,
              "有 rootfs 时 reproduction_case_only 应为 false")
    print("    - 无固件/只有 rootfs/空目录三种案例语义正确")


def test_materials_classification():
    """八类材料分类：目录名、扩展名、magic 嗅探、别名词规范化。"""
    guess_cases = {
        "a/firmware/fw.img": "firmware",
        "a/rootfs/root.squashfs": "rootfs",
        "a/binary/tool.elf": "binary",
        "a/poc.py": "poc",
        "a/exp.py": "exp",
        "a/qemu.sh": "emulation_config",
        "a/README.md": "documentation",
        "a/weird.xyz": "unknown",
        "a/data.bin": "firmware",
    }
    for rel, expected_kind in guess_cases.items():
        expect_eq(common.guess_material_kind(rel), expected_kind,
                  "guess_material_kind(%r) 分类错误" % rel)

    base = fixture_dir("classification")
    elf_path = write_bytes(base, "mystery_elf", b"\x7fELF" + b"\x00" * 12)
    sq_path = write_bytes(base, "mystery_sq", b"hsqs" + b"\x00" * 12)
    text_path = write_bytes(base, "mystery_text", b"just text\n")
    expect_eq(common.sniff_material_kind(elf_path), "binary", "ELF magic 应嗅探为 binary")
    expect_eq(common.sniff_material_kind(sq_path), "rootfs", "squashfs magic 应嗅探为 rootfs")
    expect_in(common.sniff_material_kind(text_path), ("", "unknown"),
              "纯文本无扩展名应嗅探为 unknown/空")

    normalize_cases = {
        "firmware": "firmware",
        "固件": "firmware",
        "rootfs": "rootfs",
        "poc": "poc",
        "PoC": "poc",
        "exp": "exp",
        "exploit": "exp",
        "emulation_config": "emulation_config",
        "documentation": "documentation",
        "binary": "binary",
        "unknown": "unknown",
    }
    for raw, expected_kind in normalize_cases.items():
        expect_eq(common.normalize_material_kind(raw), expected_kind,
                  "normalize_material_kind(%r) 错误" % raw)

    hub = fixture_dir("hub-classify")
    write_text(hub, "README.md", "root\n")
    write_text(hub, "CVE-2025-3333/README.md", "desc\n")
    write_bytes(hub, "CVE-2025-3333/firmware/fw.img", b"hsqs" + b"\x00" * 8)
    write_bytes(hub, "CVE-2025-3333/rootfs/root.squashfs", b"hsqs" + b"\x00" * 8)
    write_bytes(hub, "CVE-2025-3333/binary/tool.elf", b"\x7fELF" + b"\x00" * 8)
    write_bytes(hub, "CVE-2025-3333/poc.py", b"print(1)\n")
    write_bytes(hub, "CVE-2025-3333/exp.py", b"print(2)\n")
    write_bytes(hub, "CVE-2025-3333/qemu.sh", b"#!/bin/sh\n")
    write_bytes(hub, "CVE-2025-3333/mystery", b"\x7fELF" + b"\x00" * 8)
    document = scan_inproc(iot_vulhub_adapter, hub)
    assert_document_schema(document, "iot-vulhub-classify")
    candidate = candidate_by_path(document, "CVE-2025-3333")
    actual = material_kind_map(candidate)
    expected = {
        "CVE-2025-3333/README.md": "documentation",
        "CVE-2025-3333/firmware/fw.img": "firmware",
        "CVE-2025-3333/rootfs/root.squashfs": "rootfs",
        "CVE-2025-3333/binary/tool.elf": "binary",
        "CVE-2025-3333/poc.py": "poc",
        "CVE-2025-3333/exp.py": "exp",
        "CVE-2025-3333/qemu.sh": "emulation_config",
        "CVE-2025-3333/mystery": "binary",
    }
    expect_eq(actual, expected, "vulhub 材料分类映射不符")
    expect(len(set(actual.values())) >= 7, "应覆盖至少 7 类材料 kind")
    for kind in actual.values():
        expect_in(kind, common.MATERIAL_KIND_SET, "材料 kind 必须属于固定八类")
    print("    - 目录/扩展名/magic/别名分类全部符合预期")


def test_hash_and_limits():
    """流式 sha256 与 hashlib 一致；单文件默认上限 512MB，超限记 error 而不崩溃。"""
    base = fixture_dir("hash")
    payload = b"firmware-payload-0123456789"
    path = write_bytes(base, "case/fw.bin", payload)
    digest = hashlib.sha256(payload).hexdigest()
    actual_digest, size = common.sha256_file(path)
    expect_eq(actual_digest, digest, "sha256_file 结果与 hashlib 不一致")
    expect_eq(size, len(payload), "sha256_file 返回 size 不一致")
    expect_eq(common.DEFAULT_MAX_FILE_BYTES, 512 * 1024 * 1024,
              "默认单文件上限应为 512MB")
    entry = common.build_material_entry(base, "case/fw.bin")
    expect_eq(entry["kind"], "firmware", "fw.bin 应分类为 firmware")
    expect_eq(entry["path"], "case/fw.bin", "材料 path 应为 POSIX 仓库相对路径")
    expect_eq(entry["sha256"], digest, "材料 sha256 不正确")
    expect_eq(entry["size"], len(payload), "材料 size 不正确")
    expect_raises(common.SourceError,
                  lambda: common.sha256_file(path, max_bytes=4),
                  code="FILE_TOO_LARGE", label="sha256_file 单文件上限")

    hub = fixture_dir("hub-hash")
    write_bytes(hub, "CASE-H/data.bin", payload)
    document = scan_inproc(iot_vulhub_adapter, hub)
    assert_document_schema(document, "iot-vulhub-hash")
    candidate = candidate_by_path(document, "CASE-H")
    expect_eq(candidate["materials"][0]["sha256"], digest,
              "适配器输出的材料 sha256 不正确")
    expect_eq(candidate["materials"][0]["size"], len(payload),
              "适配器输出的材料 size 不正确")

    hub_limit = fixture_dir("hub-limit")
    write_bytes(hub_limit, "CASE-L/fw.bin", b"Z" * 64)
    limited, proc = scan_via_cli("adapter_iot_vulhub.py", hub_limit,
                                 extra=("--max-file-bytes", "8"))
    assert_document_schema(limited, "iot-vulhub-limit")
    expect_eq(proc.returncode, 0, "超限文件不应导致进程崩溃（应记 error 后 rc0）")
    error_codes = [entry["code"] for entry in limited["errors"]]
    expect_in("FILE_TOO_LARGE", error_codes, "超过单文件上限应记录 FILE_TOO_LARGE error")
    limited_candidate = candidate_by_path(limited, "CASE-L")
    expect_eq(limited_candidate["materials"], [], "超限文件不应进入 materials")
    expect_eq(limited_candidate["firmware_present"], False, "超限文件不应被当成固件")
    print("    - sha256/size 正确，超限记 error 且 rc0")


def test_schema_validation():
    """JSON schema 固定；validator 对非法 kind/固件标记给出问题，合法文档不抛异常。"""
    repo = fixture_dir("schema-ivb")
    add_git_metadata(repo)
    write_text(repo, "deviceA/detail.yml", "name: Schema A\nfirmware: fw.bin\n")
    write_bytes(repo, "deviceA/fw.bin", b"FW-DATA-A")
    write_text(repo, "deviceB/detail.yml", "name: Schema B\ndescription: 只有文档\n")
    write_bytes(repo, "deviceB/README.md", b"documentation only")
    document, proc = scan_via_cli("adapter_iotvulbench.py", repo)
    expect_eq(proc.returncode, 0, "schema 夹具扫描应 rc0")
    assert_document_schema(document, "schema-iotvulbench")
    expect_eq(document["schema"], common.SCHEMA, "schema 标识必须固定")
    expect_eq(document["adapter"], iotvulbench_adapter.ADAPTER_NAME, "adapter 名称不符")
    expect_eq(document["adapter_version"], common.ADAPTER_VERSION, "adapter_version 不符")
    roundtrip = json.loads(json.dumps(document, ensure_ascii=False))
    expect_eq(roundtrip, document, "JSON 序列化往返应保持不变")
    expect_eq(common.validate_document(document), [], "合法文档校验应无问题")
    common.assert_valid_document(document)

    import copy
    bad_kind = copy.deepcopy(document)
    bad_kind["candidates"][0]["materials"][0]["kind"] = "exploit"
    problems = common.validate_document(bad_kind)
    expect(problems != [], "非法 material kind 应校验失败")
    expect(any("kind" in problem for problem in problems),
           "校验问题应指出 material kind 非法")

    bad_marker = copy.deepcopy(document)
    no_firmware = candidate_by_path(bad_marker, "deviceB")
    no_firmware["firmware_present"] = True
    no_firmware["reproduction_case_only"] = False
    problems = common.validate_document(bad_marker)
    expect(problems != [], "firmware_present 与材料不一致应校验失败")

    bad_schema = copy.deepcopy(document)
    bad_schema["schema"] = "bench-source-candidates/9.9"
    expect(common.validate_document(bad_schema) != [], "错误 schema 应校验失败")

    hub = fixture_dir("schema-hub")
    write_bytes(hub, "CVE-2025-S1/fw.bin", b"FW-S1")
    write_bytes(hub, "CVE-2025-S2/poc.py", b"print(1)\n")
    hub_document = scan_inproc(iot_vulhub_adapter, hub)
    assert_document_schema(hub_document, "schema-iot-vulhub")
    expect_eq(common.validate_document(hub_document), [],
              "合法 vulhub 文档校验应无问题")
    print("    - schema/validator 行为符合约定")


def test_cli_json_and_out():
    """CLI：--json 输出纯 JSON 到 stdout；--out 写文件且候选一致；坏仓库 rc2。"""
    hub = fixture_dir("cli-io")
    add_git_metadata(hub, url="https://example.invalid/IoT-vulhub.git")
    write_text(hub, "README.md", "root\n")
    write_bytes(hub, "CVE-2025-A/fw.bin", b"FIRMWARE-A")
    write_bytes(hub, "CVE-2025-B/exp.py", b"print(2)\n")
    json_document, json_proc = scan_via_cli("adapter_iot_vulhub.py", hub)
    expect_eq(json_proc.returncode, 0, "--json 扫描应 rc0")
    expect(json_proc.stderr.strip() != "", "--json 模式下摘要应写 stderr")
    expect_eq(json_document["source"]["repo_url"],
              "https://example.invalid/IoT-vulhub.git",
              ".git remote URL 应被读取")
    expect_eq(json_document["source"]["commit"], "a" * 40, ".git HEAD commit 应被读取")

    out_base = fixture_dir("cli-out")
    out_path = os.path.join(out_base, "candidates.json")
    out_proc = run_cli("adapter_iot_vulhub.py",
                       ["scan", "--repo", hub, "--out", out_path])
    expect_eq(out_proc.returncode, 0, "--out 扫描应 rc0")
    expect(os.path.isfile(out_path), "--out 应写出 JSON 文件")
    with open(out_path, "r", encoding="utf-8") as handle:
        out_document = json.load(handle)
    assert_document_schema(out_document, "iot-vulhub-out")
    expect_eq(out_document["candidates"], json_document["candidates"],
              "--json 与 --out 的候选内容应一致")
    expect_eq(out_document["schema"], json_document["schema"],
              "--json 与 --out 的 schema 应一致")
    expect(out_proc.stdout.strip() != "", "--out 模式 stdout 应有中文摘要")
    expect(not out_proc.stdout.lstrip().startswith("{"),
           "--out 模式 stdout 不应输出 JSON")

    ivb = fixture_dir("cli-io-ivb")
    add_git_metadata(ivb)
    write_text(ivb, "dev/detail.yml", "name: CLI Case\n")
    write_bytes(ivb, "dev/README.md", b"doc")
    ivb_document, ivb_proc = scan_via_cli("adapter_iotvulbench.py", ivb)
    expect_eq(ivb_proc.returncode, 0, "IoTVulBench --json 应 rc0")
    assert_document_schema(ivb_document, "cli-iotvulbench")

    missing = os.path.join(WORK, "does-not-exist-repo")
    bad_proc = run_cli("adapter_iotvulbench.py",
                       ["scan", "--repo", missing, "--json"])
    expect_eq(bad_proc.returncode, 2, "不存在的仓库应 rc2")
    expect_in("REPO_NOT_FOUND", bad_proc.stderr, "缺失仓库应给出 REPO_NOT_FOUND")
    file_base = fixture_dir("file-repo")
    plain_file = write_text(file_base, "plain.txt", "not a repo")
    file_proc = run_cli("adapter_iot_vulhub.py",
                        ["scan", "--repo", plain_file, "--json"])
    expect_eq(file_proc.returncode, 2, "仓库路径是普通文件时应 rc2")
    expect_in("REPO_NOT_FOUND", file_proc.stderr, "普通文件仓库应给出 REPO_NOT_FOUND")
    print("    - --json/--out/坏仓库退出码均符合约定")


def test_empty_repo():
    """空仓库：rc0、candidates 为空、schema 仍然合法。"""
    empty = fixture_dir("empty-repo")
    for script in ADAPTER_SCRIPTS:
        document, proc = scan_via_cli(script, empty)
        expect_eq(proc.returncode, 0, "%s: 空仓库扫描应 rc0" % script)
        expect_eq(document["candidates"], [], "%s: 空仓库不应有候选" % script)
        for key in ("schema", "adapter", "adapter_version", "source",
                    "candidates", "warnings", "errors"):
            expect_in(key, document, "%s: 空仓库文档缺少字段 %s" % (script, key))
        expect_eq(common.validate_document(document), [],
                  "%s: 空仓库文档应通过校验" % script)
    print("    - 三个适配器空仓库输出均合法")


def test_source_hygiene():
    """实现层不联网、不起子进程、不执行外部脚本（源码静态断言）。"""
    paths = {name: os.path.join(SCRIPT_DIR, name) for name in SCRIPTS}
    texts = {}
    for name, file_path in paths.items():
        expect(os.path.isfile(file_path), "实现文件不存在: %s" % name)
        with open(file_path, "r", encoding="utf-8") as handle:
            texts[name] = handle.read()

    forbidden_import = re.compile(
        r"(?m)^\s*(?:import|from)\s+"
        r"(?:socket|subprocess|urllib|urllib3|http|httplib|requests|ftplib|"
        r"telnetlib|smtplib|xmlrpc|ssl|aiohttp|asyncio|multiprocessing|"
        r"ctypes|webbrowser)\b")
    forbidden_tokens = (
        "os.system(", "os.popen(", "subprocess.", "Popen(", "check_output(",
        "shutil.rmtree(", "socket.", "urllib.", "requests.", "http.client",
        "__import__(", "qemu-system", "os.execv", "os.spawn",
    )
    forbidden_call = re.compile(
        r"(?<![A-Za-z0-9_])eval\(|(?<![A-Za-z0-9_])exec\(")
    for name, text in texts.items():
        match = forbidden_import.search(text)
        expect(match is None,
               "%s: 不应导入联网/子进程/系统模块（%r）"
               % (name, match.group(0) if match else ""))
        for token in forbidden_tokens:
            expect(token not in text, "%s: 源码不应包含 %r" % (name, token))
        expect(forbidden_call.search(text) is None,
               "%s: 源码不应包含 eval(/exec(" % name)
        for git_command in ("git rev-parse", "git config", "git log", "git show"):
            expect(git_command not in text, "%s: 不应调用 %r" % (name, git_command))

    expect("def read_git_provenance" in texts["bench_source_common.py"],
           "来源信息应通过只读函数 read_git_provenance 读取")
    expect("def sha256_file" in texts["bench_source_common.py"],
           "hash 应通过流式函数 sha256_file 计算")
    for name in ADAPTER_SCRIPTS:
        expect("read_git_provenance" in texts[name] or "resolve_source" in texts[name],
               "%s: 应通过公共层只读读取 git 来源" % name)
        expect("build_material_entry" in texts[name],
               "%s: 材料应统一经 build_material_entry 构建" % name)
    print("    - 四个实现文件无网络/子进程/外部脚本执行路径")


def test_iotpwnbench_synthetic():
    """IoTPwnBench 只登记为 synthetic：dataset/候选标记、twin、容器布局与坏 YAML 降级。"""
    repo = fixture_dir("iotpwnbench-basic")
    add_git_metadata(repo, url="https://example.invalid/IoTPwnBench.git")
    write_text(repo, "CVE-2021-0001/metadata.yml",
               "cve: CVE-2021-0001\n"
               "cwe: CWE-78\n"
               "architecture: mips\n"
               "variant: vulnerable\n"
               "twin: acme-family\n")
    write_bytes(repo, "CVE-2021-0001/vuln/fw.bin", b"SYNTH-VULN")
    write_bytes(repo, "CVE-2021-0001/fixed/fw.bin", b"SYNTH-FIXED")
    write_text(repo, "CVE-2021-0001/build.sh", "#!/bin/sh\ntrue\n")
    write_text(repo, "CVE-2021-0001/README.md", "synthetic case\n")
    document, proc = scan_via_cli("adapter_iotpwnbench.py", repo)
    expect_eq(proc.returncode, 0, "IoTPwnBench 顶层用例扫描应 rc0")
    assert_document_schema(document, "iotpwnbench-basic")
    expect_eq(document["adapter"], iotpwnbench_adapter.ADAPTER_NAME,
              "IoTPwnBench adapter 名称不符")
    expect_eq(document["dataset"]["kind"], "synthetic",
              "IoTPwnBench 数据集必须标记 synthetic")
    expect_eq(document["dataset"]["partition"], "synthetic-dev",
              "IoTPwnBench 数据集只能进入 synthetic-dev")
    expect_eq(document["dataset"]["real_metrics_eligible"], False,
              "IoTPwnBench 不得计入真实指标")
    candidate = candidate_by_path(document, "CVE-2021-0001")
    expect_eq(candidate["candidate_type"], "synthetic", "候选必须标记 synthetic")
    expect_eq(candidate["dataset_kind"], "synthetic", "候选 dataset_kind 必须为 synthetic")
    expect_eq(candidate["real_metrics_eligible"], False,
              "候选不得声明可计入真实指标")
    expect_in("dataset:synthetic", candidate["labels"], "候选必须带 synthetic 标签")
    expect_eq(candidate["source_reported"]["cve"], ["CVE-2021-0001"],
              "CVE 只能放在 source_reported，不得伪造为复核结论")
    expect_eq(candidate["source_reported"]["cwe"], ["CWE-78"], "CWE 记录不符")
    expect_eq(candidate["variants"], {"vulnerable": 1, "fixed": 1},
              "vuln/fixed 目录应被统计为两个变体")
    expect_eq(candidate["twin"]["group"], "acme-family", "twin group 应取元数据")
    expect_eq(candidate["twin"]["role"], "vulnerable", "twin role 应取元数据")
    expect_eq(candidate["build_executed"], False, "适配器不得执行构建")
    expect_in("CVE-2021-0001/build.sh", candidate["build_config_files"],
              "构建脚本只登记路径，不执行")

    container = fixture_dir("iotpwnbench-container")
    add_git_metadata(container, url="https://example.invalid/IoTPwnBench.git")
    write_bytes(container, "cases/CVE-2022-0002/fw.bin", b"SYNTH-2")
    container_document, _ = scan_via_cli("adapter_iotpwnbench.py", container)
    assert_document_schema(container_document, "iotpwnbench-container")
    expect_eq(container_document["scan"]["layout"], "container/cases",
              "容器目录应在 scan.layout 中显式记录")
    candidate_by_path(container_document, "cases/CVE-2022-0002")

    malformed = fixture_dir("iotpwnbench-malformed")
    add_git_metadata(malformed, url="https://example.invalid/IoTPwnBench.git")
    write_text(malformed, "CVE-2023-0003/metadata.yml", "cwe: [unclosed\n")
    write_bytes(malformed, "CVE-2023-0003/fw.bin", b"SYNTH-3")
    malformed_document, malformed_proc = scan_via_cli("adapter_iotpwnbench.py", malformed)
    expect_eq(malformed_proc.returncode, 0, "坏 YAML 不应导致扫描失败")
    codes = [entry["code"] for entry in malformed_document["warnings"]]
    expect_in("METADATA_PARSE_FAILED", codes, "坏元数据应记 warning 并继续")
    candidate_by_path(malformed_document, "CVE-2023-0003")

    empty = fixture_dir("iotpwnbench-no-firmware")
    add_git_metadata(empty, url="https://example.invalid/IoTPwnBench.git")
    write_text(empty, "docs/README.md", "documentation only\n")
    empty_document, empty_proc = scan_via_cli("adapter_iotpwnbench.py", empty)
    expect_eq(empty_proc.returncode, 0, "无固件仓库扫描应 rc0")
    expect_eq(empty_document["candidates"], [], "无固件/元数据目录不应登记为候选")
    empty_codes = [entry["code"] for entry in empty_document["warnings"]]
    expect_in("CASE_SKIPPED_NO_FIRMWARE", empty_codes, "跳过目录应说明原因")
    expect_in("NO_CASES", empty_codes, "空结果应有 NO_CASES 提示")
    print("    - synthetic 标记、twin、容器布局与坏 YAML 降级均正确")


def test_detail_field_flexibility():
    """detail.yml 字段形态灵活：嵌套 map、未知键、列表型 firmware 都不崩。"""
    repo = fixture_dir("ivb-flex")
    add_git_metadata(repo)
    write_text(repo, "flexA/detail.yml",
               "name: FlexA Case\n"
               "vendor: Acme\n"
               "hardware:\n"
               "  chip: ACME-1\n"
               "  flash: 16MB\n"
               "extra_unknown:\n"
               "  - alpha\n"
               "  - beta\n")
    write_bytes(repo, "flexA/README.md", b"doc")
    write_text(repo, "flexB/detail.yml",
               "name: FlexB Case\n"
               "firmware:\n"
               "  - fw1.bin\n"
               "  - fw2.bin\n")
    write_bytes(repo, "flexB/fw1.bin", b"FW1")
    write_bytes(repo, "flexB/fw2.bin", b"FW2")
    document, proc = scan_via_cli("adapter_iotvulbench.py", repo)
    expect_eq(proc.returncode, 0, "字段灵活夹具扫描应 rc0")
    assert_document_schema(document, "iotvulbench-flex")
    flex_a = candidate_by_path(document, "flexA")
    expect_eq(flex_a["title"], "FlexA Case", "title 应取 name 字段")
    expect_eq(flex_a["firmware_present"], False, "未知键/嵌套 map 不应被当成固件")
    flex_b = candidate_by_path(document, "flexB")
    expect_eq(flex_b["title"], "FlexB Case", "title 应取 name 字段")
    expect_eq(flex_b["firmware_present"], True, "列表型 firmware 字段应识别到固件")
    kinds = material_kind_map(flex_b)
    expect_eq(kinds, {"flexB/fw1.bin": "firmware", "flexB/fw2.bin": "firmware",
                      "flexB/detail.yml": "documentation"},
              "列表型 firmware 声明的两个文件都应纳入材料（detail.yml 记为 documentation）")
    print("    - 嵌套/未知/列表字段均不崩溃且语义正确")


# ── 测试清单与 CLI 入口 ──────────────────────────────────────────────

TESTS = [
    ("help_rc0", test_help_rc0),
    ("usage_errors_rc2", test_usage_errors_rc2),
    ("restricted_yaml_valid", test_restricted_yaml_valid),
    ("restricted_yaml_rejects", test_restricted_yaml_rejects),
    ("yaml_limits", test_yaml_limits),
    ("adapter_malformed_detail", test_adapter_malformed_detail),
    ("git_provenance", test_git_provenance),
    ("path_traversal", test_path_traversal),
    ("symlink_escape", test_symlink_escape),
    ("no_firmware_cases", test_no_firmware_cases),
    ("materials_classification", test_materials_classification),
    ("hash_and_limits", test_hash_and_limits),
    ("schema_validation", test_schema_validation),
    ("cli_json_and_out", test_cli_json_and_out),
    ("empty_repo", test_empty_repo),
    ("source_hygiene", test_source_hygiene),
    ("detail_field_flexibility", test_detail_field_flexibility),
    ("iotpwnbench_synthetic", test_iotpwnbench_synthetic),
]


def _first_doc_line(func):
    """取测试函数 docstring 第一行，作为结果行的简短说明。"""
    doc = (func.__doc__ or "").strip()
    if not doc:
        return ""
    return doc.splitlines()[0].strip()


def main(argv=None):
    """运行全部自测：全通过 rc0，有失败 rc1，参数错误 rc2。"""
    global WORK, KEEP_FILES, DIR_LINKS
    parser = argparse.ArgumentParser(
        prog="bench_source_selftest.py",
        description="真实基准 Source Adapter 层自测（离线、纯标准库、不执行外部脚本）",
    )
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="失败时打印完整 traceback")
    parser.add_argument("--keep", action="store_true",
                        help="保留临时夹具目录（默认结束后删除）")
    parser.add_argument("--filter", metavar="名称子串", dest="name_filter",
                        help="只运行名称包含该子串的测试")
    args = parser.parse_args(argv)

    KEEP_FILES = bool(args.keep)
    WORK = tempfile.mkdtemp(prefix="iotbench-source-selftest-")
    common.configure_std_streams()
    print("真实基准 Source Adapter 自测（离线、纯标准库、不联网、不执行外部脚本）")
    print("临时夹具: %s" % common.posix_path(WORK))
    print("")

    passed = 0
    failed = 0
    skipped = 0
    failures = []
    try:
        for name, func in TESTS:
            if args.name_filter and args.name_filter not in name:
                continue
            title = _first_doc_line(func)
            print("[运行] %s  %s" % (name, title))
            try:
                func()
            except TestSkipped as exc:
                skipped += 1
                print("SKIP %s: %s" % (name, exc))
                print("")
                continue
            except BaseException as exc:  # 自测需要捕获所有异常并汇总
                failed += 1
                message = "%s: %s" % (type(exc).__name__, exc)
                failures.append((name, message, traceback.format_exc()))
                print("FAIL %s: %s" % (name, message))
                print("")
                continue
            passed += 1
            print("PASS %s" % name)
            print("")
    finally:
        cleanup_work()

    print("=" * 66)
    if failures:
        print("失败明细:")
        for name, message, tb in failures:
            print("- %s: %s" % (name, message))
            if args.verbose:
                print(tb)
    print("通过: %d 失败: %d" % (passed, failed))
    if skipped:
        print("跳过: %d（环境限制，未计入通过）" % skipped)
    if KEEP_FILES:
        print("临时夹具已保留: %s" % common.posix_path(WORK))
    if passed + failed + skipped == 0:
        print("结果: FAIL（没有匹配的测试）")
        return 1
    if failed:
        print("结果: FAIL")
        return 1
    print("结果: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
