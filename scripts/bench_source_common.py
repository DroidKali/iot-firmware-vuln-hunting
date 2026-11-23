#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""真实基准 Source Adapter 公共层（M1，bench-source-candidates/1.0）。

本模块只做三件事：把本地来源仓库解析成候选记录、做只读/边界安全检查、给两个
adapter 提供同一套 schema 与 CLI 骨架。它不代表任何样本已准入或已复核。

安全边界
--------
* 只读本地目录：不联网、不调用 git、不执行仓库里的任何脚本或二进制；
* 所有路径先转成 POSIX 风格再输出，且必须留在仓库根目录内；含 ".."、绝对路径、
  符号链接/junction 的路径一律拒绝（返回结构化错误，不跟随）；
* SHA256 使用流式读取，单文件默认上限 512MB，超限只记错误，不崩溃、不伪造 hash；
* 受限 YAML 解析器不依赖 PyYAML：只支持注释、key: value、缩进 map、"-" 列表、
  引号标量与基本嵌套；显式拒绝 anchor/alias、tag、多文档、flow 风格、block
  标量、超长与超深输入，避免解析炸弹和隐式对象构造。

退出码（本模块 CLI）
--------------------
0 成功；1 契约/解析失败；2 用法或 IO 错误。

被两个 adapter 复用时的输出 schema 见 SCHEMA；候选只描述来源与材料，不产生
漏洞 Ground Truth 标签。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

# ── schema 常量 ────────────────────────────────────────────────────────────────

SCHEMA = "bench-source-candidates/1.0"
SCHEMA_VERSION = "1.0"
ADAPTER_VERSION = "1.0"

MATERIAL_KINDS: Tuple[str, ...] = (
    "firmware", "rootfs", "binary", "poc", "exp",
    "emulation_config", "documentation", "unknown",
)
MATERIAL_KIND_SET = frozenset(MATERIAL_KINDS)
#: 只有这几类材料才算“有固件证据”；poc/exp/文档/仿真配置都不算。
FIRMWARE_KINDS: Tuple[str, ...] = ("firmware", "rootfs", "binary")

DEFAULT_MAX_FILE_BYTES = 512 * 1024 * 1024  # 512MB
HASH_CHUNK_BYTES = 1024 * 1024

DEFAULT_SKIP_DIR_NAMES = frozenset({
    ".git", ".hg", ".svn", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".tox", ".venv", "venv", "node_modules",
})

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
CANDIDATE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,127}$")
URL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://\S+$")
EXTERNAL_REF_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")

# 来源元数据（.git）读取上限，避免异常仓库把 CLI 拖死。
GIT_TEXT_MAX_BYTES = 1024 * 1024
GITMODULES_MAX_BYTES = 256 * 1024

# 受限 YAML 的资源上限。
YAML_MAX_BYTES = 1024 * 1024
YAML_MAX_LINES = 20000
YAML_MAX_LINE_CHARS = 4096
YAML_MAX_DEPTH = 32
YAML_MAX_INDENT = 256

# ── 异常 ──────────────────────────────────────────────────────────────────────


class SourceError(Exception):
    """可结构化的来源/材料错误；adapter 捕获后写入 errors[]，不中断扫描。"""

    def __init__(self, code: str, message: str, path: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.path = path

    def as_entry(self, path: Optional[str] = None) -> Dict[str, Any]:
        entry: Dict[str, Any] = {"code": self.code, "message": self.message}
        chosen = self.path if path is None else path
        if chosen:
            entry["path"] = posix_path(chosen)
        return entry


class PathSafetyError(SourceError):
    """路径越界/过链路/非法格式。"""


class MaterialError(SourceError):
    """材料文件无法读取、超限或不是普通文件。"""


class RestrictedYamlError(SourceError):
    """受限 YAML 解析失败；line 为 1 起始的行号（可能为 0 表示未知）。"""

    def __init__(self, code: str, message: str, line: int = 0,
                 path: str = "") -> None:
        super().__init__(code, message, path)
        self.line = int(line or 0)

    def as_entry(self, path: Optional[str] = None) -> Dict[str, Any]:
        entry = super().as_entry(path)
        if self.line:
            entry["line"] = self.line
        return entry


class CliError(Exception):
    """CLI 层错误；exit_code 区分用法(2)/自检(1)。"""

    def __init__(self, code: str, message: str, exit_code: int = 2) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = int(exit_code)


# ── 基础工具 ──────────────────────────────────────────────────────────────────


def configure_std_streams() -> None:
    """Windows 控制台默认码页可能不是 UTF-8；尽力切到 UTF-8。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except Exception:
            pass


def posix_path(path: Any) -> str:
    """把任意路径转成用 "/" 分隔的字符串（不改大小写）。"""
    return str(path).replace("\\", "/")


def canonical_root(path: str) -> str:
    """校验 --repo 并返回规范化的绝对仓库根（POSIX 分隔、无 UNC 前缀）。"""
    if not isinstance(path, str) or not path.strip():
        raise CliError("BAD_REPO", "--repo 不能为空", 2)
    absolute = os.path.abspath(os.path.expanduser(path.strip()))
    if not os.path.isdir(absolute):
        raise CliError("REPO_NOT_FOUND", "仓库目录不存在或不是目录: " + path, 2)
    real = os.path.realpath(absolute)
    if not os.path.isdir(real):
        raise CliError("REPO_NOT_FOUND", "无法解析仓库目录: " + path, 2)
    if os.name == "nt" and real.startswith("\\\\?\\"):
        real = real[4:]
    return posix_path(real)


def to_repo_rel(value: Any) -> str:
    """规范化仓库内相对路径；非法/越界抛 PathSafetyError。

    * 反斜杠统一成正斜杠；
    * 拒绝绝对路径（POSIX 根、盘符、UNC 前缀）与 NUL；
    * 拒绝任何 ".." 分量；
    * 折叠 "." 与空分量；空路径视为非法。
    """
    if not isinstance(value, str):
        raise PathSafetyError("PATH_INVALID", "路径必须是字符串")
    text = value.strip()
    if not text:
        raise PathSafetyError("PATH_INVALID", "路径为空")
    if "\x00" in text:
        raise PathSafetyError("PATH_INVALID", "路径包含 NUL 字符")
    text = posix_path(text)
    if text.startswith("//") or text.startswith("/"):
        raise PathSafetyError("PATH_ABSOLUTE", "拒绝绝对路径: " + value)
    if re.match(r"^[A-Za-z]:", text):
        raise PathSafetyError("PATH_ABSOLUTE", "拒绝盘符路径: " + value)
    parts: List[str] = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise PathSafetyError("PATH_TRAVERSAL", "拒绝包含 .. 的路径: " + value)
        parts.append(part)
    if not parts:
        raise PathSafetyError("PATH_INVALID", "路径没有有效分量: " + value)
    return "/".join(parts)


def is_safe_repo_rel(value: Any) -> bool:
    if not isinstance(value, str) or not value or "\\" in value:
        return False
    try:
        return to_repo_rel(value) == value
    except SourceError:
        return False


def is_within_root(path: str, root: str) -> bool:
    """真实路径包含检查；大小写按平台归一，跨盘返回 False。"""
    try:
        left = os.path.normcase(os.path.abspath(path))
        right = os.path.normcase(os.path.abspath(root))
        return os.path.commonpath([left, right]) == right
    except (ValueError, OSError):
        return False


def is_link_like(path: str) -> bool:
    """符号链接或 Windows junction/其他 reparse point 均返回 True。"""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == "nt":
        attrs = getattr(st, "st_file_attributes", 0)
        reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        if attrs & reparse:
            return True
    return False


def safe_repo_path(root: str, rel: Any, *, must_exist: bool = False) -> str:
    """把仓库内相对路径解析成绝对路径；拒绝链路与越界。"""
    normalized = to_repo_rel(rel)
    abs_root = os.path.abspath(root)
    if is_link_like(abs_root):
        raise PathSafetyError("SYMLINK_REJECTED", "仓库根是符号链接/junction", normalized)
    current = abs_root
    for component in normalized.split("/"):
        current = os.path.join(current, component)
        if is_link_like(current):
            raise PathSafetyError(
                "SYMLINK_REJECTED", "路径经过符号链接/junction，已拒绝: " + normalized,
                normalized)
    if not is_within_root(os.path.realpath(current), os.path.realpath(abs_root)):
        raise PathSafetyError("PATH_OUTSIDE_REPO", "路径越出仓库根目录: " + normalized,
                              normalized)
    if must_exist and not os.path.exists(current):
        raise PathSafetyError("PATH_NOT_FOUND", "路径不存在: " + normalized, normalized)
    return current


def sha256_file(path: str, *, max_bytes: int = DEFAULT_MAX_FILE_BYTES,
                chunk_bytes: int = HASH_CHUNK_BYTES) -> Tuple[str, int]:
    """流式计算 SHA256 与字节数；超限/非普通文件/链路返回结构化错误。"""
    if max_bytes is None or int(max_bytes) < 1:
        raise MaterialError("BAD_LIMIT", "单文件上限必须是正整数")
    limit = int(max_bytes)
    if is_link_like(path):
        raise MaterialError("SYMLINK_REJECTED", "拒绝计算符号链接/junction 的 hash")
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise MaterialError("MATERIAL_UNREADABLE", "无法读取文件属性: " + str(exc))
    if not stat.S_ISREG(st.st_mode):
        raise MaterialError("MATERIAL_NOT_FILE", "不是普通文件")
    if st.st_size > limit:
        raise MaterialError(
            "FILE_TOO_LARGE",
            "文件大小 %d 字节超过单文件上限 %d 字节" % (st.st_size, limit))
    digest = hashlib.sha256()
    total = 0
    try:
        with open(path, "rb") as handle:
            while True:
                block = handle.read(chunk_bytes)
                if not block:
                    break
                total += len(block)
                if total > limit:
                    raise MaterialError(
                        "FILE_TOO_LARGE",
                        "读取过程中文件超过单文件上限 %d 字节" % limit)
                digest.update(block)
    except MaterialError:
        raise
    except OSError as exc:
        raise MaterialError("MATERIAL_UNREADABLE", "读取失败: " + str(exc))
    return digest.hexdigest(), total


# ── 仓库文件遍历（不跟随链接） ────────────────────────────────────────────────


WarningFn = Callable[[str, str, str], None]


def iter_repo_files(root: str, base_rel: str = "",
                    skip_dir_names: Optional[Sequence[str]] = None,
                    prune_rel_dirs: Sequence[str] = (),
                    on_warning: Optional[WarningFn] = None) -> Iterator[str]:
    """确定性遍历仓库内普通文件，返回 POSIX 仓库相对路径。

    * 符号链接、junction 与其他 reparse point 一律跳过并告警；
    * skip_dir_names 默认跳过 .git/__pycache__ 等目录；
    * prune_rel_dirs 中的目录（仓库相对路径）不再下钻；
    * 不保证全局排序，调用方应自行 sorted()。
    """
    abs_root = os.path.abspath(root)
    rel_base = to_repo_rel(base_rel) if base_rel else ""
    skip = set(skip_dir_names or DEFAULT_SKIP_DIR_NAMES)
    prune = {posix_path(item).strip("/") for item in prune_rel_dirs if item}
    start = os.path.join(abs_root, *rel_base.split("/")) if rel_base else abs_root

    def emit(code: str, message: str, path: str) -> None:
        if on_warning is not None:
            on_warning(code, message, posix_path(path))

    stack: List[Tuple[str, str]] = [(rel_base, start)]
    while stack:
        rel_dir, abs_dir = stack.pop()
        try:
            entries = sorted(os.scandir(abs_dir), key=lambda item: item.name)
        except OSError as exc:
            emit("DIR_UNREADABLE", "目录不可读，已跳过: " + str(exc),
                 rel_dir or ".")
            continue
        subdirs: List[Tuple[str, str]] = []
        for entry in entries:
            name = entry.name
            if name in skip:
                continue
            rel = (rel_dir + "/" + name) if rel_dir else name
            if rel in prune:
                continue
            try:
                if is_link_like(entry.path):
                    emit("SYMLINK_SKIPPED", "符号链接/junction 已跳过（不跟随）", rel)
                    continue
                if entry.is_dir(follow_symlinks=False):
                    subdirs.append((rel, entry.path))
                elif entry.is_file(follow_symlinks=False):
                    yield rel
                else:
                    emit("SPECIAL_FILE_SKIPPED", "非常规文件已跳过", rel)
            except OSError as exc:
                emit("ENTRY_UNREADABLE", "目录项不可读，已跳过: " + str(exc), rel)
        for item in reversed(subdirs):
            stack.append(item)


# ── 受限 YAML 解析器 ──────────────────────────────────────────────────────────


class _YamlLine:
    __slots__ = ("indent", "content", "lineno", "is_item", "item_rest")

    def __init__(self, indent: int, content: str, lineno: int,
                 is_item: bool, item_rest: str) -> None:
        self.indent = indent
        self.content = content
        self.lineno = lineno
        self.is_item = is_item
        self.item_rest = item_rest


def _yaml_fail(code: str, message: str, line: int = 0) -> None:
    raise RestrictedYamlError(code, message, line)


def _strip_inline_comment(text: str) -> str:
    """去掉不在引号内的行内注释；"#" 只有位于行首或空白后才算注释。"""
    out: List[str] = []
    quote: Optional[str] = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote is not None:
            out.append(char)
            if quote == '"' and char == "\\" and index + 1 < len(text):
                out.append(text[index + 1])
                index += 2
                continue
            if char == quote:
                if quote == "'" and index + 1 < len(text) and text[index + 1] == "'":
                    out.append("'")
                    index += 2
                    continue
                quote = None
            index += 1
            continue
        if char in "\"'":
            quote = char
            out.append(char)
            index += 1
            continue
        if char == "#" and (index == 0 or text[index - 1] in " \t"):
            break
        out.append(char)
        index += 1
    return "".join(out).rstrip()


def _tokenize_yaml(text: str) -> List[_YamlLine]:
    if len(text) > YAML_MAX_BYTES:
        _yaml_fail("YAML_TOO_LARGE", "YAML 文本超过 %d 字节上限" % YAML_MAX_BYTES)
    lines = text.splitlines()
    if len(lines) > YAML_MAX_LINES:
        _yaml_fail("YAML_TOO_MANY_LINES", "YAML 行数超过 %d 上限" % YAML_MAX_LINES)
    tokens: List[_YamlLine] = []
    document_started = False
    for number, raw in enumerate(lines, 1):
        if len(raw) > YAML_MAX_LINE_CHARS:
            _yaml_fail("YAML_LINE_TOO_LONG",
                       "第 %d 行超过 %d 字符上限" % (number, YAML_MAX_LINE_CHARS),
                       number)
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if stripped.startswith("\t"):
            _yaml_fail("YAML_TAB_INDENT", "缩进不允许使用 Tab", number)
        if indent > YAML_MAX_INDENT:
            _yaml_fail("YAML_TOO_DEEP",
                       "缩进超过 %d，疑似异常输入" % YAML_MAX_INDENT, number)
        stripped = stripped.rstrip()
        if stripped.startswith("%"):
            _yaml_fail("YAML_DIRECTIVE", "不支持 YAML 指令行", number)
        content = _strip_inline_comment(stripped)
        if not content:
            continue
        if content == "---":
            if tokens or document_started:
                _yaml_fail("YAML_MULTI_DOCUMENT", "拒绝多文档 YAML", number)
            document_started = True
            continue
        if content == "...":
            _yaml_fail("YAML_MULTI_DOCUMENT", "拒绝 YAML 文档结束标记/多文档", number)
        if content == "-" or content.startswith("- "):
            rest = content[1:].lstrip(" ")
            tokens.append(_YamlLine(indent, "", number, True, rest))
        else:
            tokens.append(_YamlLine(indent, content, number, False, ""))
    return tokens


def _split_key_value(content: str) -> Optional[Tuple[str, str]]:
    """找到第一个“冒号 + 空格/行尾”的分隔点；引号内的冒号不算。"""
    quote: Optional[str] = None
    index = 0
    while index < len(content):
        char = content[index]
        if quote is not None:
            if quote == '"' and char == "\\":
                index += 2
                continue
            if char == quote:
                if quote == "'" and index + 1 < len(content) and content[index + 1] == "'":
                    index += 2
                    continue
                quote = None
            index += 1
            continue
        if char in "\"'":
            quote = char
            index += 1
            continue
        if char == ":" and (index + 1 == len(content) or content[index + 1] in " \t"):
            return content[:index].strip(), content[index + 1:].strip()
        index += 1
    return None


_YAML_ESCAPES = {'"': '"', "\\": "\\", "n": "\n", "t": "\t", "r": "\r"}


def _parse_double_quoted(text: str, lineno: int) -> str:
    out: List[str] = []
    index = 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            if index + 1 >= len(text):
                _yaml_fail("YAML_BAD_ESCAPE", "双引号字符串以转义符结尾", lineno)
            escape = text[index + 1]
            if escape not in _YAML_ESCAPES:
                _yaml_fail("YAML_UNSUPPORTED_ESCAPE",
                           "不支持的双引号转义: \\" + escape, lineno)
            out.append(_YAML_ESCAPES[escape])
            index += 2
            continue
        if char == '"':
            if index != len(text) - 1:
                _yaml_fail("YAML_TRAILING_CONTENT", "双引号字符串后还有内容", lineno)
            return "".join(out)
        out.append(char)
        index += 1
    _yaml_fail("YAML_UNTERMINATED_QUOTE", "双引号字符串未闭合", lineno)
    raise AssertionError("unreachable")


def _parse_single_quoted(text: str, lineno: int) -> str:
    out: List[str] = []
    index = 1
    while index < len(text):
        char = text[index]
        if char == "'":
            if index + 1 < len(text) and text[index + 1] == "'":
                out.append("'")
                index += 2
                continue
            if index != len(text) - 1:
                _yaml_fail("YAML_TRAILING_CONTENT", "单引号字符串后还有内容", lineno)
            return "".join(out)
        out.append(char)
        index += 1
    _yaml_fail("YAML_UNTERMINATED_QUOTE", "单引号字符串未闭合", lineno)
    raise AssertionError("unreachable")


_YAML_REJECT = {
    "{": ("YAML_FLOW_OBJECT", "不支持 flow 风格 map（{...}）"),
    "[": ("YAML_FLOW_SEQUENCE", "不支持 flow 风格列表（[...]）"),
    "&": ("YAML_ANCHOR", "拒绝 YAML anchor（&）"),
    "*": ("YAML_ALIAS", "拒绝 YAML alias（*）"),
    "!": ("YAML_TAG", "拒绝 YAML tag（!）"),
    "|": ("YAML_BLOCK_SCALAR", "不支持 block 标量（|）"),
    ">": ("YAML_BLOCK_SCALAR", "不支持 block 标量（>）"),
    "@": ("YAML_RESERVED", "拒绝 YAML 保留字符（@）"),
    "%": ("YAML_DIRECTIVE", "拒绝 YAML 指令（%）"),
}


def _parse_scalar(text: str, lineno: int) -> Any:
    """解析行尾标量；只允许引号字符串与 JSON 风格基本标量。"""
    value = text.strip()
    if value == "":
        return ""
    first = value[0]
    if first in _YAML_REJECT:
        code, message = _YAML_REJECT[first]
        _yaml_fail(code, message, lineno)
    if first == '"':
        return _parse_double_quoted(value, lineno)
    if first == "'":
        return _parse_single_quoted(value, lineno)
    if value.startswith("- ") or value.startswith("? ") or value.startswith(": "):
        _yaml_fail("YAML_INLINE_COLLECTION", "不支持行内集合或复杂键", lineno)
    lowered = value.lower()
    if lowered in ("null", "~"):
        return None
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if re.match(r"^[-+]?(?:0|[1-9][0-9]*)$", value):
        try:
            return int(value, 10)
        except ValueError:
            pass
    if re.match(r"^[-+]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][-+]?[0-9]+)?$", value):
        try:
            return float(value)
        except ValueError:
            pass
    return value


def _parse_key(text: str, lineno: int) -> str:
    key = text.strip()
    if not key:
        _yaml_fail("YAML_EMPTY_KEY", "键不能为空", lineno)
    if key[0] in "\"'":
        if key[0] == '"':
            decoded = _parse_double_quoted(key, lineno)
        else:
            decoded = _parse_single_quoted(key, lineno)
        if not decoded:
            _yaml_fail("YAML_EMPTY_KEY", "键不能为空", lineno)
        if "\n" in decoded:
            _yaml_fail("YAML_COMPLEX_KEY", "键不能包含换行", lineno)
        return decoded
    if key[0] in _YAML_REJECT or key[0] in "?:":
        code, message = _YAML_REJECT.get(key[0], ("YAML_COMPLEX_KEY", "不支持复杂键"))
        _yaml_fail(code, message, lineno)
    if " " in key.strip(" "):
        _yaml_fail("YAML_COMPLEX_KEY", "键中包含空白，请加引号", lineno)
    return key


# ── 受限 YAML 结构解析 ────────────────────────────────────────────────────────


def _yaml_value_or_block(tokens: List[_YamlLine], index: int, parent_indent: int,
                         depth: int) -> Tuple[Any, int]:
    """解析“空值 + 可选嵌套块”：返回 (value, 下一个 token 下标)。"""
    if index < len(tokens):
        nxt = tokens[index]
        is_nested_block = nxt.indent > parent_indent or (
            nxt.is_item and nxt.indent == parent_indent)
        if is_nested_block:
            return _parse_block(tokens, index, nxt.indent, depth + 1)
    return None, index


def _parse_map_entries(tokens: List[_YamlLine], index: int, map_indent: int,
                       depth: int,
                       first: Optional[Tuple[str, str, int]] = None,
                       ) -> Tuple[Dict[str, Any], int]:
    if depth > YAML_MAX_DEPTH:
        _yaml_fail("YAML_TOO_DEEP", "YAML 嵌套深度超过 %d" % YAML_MAX_DEPTH)
    entries: Dict[str, Any] = {}
    if first is not None:
        key, raw, lineno = first
        if key in entries:
            _yaml_fail("YAML_DUPLICATE_KEY", "重复的键: " + key, lineno)
        if raw == "":
            value, index = _yaml_value_or_block(tokens, index, map_indent, depth)
        else:
            value = _parse_scalar(raw, lineno)
        entries[key] = value
    while index < len(tokens):
        tok = tokens[index]
        if tok.indent < map_indent:
            break
        if tok.indent > map_indent:
            _yaml_fail("YAML_BAD_INDENT",
                       "缩进不匹配（期望 %d 列）" % map_indent, tok.lineno)
        if tok.is_item:
            _yaml_fail("YAML_BAD_INDENT", "此处不允许列表项", tok.lineno)
        split = _split_key_value(tok.content)
        if split is None:
            _yaml_fail("YAML_EXPECTED_KEY", "期望 key: value 形式", tok.lineno)
        key = _parse_key(split[0], tok.lineno)
        raw = split[1]
        index += 1
        if raw == "":
            value, index = _yaml_value_or_block(tokens, index, map_indent, depth)
        else:
            value = _parse_scalar(raw, tok.lineno)
        if key in entries:
            _yaml_fail("YAML_DUPLICATE_KEY", "重复的键: " + key, tok.lineno)
        entries[key] = value
    return entries, index


def _parse_sequence(tokens: List[_YamlLine], index: int, indent: int,
                    depth: int) -> Tuple[List[Any], int]:
    if depth > YAML_MAX_DEPTH:
        _yaml_fail("YAML_TOO_DEEP", "YAML 嵌套深度超过 %d" % YAML_MAX_DEPTH)
    items: List[Any] = []
    while index < len(tokens):
        tok = tokens[index]
        if not tok.is_item:
            break
        if tok.indent < indent:
            break
        if tok.indent > indent:
            _yaml_fail("YAML_BAD_INDENT", "列表项缩进不一致", tok.lineno)
        rest = tok.item_rest
        index += 1
        if rest == "":
            value, index = _yaml_value_or_block(tokens, index, indent, depth)
            items.append(value)
            continue
        split = _split_key_value(rest)
        if split is not None:
            key = _parse_key(split[0], tok.lineno)
            raw = split[1]
            map_indent = indent + 2
            if index < len(tokens) and not tokens[index].is_item and \
                    tokens[index].indent > indent:
                map_indent = tokens[index].indent
            value, index = _parse_map_entries(
                tokens, index, map_indent, depth + 1,
                first=(key, raw, tok.lineno))
            items.append(value)
            continue
        if rest.startswith("- "):
            _yaml_fail("YAML_INLINE_COLLECTION", "不支持行内嵌套列表", tok.lineno)
        value = _parse_scalar(rest, tok.lineno)
        if index < len(tokens) and tokens[index].indent > indent:
            _yaml_fail("YAML_BAD_INDENT", "标量后不应再有缩进内容",
                       tokens[index].lineno)
        items.append(value)
    return items, index


def _parse_block(tokens: List[_YamlLine], index: int, indent: int,
                 depth: int) -> Tuple[Any, int]:
    if index >= len(tokens):
        _yaml_fail("YAML_EMPTY_BLOCK", "空的 YAML 块")
    tok = tokens[index]
    if tok.indent < indent:
        _yaml_fail("YAML_BAD_INDENT", "缩进回退超出预期", tok.lineno)
    if tok.is_item:
        return _parse_sequence(tokens, index, indent, depth)
    return _parse_map_entries(tokens, index, indent, depth)


def parse_restricted_yaml(text: str) -> Any:
    """解析受限 YAML 文本，返回 Python 标量/列表/map。

    只支持注释、key: value、缩进 map、"-" 列表、引号标量与基本嵌套；
    其余 YAML 特性（anchor/alias/tag/flow/block 标量/多文档等）显式报错。
    """
    if not isinstance(text, str):
        raise RestrictedYamlError("YAML_INVALID", "YAML 输入必须是字符串")
    if len(text.encode("utf-8", errors="replace")) > YAML_MAX_BYTES:
        _yaml_fail("YAML_TOO_LARGE", "YAML 文本超过 %d 字节上限" % YAML_MAX_BYTES)
    tokens = _tokenize_yaml(text)
    if not tokens:
        return None
    if tokens[0].indent != 0:
        _yaml_fail("YAML_BAD_INDENT", "顶层内容必须从第 0 列开始", tokens[0].lineno)
    node, index = _parse_block(tokens, 0, 0, 0)
    if index != len(tokens):
        _yaml_fail("YAML_TRAILING_CONTENT", "解析结束后还有多余内容",
                   tokens[index].lineno)
    return node


def load_restricted_yaml_file(path: str) -> Any:
    """读取并解析受限 YAML 文件（不跟随符号链接，限制读取大小）。"""
    if is_link_like(path):
        raise RestrictedYamlError("SYMLINK_REJECTED", "拒绝读取符号链接/junction 的 YAML")
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise RestrictedYamlError("YAML_UNREADABLE", "无法读取 YAML: " + str(exc))
    if size > YAML_MAX_BYTES:
        raise RestrictedYamlError("YAML_TOO_LARGE",
                                  "YAML 文件超过 %d 字节上限" % YAML_MAX_BYTES)
    try:
        with open(path, "rb") as handle:
            raw = handle.read(YAML_MAX_BYTES + 1)
    except OSError as exc:
        raise RestrictedYamlError("YAML_UNREADABLE", "无法读取 YAML: " + str(exc))
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise RestrictedYamlError("YAML_ENCODING", "YAML 不是合法 UTF-8: " + str(exc))
    try:
        return parse_restricted_yaml(text)
    except RestrictedYamlError as exc:
        exc.path = posix_path(path)
        raise


# ── 来源元数据：只读 .git 文件，不执行 git ───────────────────────────────────


def _warn(on_warning: Optional[WarningFn], code: str, message: str,
          path: str = "") -> None:
    if on_warning is not None:
        on_warning(code, message, posix_path(path) if path else "")


def _read_text_limited(path: str, limit: int,
                       on_warning: Optional[WarningFn] = None,
                       warn_links: bool = True) -> Optional[str]:
    """有上限地读取 UTF-8 文本；链接/非常规/超限/读失败返回 None 并告警。"""
    if warn_links and is_link_like(path):
        _warn(on_warning, "SYMLINK_REJECTED", "拒绝读取符号链接/junction",
              path)
        return None
    try:
        st = os.lstat(path)
    except OSError as exc:
        _warn(on_warning, "FILE_UNREADABLE", "文件不可读: " + str(exc), path)
        return None
    if not stat.S_ISREG(st.st_mode):
        _warn(on_warning, "FILE_NOT_REGULAR", "不是普通文件", path)
        return None
    if st.st_size > limit:
        _warn(on_warning, "FILE_TOO_LARGE",
              "文件超过 %d 字节读取上限，已忽略" % limit, path)
        return None
    try:
        with open(path, "rb") as handle:
            raw = handle.read(limit + 1)
    except OSError as exc:
        _warn(on_warning, "FILE_UNREADABLE", "读取失败: " + str(exc), path)
        return None
    if len(raw) > limit:
        _warn(on_warning, "FILE_TOO_LARGE",
              "读取内容超过 %d 字节上限，已忽略" % limit, path)
        return None
    return raw.decode("utf-8", errors="replace")


def _resolve_git_dir(root: str,
                     on_warning: Optional[WarningFn] = None) -> Optional[str]:
    """定位 .git 目录；支持 .git 文件（worktree）但只允许仓库内的 gitdir。"""
    dot_git = os.path.join(root, ".git")
    if not os.path.lexists(dot_git):
        return None
    if is_link_like(dot_git):
        _warn(on_warning, "GIT_LINK_REJECTED", ".git 是符号链接/junction，已忽略",
              ".git")
        return None
    if os.path.isdir(dot_git):
        return dot_git
    if not os.path.isfile(dot_git):
        _warn(on_warning, "GIT_METADATA_UNSUPPORTED",
              ".git 既不是文件也不是目录，已忽略", ".git")
        return None
    text = _read_text_limited(dot_git, GIT_TEXT_MAX_BYTES, on_warning,
                              warn_links=False)
    if text is None:
        _warn(on_warning, "GIT_METADATA_UNREADABLE", "无法读取 .git 文件", ".git")
        return None
    for line in text.splitlines():
        if not line.lower().startswith("gitdir:"):
            continue
        target = line.split(":", 1)[1].strip()
        if not target:
            continue
        candidate = target if os.path.isabs(target) else os.path.join(root, target)
        candidate = os.path.abspath(candidate)
        if not is_within_root(candidate, root):
            _warn(on_warning, "GIT_OUTSIDE_REPO",
                  "worktree 的 gitdir 位于仓库外，已忽略", ".git")
            return None
        if is_link_like(candidate):
            _warn(on_warning, "GIT_LINK_REJECTED", "gitdir 是链接/junction，已忽略",
                  ".git")
            return None
        if os.path.isdir(candidate):
            return candidate
        _warn(on_warning, "GIT_METADATA_MISSING", "gitdir 目录不存在", ".git")
        return None
    _warn(on_warning, "GIT_METADATA_MISSING", ".git 文件缺少 gitdir 行", ".git")
    return None


def _resolve_common_dir(git_dir: str, root: str,
                        on_warning: Optional[WarningFn] = None) -> str:
    """worktree 的 config/refs 在 commondir；找不到时回落到 git_dir。"""
    if os.path.isfile(os.path.join(git_dir, "config")):
        return git_dir
    commondir_file = os.path.join(git_dir, "commondir")
    text = _read_text_limited(commondir_file, 4096, on_warning)
    if text is None:
        return git_dir
    target = text.strip()
    if not target:
        return git_dir
    candidate = target if os.path.isabs(target) else os.path.join(git_dir, target)
    candidate = os.path.abspath(candidate)
    if is_link_like(candidate) or not is_within_root(candidate, root):
        _warn(on_warning, "GIT_OUTSIDE_REPO", "commondir 越界或为链接，已忽略",
              ".git")
        return git_dir
    if os.path.isdir(candidate):
        return candidate
    return git_dir


def parse_git_config_remotes(text: str) -> List[Dict[str, str]]:
    """从 .git/config 文本里提取 [remote "name"] 的 url（不依赖 configparser）。"""
    remotes: Dict[str, str] = {}
    section = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("["):
            section = line
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key != "url":
            continue
        match = re.match(r'^\[remote\s+"([^"]+)"\]$', section)
        if not match:
            continue
        name = match.group(1)
        if name in remotes:
            continue
        if any(char in value for char in "\r\n\x00"):
            continue
        remotes[name] = value
    ordered = sorted(remotes.items(), key=lambda item: item[0])
    return [{"name": name, "url": url} for name, url in ordered]


def _read_packed_ref(common_dir: str, ref: str,
                     on_warning: Optional[WarningFn] = None) -> str:
    packed = os.path.join(common_dir, "packed-refs")
    text = _read_text_limited(packed, GIT_TEXT_MAX_BYTES, on_warning)
    if not text:
        return ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("^"):
            continue
        parts = line.split(" ", 1)
        if len(parts) != 2:
            continue
        commit, name = parts[0].strip(), parts[1].strip()
        if name == ref and COMMIT_RE.match(commit):
            return commit
    return ""


def _read_head_commit(git_dir: str, common_dir: str, root: str,
                      on_warning: Optional[WarningFn] = None,
                      ) -> Tuple[str, str]:
    """读 HEAD：返回 (head_ref, commit)；detached 时 ref 为空。"""
    head_path = os.path.join(git_dir, "HEAD")
    text = _read_text_limited(head_path, 4096, on_warning)
    if text is None:
        _warn(on_warning, "GIT_COMMIT_UNKNOWN", "无法读取 .git/HEAD", ".git")
        return "", ""
    content = text.strip()
    if not content:
        _warn(on_warning, "GIT_COMMIT_UNKNOWN", ".git/HEAD 为空", ".git")
        return "", ""
    if content.startswith("ref:"):
        ref = content[4:].strip()
        if not ref or ".." in ref.split("/"):
            _warn(on_warning, "GIT_COMMIT_UNKNOWN", ".git/HEAD 的 ref 非法", ".git")
            return "", ""
        parts = ref.split("/")
        for base in (git_dir, common_dir):
            ref_path = os.path.join(base, *parts)
            if is_link_like(ref_path):
                _warn(on_warning, "GIT_LINK_REJECTED", "ref 文件是链接，已忽略",
                      ".git")
                continue
            ref_text = _read_text_limited(ref_path, 4096, on_warning)
            if ref_text is None:
                continue
            commit = ref_text.strip()
            if COMMIT_RE.match(commit):
                return ref, commit
            _warn(on_warning, "GIT_COMMIT_UNKNOWN", "ref 文件内容不是 commit hash",
                  ".git")
        packed_commit = _read_packed_ref(common_dir, ref, on_warning)
        if packed_commit:
            return ref, packed_commit
        _warn(on_warning, "GIT_COMMIT_UNKNOWN",
              "无法解析 HEAD 指向的 commit: " + ref, ".git")
        return ref, ""
    if COMMIT_RE.match(content):
        return "", content
    _warn(on_warning, "GIT_COMMIT_UNKNOWN", ".git/HEAD 既不是 ref 也不是 commit",
          ".git")
    return "", ""


def read_git_provenance(root: str,
                        on_warning: Optional[WarningFn] = None) -> Dict[str, Any]:
    """只读文件读取仓库来源信息（remote url 与 HEAD commit），绝不执行 git。"""
    result: Dict[str, Any] = {
        "git_present": False,
        "git_dir": "",
        "head_ref": "",
        "commit": "",
        "remotes": [],
        "remote_url": "",
    }
    git_dir = _resolve_git_dir(root, on_warning)
    if git_dir is None:
        _warn(on_warning, "GIT_METADATA_MISSING",
              "仓库没有可读取的 .git 元数据，来源 commit 留空", ".git")
        return result
    result["git_present"] = True
    result["git_dir"] = posix_path(os.path.relpath(git_dir, os.path.abspath(root)))
    common_dir = _resolve_common_dir(git_dir, root, on_warning)
    config_path = os.path.join(common_dir, "config")
    config_text = _read_text_limited(config_path, GIT_TEXT_MAX_BYTES, on_warning)
    if config_text is None:
        _warn(on_warning, "GIT_CONFIG_MISSING", "无法读取 .git/config", ".git")
    else:
        remotes = parse_git_config_remotes(config_text)
        result["remotes"] = remotes
        if not remotes:
            _warn(on_warning, "GIT_REMOTE_MISSING", ".git/config 中没有 remote url",
                  ".git")
        else:
            preferred = next((item["url"] for item in remotes if item["name"] == "origin"),
                             remotes[0]["url"])
            result["remote_url"] = preferred
    head_ref, commit = _read_head_commit(git_dir, common_dir, root, on_warning)
    result["head_ref"] = head_ref
    result["commit"] = commit
    return result


# ── 材料分类 ──────────────────────────────────────────────────────────────────

#: 目录名到材料类别的提示（按优先级从高到低匹配）。
_DIR_KIND_HINTS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("rootfs", ("rootfs", "rootfs_dir", "squashfs-root", "squashfs_root",
                "filesystem", "filesystems", "fs", "unpacked", "extracted_rootfs")),
    ("emulation_config", ("emulation", "emulation_config", "emulation-config",
                          "qemu", "qiling", "firmadyne", "docker", "container")),
    ("poc", ("poc", "pocs")),
    ("exp", ("exp", "exploit", "exploits", "exploit-db", "payload", "payloads")),
    ("firmware", ("firmware", "firmwares", "fw", "firmware_images", "rom", "roms",
                  "flash", "images")),
    ("binary", ("binary", "binaries", "bin", "elf", "lib", "libs", "executables")),
    ("documentation", ("doc", "docs", "documentation", "writeup", "writeups",
                       "notes", "report", "reports", "advisory", "manual")),
)

_FIRMWARE_EXTS = frozenset({
    ".bin", ".img", ".trx", ".chk", ".hex", ".rom", ".fd", ".w", ".ubi",
    ".ubifs", ".squashfs", ".cramfs", ".jffs2", ".vmdk", ".qcow2",
})
_ROOTFS_EXTS = frozenset({
    ".squashfs", ".cramfs", ".jffs2", ".ubifs", ".cpio", ".tar", ".gz",
    ".tgz", ".xz", ".bz2", ".7z", ".zip", ".ext2", ".ext4",
})
_BINARY_EXTS = frozenset({
    ".so", ".ko", ".elf", ".exe", ".dll", ".o", ".a",
})
_DOC_EXTS = frozenset({
    ".md", ".markdown", ".txt", ".rst", ".pdf", ".html", ".htm", ".adoc",
    ".json", ".yml", ".yaml", ".csv", ".log",
})
_DOC_NAME_HINTS = ("readme", "read_me", "changelog", "change_log", "license",
                   "licence", "copying", "notice", "authors", "contributing")
_EMU_NAME_HINTS = ("qemu", "qiling", "firmadyne", "emulat", "run.sh",
                   "dockerfile", "docker-compose", "firmware.config")
_POC_NAME_HINTS = ("poc", "proof", "trigger", "reproduce", "repro")
_EXP_NAME_HINTS = ("exploit", "exp_", "_exp", "payload", "getshell", "rce",
                   "attack", "bypass")

#: 文件头 magic → 材料类别（只用于把 unknown 细化，不覆盖显式提示）。
_MAGIC_PATTERNS: Tuple[Tuple[bytes, str], ...] = (
    (b"\x7fELF", "binary"),
    (b"hsqs", "rootfs"),
    (b"sqsh", "rootfs"),
    (b"\x45\x3d\xcd\x28", "rootfs"),
    (b"\x85\x19", "rootfs"),
    (b"\x31\x18\x10\x06", "rootfs"),
    (b"ustar", "rootfs"),
)


def guess_material_kind(rel_path: str) -> str:
    """按目录名与文件名推断材料类别；推断不出返回 unknown。"""
    try:
        normalized = to_repo_rel(rel_path).lower()
    except SourceError:
        return "unknown"
    parts = normalized.split("/")
    name = parts[-1]
    dirs = parts[:-1]
    for kind, names in _DIR_KIND_HINTS:
        if any(part in names for part in dirs):
            return kind
    stem = name
    for suffix in (".tar.gz", ".tar.xz", ".tar.bz2"):
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    ext = os.path.splitext(stem)[1].lower()
    if name in ("dockerfile", "docker-compose.yml", "docker-compose.yaml"):
        return "emulation_config"
    if any(hint in name for hint in _DOC_NAME_HINTS) or ext in _DOC_EXTS:
        return "documentation"
    if any(hint in name for hint in _EMU_NAME_HINTS):
        return "emulation_config"
    tokens = {token for token in re.split(r"[^a-z0-9]+", stem.lower()) if token}
    if tokens & {"exploit", "exploits", "exp", "payload", "payloads"}:
        return "exp"
    if tokens & {"poc", "pocs", "proof", "trigger", "repro", "reproduce"}:
        return "poc"
    if any(hint in name for hint in _EXP_NAME_HINTS):
        return "exp"
    if any(hint in name for hint in _POC_NAME_HINTS):
        return "poc"
    if name.endswith(".sh") or name.endswith(".py"):
        return "unknown"
    if ext in _FIRMWARE_EXTS:
        return "firmware"
    if ext in _ROOTFS_EXTS:
        return "rootfs"
    if ext in _BINARY_EXTS:
        return "binary"
    return "unknown"


def sniff_material_kind(path: str, *, read_bytes: int = 64) -> str:
    """读取文件头判断类别；链接/读失败返回空字符串，绝不抛异常。"""
    if is_link_like(path):
        return ""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            return ""
        with open(path, "rb") as handle:
            head = handle.read(max(4, read_bytes))
    except OSError:
        return ""
    for magic, kind in _MAGIC_PATTERNS:
        if head.startswith(magic):
            return kind
    return ""


def normalize_material_kind(value: Any) -> str:
    """把外部提示归一为合法材料类别；非法值记 unknown（不猜测）。"""
    if not isinstance(value, str):
        return "unknown"
    text = value.strip().lower()
    if text in MATERIAL_KIND_SET:
        return text
    aliases = {
        "固件": "firmware", "root": "rootfs", "file_system": "rootfs",
        "file-system": "rootfs", "firmware_image": "firmware",
        "binary_file": "binary", "exploit": "exp", "poc_exp": "exp",
        "config": "emulation_config", "emulation": "emulation_config",
        "doc": "documentation", "docs": "documentation", "text": "documentation",
    }
    return aliases.get(text, "unknown")


def kind_from_hint(value: Any) -> str:
    """显式字段提示：先按类别归一，不行再按路径猜测。"""
    normalized = normalize_material_kind(value)
    if normalized != "unknown":
        return normalized
    if isinstance(value, str) and value.strip():
        return guess_material_kind(value.strip().replace("\\", "/"))
    return "unknown"


def build_material_entry(root: str, rel_path: Any, kind: Optional[str] = None,
                         *, max_bytes: int = DEFAULT_MAX_FILE_BYTES,
                         note: str = "") -> Dict[str, Any]:
    """校验路径、分类、流式 hash，生成一条 materials 记录。"""
    normalized = to_repo_rel(rel_path)
    abs_path = safe_repo_path(root, normalized, must_exist=True)
    if kind is None:
        resolved = guess_material_kind(normalized)
    else:
        resolved = normalize_material_kind(kind)
    if resolved == "unknown":
        sniffed = sniff_material_kind(abs_path)
        if sniffed:
            resolved = sniffed
    if resolved not in MATERIAL_KIND_SET:
        resolved = "unknown"
    sha256, size = sha256_file(abs_path, max_bytes=max_bytes)
    entry: Dict[str, Any] = {
        "kind": resolved,
        "path": normalized,
        "sha256": sha256,
        "size": size,
    }
    if note:
        entry["note"] = str(note)
    return entry


def dedupe_materials(entries: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """按 path 去重（保留首次出现），并保证顺序稳定。"""
    seen: Set[str] = set()
    result: List[Dict[str, Any]] = []
    for entry in entries:
        path = entry.get("path")
        if not isinstance(path, str) or path in seen:
            continue
        seen.add(path)
        result.append(entry)
    return result


def has_firmware_material(materials: Sequence[Dict[str, Any]]) -> bool:
    return any(entry.get("kind") in FIRMWARE_KINDS for entry in materials)


def collect_materials(root: str, rel_paths: Sequence[str], *,
                      max_bytes: int = DEFAULT_MAX_FILE_BYTES,
                      kind_hints: Optional[Dict[str, str]] = None,
                      ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """批量生成 materials；单个文件失败只记错误，不影响其他材料。"""
    hints = kind_hints or {}
    materials: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    for rel in rel_paths:
        try:
            entry = build_material_entry(root, rel, hints.get(posix_path(rel)),
                                         max_bytes=max_bytes)
        except SourceError as exc:
            errors.append(exc.as_entry(str(rel)))
            continue
        materials.append(entry)
    return dedupe_materials(materials), errors


# ── 候选与输出文档 ────────────────────────────────────────────────────────────

CANDIDATE_RESERVED_KEYS = frozenset({
    "candidate_id", "source_path", "title", "materials", "firmware_present",
    "reproduction_case_only", "labels", "notes",
})


def make_candidate_id(prefix: str, source_path: str) -> str:
    """由来源相对路径生成稳定、可读、长度受限的 candidate_id。"""
    base = (prefix + "-" + posix_path(source_path)).strip()
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", base)
    slug = re.sub(r"-{2,}", "-", slug).strip("-._")
    if not slug:
        slug = prefix + "-candidate"
    if not slug[0].isalpha():
        slug = prefix + "-" + slug
    if len(slug) > 96:
        digest = hashlib.sha256(posix_path(source_path).encode("utf-8")).hexdigest()[:10]
        slug = slug[: 80].rstrip("-._") + "-" + digest
    return slug[:128]


def make_candidate(*, candidate_id: str, source_path: str, title: str,
                   materials: Sequence[Dict[str, Any]],
                   labels: Optional[Sequence[str]] = None,
                   notes: Optional[Sequence[str]] = None,
                   extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """构造符合 schema 的候选记录；firmware_present 由材料类别推导。"""
    normalized_path = to_repo_rel(source_path)
    material_list = dedupe_materials(materials)
    firmware_present = has_firmware_material(material_list)
    candidate: Dict[str, Any] = {
        "candidate_id": str(candidate_id),
        "source_path": normalized_path,
        "title": str(title).strip(),
        "materials": material_list,
        "firmware_present": firmware_present,
        "reproduction_case_only": not firmware_present,
        "labels": [str(item) for item in (labels or [])],
        "notes": [str(item) for item in (notes or [])],
    }
    if extra:
        for key, value in extra.items():
            if key in CANDIDATE_RESERVED_KEYS or key in candidate:
                continue
            candidate[key] = value
    return candidate


def warning_entry(code: str, message: str, path: str = "") -> Dict[str, Any]:
    entry: Dict[str, Any] = {"code": str(code), "message": str(message)}
    if path:
        entry["path"] = posix_path(path)
    return entry


def error_entry(code: str, message: str, path: str = "") -> Dict[str, Any]:
    return warning_entry(code, message, path)


def resolve_repo_url(repo_url: Optional[str], git_url: str,
                     on_warning: Optional[WarningFn] = None) -> str:
    """CLI 显式 --repo-url 优先，但必须看起来是 URL；否则保留 git 读取值。"""
    candidate = (repo_url or "").strip()
    if not candidate:
        return git_url
    if not (URL_RE.match(candidate) or re.match(r"^[^\s@]+@[^\s:]+:\S+$", candidate)):
        _warn(on_warning, "SOURCE_URL_INVALID",
              "--repo-url 不是可识别的仓库 URL，已改用 .git/config 的值", "")
        return git_url
    return candidate


def resolve_source(root: str, repo_url: Optional[str] = None,
                   on_warning: Optional[WarningFn] = None) -> Dict[str, Any]:
    """汇总 source 块：repo_url / commit / root（全部来自只读文件与 CLI 参数）。"""
    git = read_git_provenance(root, on_warning)
    resolved_url = resolve_repo_url(repo_url, git.get("remote_url", ""), on_warning)
    source: Dict[str, Any] = {
        "repo_url": resolved_url,
        "commit": git.get("commit", ""),
        "root": posix_path(os.path.abspath(root)),
        "git_present": bool(git.get("git_present")),
    }
    if git.get("head_ref"):
        source["head_ref"] = git["head_ref"]
    return source


def build_source_document(*, adapter: str, source: Dict[str, Any],
                          candidates: Sequence[Dict[str, Any]],
                          warnings: Sequence[Dict[str, Any]],
                          errors: Sequence[Dict[str, Any]],
                          adapter_version: str = ADAPTER_VERSION,
                          extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """组装 bench-source-candidates/1.0 顶层文档。"""
    document: Dict[str, Any] = {
        "schema": SCHEMA,
        "adapter": str(adapter),
        "adapter_version": str(adapter_version),
        "source": dict(source),
        "candidates": list(candidates),
        "warnings": list(warnings),
        "errors": list(errors),
    }
    if extra:
        for key, value in extra.items():
            if key not in document:
                document[key] = value
    return document


# ── 输出契约校验 ──────────────────────────────────────────────────────────────


def _require(problems: List[str], condition: bool, message: str) -> None:
    if not condition:
        problems.append(message)


def validate_material(material: Any, where: str) -> List[str]:
    problems: List[str] = []
    if not isinstance(material, dict):
        return [where + ": materials 项必须是对象"]
    kind = material.get("kind")
    if kind not in MATERIAL_KIND_SET:
        problems.append(where + ": 非法 kind=" + repr(kind))
    path = material.get("path")
    _require(problems, isinstance(path, str) and bool(path),
             where + ": materials.path 必须是非空字符串")
    if isinstance(path, str) and path:
        _require(problems, is_safe_repo_rel(path),
                 where + ": materials.path 必须是安全的仓库相对路径: " + path)
    sha = material.get("sha256")
    _require(problems, isinstance(sha, str) and bool(HEX64_RE.match(sha)),
             where + ": materials.sha256 必须是 64 位小写十六进制")
    size = material.get("size")
    _require(problems, isinstance(size, int) and not isinstance(size, bool)
             and size >= 0, where + ": materials.size 必须是非负整数")
    return problems


def validate_candidate(candidate: Any, where: str = "candidates[]") -> List[str]:
    problems: List[str] = []
    if not isinstance(candidate, dict):
        return [where + ": candidate 必须是对象"]
    candidate_id = candidate.get("candidate_id")
    _require(problems, isinstance(candidate_id, str) and bool(candidate_id)
             and bool(CANDIDATE_ID_RE.match(candidate_id)),
             where + ": candidate_id 非法: " + repr(candidate_id))
    source_path = candidate.get("source_path")
    _require(problems, isinstance(source_path, str) and bool(source_path),
             where + ": source_path 必须是非空字符串")
    if isinstance(source_path, str) and source_path:
        _require(problems, is_safe_repo_rel(source_path),
                 where + ": source_path 必须是安全的仓库相对路径: " + source_path)
    title = candidate.get("title")
    _require(problems, isinstance(title, str) and bool(title.strip()),
             where + ": title 必须是非空字符串")
    materials = candidate.get("materials")
    _require(problems, isinstance(materials, list),
             where + ": materials 必须是列表")
    normalized_materials = materials if isinstance(materials, list) else []
    seen_paths: Set[str] = set()
    for index, material in enumerate(normalized_materials):
        item_where = where + ": materials[%d]" % index
        problems.extend(validate_material(material, item_where))
        if isinstance(material, dict) and isinstance(material.get("path"), str):
            path = material["path"]
            if path in seen_paths:
                problems.append(item_where + ": 重复的 materials.path: " + path)
            seen_paths.add(path)
    firmware_present = candidate.get("firmware_present")
    _require(problems, isinstance(firmware_present, bool),
             where + ": firmware_present 必须是布尔值")
    reproduction = candidate.get("reproduction_case_only")
    _require(problems, isinstance(reproduction, bool),
             where + ": reproduction_case_only 必须是布尔值")
    if isinstance(firmware_present, bool) and isinstance(reproduction, bool):
        expected = any(entry.get("kind") in FIRMWARE_KINDS
                       for entry in normalized_materials if isinstance(entry, dict))
        _require(problems, firmware_present == expected,
                 where + ": firmware_present 与 materials 类别不一致")
        _require(problems, reproduction == (not expected),
                 where + ": reproduction_case_only 与 materials 类别不一致")
    labels = candidate.get("labels")
    _require(problems, isinstance(labels, list)
             and all(isinstance(item, str) for item in labels),
             where + ": labels 必须是字符串列表")
    notes = candidate.get("notes")
    _require(problems, isinstance(notes, list)
             and all(isinstance(item, str) for item in notes),
             where + ": notes 必须是字符串列表")
    return problems


def validate_document(document: Any) -> List[str]:
    """校验 bench-source-candidates/1.0 文档；返回问题列表（空表示通过）。"""
    problems: List[str] = []
    if not isinstance(document, dict):
        return ["顶层必须是 JSON 对象"]
    _require(problems, document.get("schema") == SCHEMA,
             "schema 必须是 " + SCHEMA)
    adapter = document.get("adapter")
    _require(problems, isinstance(adapter, str) and bool(adapter.strip()),
             "adapter 必须是非空字符串")
    adapter_version = document.get("adapter_version")
    _require(problems, isinstance(adapter_version, str) and bool(adapter_version.strip()),
             "adapter_version 必须是非空字符串")
    source = document.get("source")
    if not isinstance(source, dict):
        problems.append("source 必须是对象")
    else:
        for key in ("repo_url", "commit", "root"):
            if key not in source:
                problems.append("source 缺少字段: " + key)
                continue
            _require(problems, isinstance(source[key], str),
                     "source." + key + " 必须是字符串")
        commit = source.get("commit")
        if isinstance(commit, str) and commit:
            _require(problems, bool(COMMIT_RE.match(commit)),
                     "source.commit 必须是 40/64 位小写十六进制: " + commit)
        root = source.get("root")
        _require(problems, isinstance(root, str) and bool(root),
                 "source.root 必须是非空字符串")
    candidates = document.get("candidates")
    if not isinstance(candidates, list):
        problems.append("candidates 必须是列表")
        candidates = []
    seen_ids: Set[str] = set()
    for index, candidate in enumerate(candidates):
        where = "candidates[%d]" % index
        problems.extend(validate_candidate(candidate, where))
        if isinstance(candidate, dict):
            candidate_id = candidate.get("candidate_id")
            if isinstance(candidate_id, str):
                if candidate_id in seen_ids:
                    problems.append(where + ": 重复的 candidate_id: " + candidate_id)
                seen_ids.add(candidate_id)
    for key in ("warnings", "errors"):
        entries = document.get(key)
        if not isinstance(entries, list):
            problems.append(key + " 必须是列表")
            continue
        for index, entry in enumerate(entries):
            where = key + "[%d]" % index
            if not isinstance(entry, dict):
                problems.append(where + ": 必须是对象")
                continue
            _require(problems, isinstance(entry.get("code"), str)
                     and bool(entry.get("code")), where + ": code 必须是非空字符串")
            _require(problems, isinstance(entry.get("message"), str),
                     where + ": message 必须是字符串")
    return problems


def assert_valid_document(document: Any) -> None:
    """契约不满足时抛 SourceError（CLI 用它返回 1）。"""
    problems = validate_document(document)
    if problems:
        raise SourceError("SCHEMA_INVALID", "; ".join(problems[:10]))


# ── CLI 公共骨架 ──────────────────────────────────────────────────────────────


def dump_json(document: Any) -> str:
    return json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def write_json_file(path: Any, document: Any) -> str:
    """把 JSON 写入 --out 路径（父目录必须已存在）；返回 POSIX 绝对路径。"""
    if not isinstance(path, str) or not path.strip():
        raise CliError("BAD_OUT", "--out 路径不能为空", 2)
    absolute = os.path.abspath(os.path.expanduser(path.strip()))
    parent = os.path.dirname(absolute)
    if parent and not os.path.isdir(parent):
        raise CliError("OUT_DIR_MISSING", "输出目录不存在: " + posix_path(parent), 2)
    try:
        with open(absolute, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(dump_json(document))
    except OSError as exc:
        raise CliError("OUT_WRITE_FAILED", "写入输出失败: " + str(exc), 2)
    return posix_path(absolute)


def summarize_material_kinds(materials: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for material in materials:
        kind = material.get("kind")
        if kind in MATERIAL_KIND_SET:
            counts[kind] = counts.get(kind, 0) + 1
    return counts


def render_summary(document: Dict[str, Any]) -> str:
    lines: List[str] = []
    source = document.get("source") if isinstance(document.get("source"), dict) else {}
    candidates = document.get("candidates") or []
    warnings = document.get("warnings") or []
    errors = document.get("errors") or []
    firmware_true = sum(1 for item in candidates
                        if isinstance(item, dict) and item.get("firmware_present"))
    case_only = sum(1 for item in candidates
                    if isinstance(item, dict) and item.get("reproduction_case_only"))
    materials: List[Dict[str, Any]] = []
    for item in candidates:
        if isinstance(item, dict) and isinstance(item.get("materials"), list):
            materials.extend(entry for entry in item["materials"]
                             if isinstance(entry, dict))
    kind_counts = summarize_material_kinds(materials)
    kind_text = " / ".join("%s %d" % (kind, kind_counts[kind])
                           for kind in MATERIAL_KINDS if kind_counts.get(kind))
    lines.append("来源适配器: %s v%s" % (document.get("adapter"),
                                   document.get("adapter_version")))
    lines.append("仓库: " + str(source.get("root", "")))
    lines.append("来源 URL: " + (source.get("repo_url") or "(未记录)"))
    lines.append("commit: " + (source.get("commit") or "(未知)"))
    lines.append("候选: %d；有固件: %d；仅复现案例: %d"
                 % (len(candidates), firmware_true, case_only))
    lines.append("材料: %d（%s）" % (len(materials), kind_text or "无"))
    lines.append("警告: %d；错误: %d" % (len(warnings), len(errors)))
    for item in candidates[:200]:
        if not isinstance(item, dict):
            continue
        materials_count = len(item.get("materials") or [])
        lines.append("  - %s  %s  materials=%d  firmware_present=%s"
                     % (item.get("candidate_id"), item.get("source_path"),
                        materials_count, item.get("firmware_present")))
    if len(candidates) > 200:
        lines.append("  ... 其余 %d 个候选省略" % (len(candidates) - 200))
    return "\n".join(lines) + "\n"


def build_scan_arg_parser(prog: str, description: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=prog, description=description)
    parser.add_argument("--version", action="version",
                        version="%(prog)s " + ADAPTER_VERSION)
    subparsers = parser.add_subparsers(dest="command", metavar="{scan}",
                                       required=True)
    scan = subparsers.add_parser(
        "scan", help="扫描本地来源仓库并输出 bench-source-candidates/1.0 JSON")
    scan.add_argument("--repo", required=True, help="本地来源仓库根目录（只读）")
    scan.add_argument("--out", default=None, help="候选 JSON 输出路径")
    scan.add_argument("--repo-url", dest="repo_url", default=None,
                      help="覆盖来源仓库 URL（默认读 .git/config，不执行 git）")
    scan.add_argument("--json", action="store_true",
                      help="把候选 JSON 写到 stdout")
    scan.add_argument("--max-file-bytes", dest="max_file_bytes", type=int,
                      default=DEFAULT_MAX_FILE_BYTES,
                      help="单文件 hash 大小上限（默认 512MB）")
    scan.add_argument("--quiet", action="store_true", help="不打印摘要")
    return parser


def run_adapter_cli(*, prog: str, description: str, scan: Callable[..., Any],
                    argv: Optional[Sequence[str]] = None) -> int:
    """adapter 的公共 CLI：scan 子命令、--json/--out、退出码 0/1/2。"""
    configure_std_streams()
    parser = build_scan_arg_parser(prog, description)
    args = parser.parse_args(argv)
    if args.max_file_bytes is None or args.max_file_bytes <= 0:
        print("[BAD_LIMIT] --max-file-bytes 必须是正整数", file=sys.stderr)
        return 2
    if not args.out and not args.json:
        print("[BAD_ARGS] scan 需要 --out 或 --json 之一", file=sys.stderr)
        return 2
    try:
        root = canonical_root(args.repo)
        document = scan(root=root, repo_url=args.repo_url,
                        max_bytes=int(args.max_file_bytes))
    except CliError as exc:
        print("[%s] %s" % (exc.code, exc.message), file=sys.stderr)
        return int(exc.exit_code)
    except SourceError as exc:
        print("[%s] %s" % (exc.code, exc.message), file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - CLI 边界必须兜住
        print("[UNEXPECTED] 扫描失败: %r" % (exc,), file=sys.stderr)
        return 1
    if not isinstance(document, dict):
        print("[SCHEMA_INVALID] scan 必须返回对象", file=sys.stderr)
        return 1
    problems = validate_document(document)
    if problems:
        for problem in problems[:20]:
            print("[SCHEMA_INVALID] " + problem, file=sys.stderr)
        return 1
    try:
        if args.out:
            written = write_json_file(args.out, document)
            if not args.quiet:
                print("已写入: " + written)
        if args.json:
            sys.stdout.write(dump_json(document))
            sys.stdout.flush()
        if not args.quiet:
            stream = sys.stderr if args.json else sys.stdout
            stream.write(render_summary(document))
            stream.flush()
    except CliError as exc:
        print("[%s] %s" % (exc.code, exc.message), file=sys.stderr)
        return int(exc.exit_code)
    return 0


# ── 公共层自身 CLI（yaml/hash/classify/validate） ─────────────────────────────


def build_common_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bench_source_common.py",
        description="Source Adapter 公共层：受限 YAML 解析、流式 hash、材料分类、输出契约校验")
    parser.add_argument("--version", action="version",
                        version="%(prog)s " + ADAPTER_VERSION)
    subparsers = parser.add_subparsers(
        dest="command", metavar="{yaml,hash,classify,validate}", required=True)
    yaml_parser = subparsers.add_parser("yaml", help="解析受限 YAML 文件")
    yaml_parser.add_argument("--file", required=True)
    yaml_parser.add_argument("--json", action="store_true", help="输出解析结果 JSON")
    hash_parser = subparsers.add_parser("hash", help="流式计算单个文件 SHA256")
    hash_parser.add_argument("--file", required=True)
    hash_parser.add_argument("--max-bytes", dest="max_bytes", type=int,
                             default=DEFAULT_MAX_FILE_BYTES)
    classify_parser = subparsers.add_parser("classify", help="按路径推断材料类别")
    classify_parser.add_argument("--path", required=True)
    validate_parser = subparsers.add_parser("validate", help="校验候选 JSON 文档")
    validate_parser.add_argument("--file", required=True)
    return parser


def common_main(argv: Optional[Sequence[str]] = None) -> int:
    configure_std_streams()
    parser = build_common_arg_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "yaml":
            result = load_restricted_yaml_file(args.file)
            if args.json:
                sys.stdout.write(json.dumps(result, ensure_ascii=False,
                                            indent=2, sort_keys=True) + "\n")
            else:
                print("YAML 解析成功")
            return 0
        if args.command == "hash":
            if args.max_bytes is None or args.max_bytes <= 0:
                print("[BAD_LIMIT] --max-bytes 必须是正整数", file=sys.stderr)
                return 2
            sha256, size = sha256_file(args.file, max_bytes=int(args.max_bytes))
            print("sha256: " + sha256)
            print("size: %d" % size)
            return 0
        if args.command == "classify":
            print("guessed: " + guess_material_kind(args.path))
            return 0
        if args.command == "validate":
            try:
                with open(args.file, "r", encoding="utf-8") as handle:
                    document = json.load(handle)
            except OSError as exc:
                print("[INPUT_UNREADABLE] " + str(exc), file=sys.stderr)
                return 2
            except json.JSONDecodeError as exc:
                print("[BAD_JSON] " + str(exc), file=sys.stderr)
                return 1
            problems = validate_document(document)
            if problems:
                for problem in problems:
                    print("FAIL: " + problem)
                print("结论: 不通过（%d 个问题）" % len(problems))
                return 1
            print("结论: 通过")
            return 0
    except CliError as exc:
        print("[%s] %s" % (exc.code, exc.message), file=sys.stderr)
        return int(exc.exit_code)
    except SourceError as exc:
        print("[%s] %s" % (exc.code, exc.message), file=sys.stderr)
        return 1
    print("[BAD_ARGS] 未知子命令", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(common_main())
