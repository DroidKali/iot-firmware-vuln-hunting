#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
selftest.py — 自检：生成合成固件 + 合成 rootfs，端到端验证三个脚本

不依赖任何外部工具（不需要 binwalk-ng/unblob/radare2），只用 Python 标准库。
适合在安装后确认「脚本能跑、判据正确」，也适合改动脚本后做回归。

用法：
  python selftest.py                 # 在临时目录里跑，跑完自动清理
  python selftest.py --workdir ./x   # 指定工作目录
  python selftest.py --keep          # 保留生成的样本，便于人工查看
"""
from __future__ import annotations

import argparse
import ast
import errno
import hashlib
import json
import os
import random
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
FAILS: list = []
SKIPS: list = []
TOTAL = 0          # 实际执行的断言数：由脚本自己报，避免文档里的数字靠数日志漂移
NGROUPS = 40       # 组数：与各处 [N/40] 表头一致，末尾会自校验，防止数字漂移


def check(name: str, ok: bool, detail: str = "") -> None:
    global TOTAL
    TOTAL += 1
    print(("  PASS  " if ok else "  FAIL  ") + name + (f"  ({detail})" if detail else ""))
    if not ok:
        FAILS.append(name)


def skip(name: str, reason: str = "") -> None:
    print("  SKIP  " + name + (f"  ({reason})" if reason else ""))
    SKIPS.append(name)


# ------------------------------------------------------------------ 样本构造

def build_elf(path: str, *, etype: int, nx: bool, relro: bool, canary: bool,
              machine: int = 62, text_size: int = 0x2000) -> None:
    SHT_NULL, SHT_PROGBITS, SHT_STRTAB, SHT_DYNSYM, SHT_DYNAMIC = 0, 1, 3, 11, 6
    PT_LOAD, PT_GNU_STACK, PT_GNU_RELRO, PT_DYNAMIC = 1, 0x6474E551, 0x6474E552, 2
    TEXT_OFF = 0x400
    names = [b"", b"strcpy", b"sprintf", b"system", b"libc.so.6"]
    if canary:
        names += [b"__stack_chk_fail", b"__sprintf_chk"]
    dynstr = b"\x00".join(names) + b"\x00"
    off_map, cur = {}, 0
    for n in names:
        off_map[n] = cur
        cur += len(n) + 1
    DYNSTR_OFF = TEXT_OFF + text_size
    syms = [(0, 0x12, 0)] + [(off_map[n], 0x12, 0) for n in names[1:]]
    dynsym = b"".join(struct.pack("<IBBHQQ", a, b, c, 0, 0, 0) for a, b, c in syms)
    DYNSYM_OFF = DYNSTR_OFF + len(dynstr)
    dyn = [(24, 0), (1, off_map[b"libc.so.6"]), (0, 0)] if relro else [(0, 0)]
    dynamic = b"".join(struct.pack("<QQ", t, v) for t, v in dyn)
    DYNAMIC_OFF = DYNSYM_OFF + len(dynsym)
    _sh = [b"", b".text", b".dynstr", b".dynsym", b".dynamic", b".shstrtab"]
    shstr = b"\x00".join(_sh) + b"\x00"
    SHSTR_OFF = DYNAMIC_OFF + len(dynamic)
    SOFF = {n.decode(): (shstr.find(n + b"\x00") if n else 0) for n in _sh}
    SHOFF = (SHSTR_OFF + len(shstr) + 7) & ~7
    SHNUM = 6
    buf = bytearray(b"\x00" * (SHOFF + SHNUM * 64))
    buf[0:16] = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, etype, machine, 1, 0x1000,
                     64, SHOFF, 0, 64, 56, 3, 64, SHNUM, 5)
    struct.pack_into("<IIQQQQQQ", buf, 64, PT_LOAD, 5, 0, 0, 0,
                     TEXT_OFF + text_size, TEXT_OFF + text_size, 0x1000)
    struct.pack_into("<IIQQQQQQ", buf, 64 + 56, PT_GNU_STACK, 6 if nx else 7,
                     0, 0, 0, 0, 0, 0x10)
    struct.pack_into("<IIQQQQQQ", buf, 64 + 112,
                     PT_GNU_RELRO if relro else PT_DYNAMIC, 4,
                     DYNAMIC_OFF, 0, 0, len(dynamic), len(dynamic), 0x10)
    buf[TEXT_OFF:TEXT_OFF + text_size] = b"\x90" * text_size
    buf[DYNSTR_OFF:DYNSTR_OFF + len(dynstr)] = dynstr
    buf[DYNSYM_OFF:DYNSYM_OFF + len(dynsym)] = dynsym
    buf[DYNAMIC_OFF:DYNAMIC_OFF + len(dynamic)] = dynamic
    buf[SHSTR_OFF:SHSTR_OFF + len(shstr)] = shstr

    def sh(i, name, stype, off, sz, link=0, entsize=0):
        struct.pack_into("<IIQQQQIIQQ", buf, SHOFF + i * 64,
                         SOFF[name], stype, 0, 0, off, sz, link, 0, 1, entsize)
    sh(0, "", SHT_NULL, 0, 0)
    sh(1, ".text", SHT_PROGBITS, TEXT_OFF, text_size)
    sh(2, ".dynstr", SHT_STRTAB, DYNSTR_OFF, len(dynstr))
    sh(3, ".dynsym", SHT_DYNSYM, DYNSYM_OFF, len(dynsym), link=2, entsize=24)
    sh(4, ".dynamic", SHT_DYNAMIC, DYNAMIC_OFF, len(dynamic), entsize=16)
    sh(5, ".shstrtab", SHT_STRTAB, SHSTR_OFF, len(shstr))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(bytes(buf))


def build_sample(base: str) -> tuple:
    root = os.path.join(base, "01-extract", "rootfs")

    def w(rel: str, data, mode: int = 0o644) -> None:
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())

    build_elf(os.path.join(root, "usr/sbin/httpd"), etype=3, nx=True, relro=True,
              canary=True, text_size=0x30000)
    build_elf(os.path.join(root, "usr/sbin/upnpd"), etype=3, nx=True, relro=True,
              canary=False, text_size=0x14000)
    build_elf(os.path.join(root, "usr/lib/libnvram.so"), etype=3, nx=False,
              relro=False, canary=False, text_size=0x9000)
    build_elf(os.path.join(root, "bin/busybox"), etype=2, nx=False, relro=False,
              canary=False, text_size=0x60000)

    w("etc/init.d/rcS", "#!/bin/sh\nnvram get lan_ipaddr > /tmp/ip\n"
                        "/usr/sbin/httpd -p 80 &\n/usr/sbin/upnpd &\ntelnetd -l /bin/sh &\n")
    w("etc/config/network.conf", "lan_ipaddr=192.168.1.1\ndebug=1\n")
    w("etc/passwd", "root:x:0:0:root:/:/bin/sh\n")
    w("etc/shadow", "root:$1$aaaa$bbbb:19000:0:99999:7:::\n")
    w("var/etc/nvram.default", "default_passwd=admin\nsw_version=1.0.2\n")
    w("www/cgi-bin/ping.cgi", '#!/bin/sh\nIP=`echo "$QUERY_STRING" | cut -d= -f2`\n'
                              'system_result=$(ping -c 1 $IP)\necho "$system_result"\n')
    w("www/index.html", "<html><script>document.write(location.hash)</script></html>")
    w("www/js/jquery.min.js", "/*! jQuery v3.6.0 */(function(a){})(window);")
    w("www/goform/setup.cgi", "SOAPAction: urn:schemas-upnp-org:service:WANIPConnection:1#AddMapping\n")
    w("usr/share/doc/manual.txt", "manual\n")
    w("usr/share/locale/zh_CN/LC_MESSAGES/app.mo", b"\xde\x12\x04\x95" + b"\x00" * 200)
    w("www/img/logo.png", b"\x89PNG\r\n\x1a\n" + bytes(random.getrandbits(8) for _ in range(2048)))

    rnd = random.Random(7)
    img = os.path.join(base, "firmware.bin")
    with open(img, "wb") as f:
        f.write(b"\x1f\x8b\x08\x00" + bytes(rnd.getrandbits(8) for _ in range(600000)))
        f.write(b"hsqs" + bytes(rnd.getrandbits(8) for _ in range(400000)))
        f.write(b"U-Boot 2018.09\nLinux version 4.4.60\n" + b"\x00" * 200000)
        f.write(b"\xff" * 100000)
    return img, root


VERIFIED_FULL = """# 审计结论
## F-001 · CGI 未认证命令注入
- 文件: www/cgi-bin/ping.cgi:3
- 置信度: confirmed
## NOT_FOUND · usr/sbin/httpd
- 已审计全量入口，未发现可利用 sink
## NOT_FOUND · usr/sbin/upnpd
- 已审计全量入口，未发现可利用 sink
## NOT_FOUND · bin/busybox
- 已审计全量入口，未发现可利用 sink
## NOT_FOUND · usr/lib/libnvram.so
- 已审计全量入口，未发现可利用 sink
## NOT_FOUND · etc/init.d/rcS
- 已审计全量入口，未发现可利用 sink
## NOT_FOUND · etc/passwd
- 已审计全量入口，未发现可利用 sink
## NOT_FOUND · etc/shadow
- 已审计全量入口，未发现可利用 sink
## NOT_FOUND · etc/config/network.conf
- 已审计全量入口，未发现可利用 sink
## NOT_FOUND · var/etc/nvram.default
- 已审计全量入口，未发现可利用 sink
## NOT_FOUND · www/goform/setup.cgi
- 已审计全量入口，未发现可利用 sink
## NOT_FOUND · www/index.html
- 已审计全量入口，未发现可利用 sink
## NOT_FOUND · www/js/jquery.min.js
- 已审计全量入口，未发现可利用 sink
"""

VERIFIED_BARE = re.sub(r"\n- 已审计[^\n]*", "", VERIFIED_FULL)

VERIFIED_PARTIAL = """# 审计结论
## F-001 · CGI 未认证命令注入
- 文件: www/cgi-bin/ping.cgi:3
"""


def run(args: list, env=None) -> subprocess.CompletedProcess:
    # 子进程一律按 UTF-8 解码：Windows 默认用 GBK，中文/箭头/省略号会把
    # _readerthread 打崩，stdout/stderr 变成 None，断言随后 AttributeError。
    return subprocess.run([PY] + args, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env)


def _make_dir_link(link: str, target: str) -> bool:
    """建目录 symlink；Windows 无权限时退回 junction（需 target 已存在）。"""
    try:
        os.symlink(target, link, target_is_directory=True)
        return True
    except (OSError, NotImplementedError):
        if os.name != "nt":
            return False
        try:
            rr = subprocess.run(["cmd", "/c", "mklink", "/J", link, target],
                                capture_output=True, text=True, timeout=60)
            return rr.returncode == 0 and os.path.isdir(link)
        except (OSError, subprocess.SubprocessError):
            return False


# ------------------------------------------------- 文档 ↔ CLI 一致性（第 14 组）
# 动机：文档里的示例命令曾把布尔开关 `--tier` 当作路径参数传（`--tier <rootfs>`），
# 命令照抄就报错，而单元测试全绿——二进制判据测不出「文档写错了」。
# 这里把文档当被测对象：命令里出现的开关必须在脚本 CLI 里真实存在，
# 且布尔开关后面不得跟取值。

CLI_FLAG_RE = re.compile(r"(?<![\w-])(--[a-z0-9][a-z0-9-]*)")


def cli_flags(script: str) -> set:
    """从脚本的 --help 抽取它真正支持的 --flag 集合。

    有子命令的脚本（如 `taint_graph.py build|recover|stats`）顶层 --help 只列子命令名，
    子命令自己的开关要逐个进去问，否则会把合法用法误判成"文档写错"。"""
    head = run([script, "--help"]).stdout or ""
    out = set(CLI_FLAG_RE.findall(head))
    for group in re.findall(r"\{([a-z0-9_,\-]+)\}", head):
        for sub in group.split(","):
            sub = sub.strip()
            if not sub or sub in ("-h", "--help"):
                continue
            out |= set(CLI_FLAG_RE.findall(run([script, sub, "--help"]).stdout or ""))
    return out


def bool_flags(script: str) -> set:
    """静态抽取 action=store_true / store_false 的开关——这类开关不接取值。"""
    try:
        tree = ast.parse(open(script, encoding="utf-8").read())
    except (OSError, SyntaxError):
        return set()
    out = set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "add_argument"):
            continue
        if not node.args or not isinstance(node.args[0], ast.Constant):
            continue
        flag = node.args[0].value
        if not isinstance(flag, str) or not flag.startswith("--"):
            continue
        for kw in node.keywords:
            if (kw.arg == "action" and isinstance(kw.value, ast.Constant)
                    and kw.value.value in ("store_true", "store_false")):
                out.add(flag)
    return out


def doc_commands() -> list:
    """抽出所有文档里 invoke scripts/*.py 的行（续行符已拼接）。

    同时覆盖 ```bash 围栏与 4 空格缩进代码块（README 快速开始用后者）。
    """
    root = os.path.dirname(HERE)
    paths = [os.path.join(root, "README.md"), os.path.join(root, "SKILL.md")]
    for sub in ("references", "assets"):
        d = os.path.join(root, sub)
        if os.path.isdir(d):
            paths += [os.path.join(d, f) for f in sorted(os.listdir(d))
                      if f.endswith(".md")]

    def indented_blocks(text: str) -> list:
        blocks, cur = [], []
        for line in text.splitlines():
            if line.startswith("    ") or line.startswith("\t"):
                cur.append(line)
            elif cur:
                blocks.append("\n".join(cur))
                cur = []
        if cur:
            blocks.append("\n".join(cur))
        return blocks

    out = []
    for p in paths:
        if not os.path.isfile(p):
            continue
        text = open(p, encoding="utf-8").read()
        blocks = re.findall(r"```bash\n(.*?)```", text, re.S)
        blocks += indented_blocks(text)
        for block in blocks:
            for line in re.sub(r"\\\n\s*", " ", block).splitlines():
                m = re.search(r"scripts/([A-Za-z0-9_]+\.py)", line)
                if m:
                    out.append((os.path.basename(p), m.group(1), line))
    return out


def _template_clean() -> bool:
    """报告模板本身不应触发 CVE 纪律违规（防误报）。"""
    tpl = os.path.join(os.path.dirname(HERE), "assets", "report-template.md")
    if not os.path.isfile(tpl):
        return False
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import coverage_gate as cg  # noqa
    return not cg.check_cve_discipline(tpl)["violations"]


def _template_fields_clean() -> bool:
    """报告模板本身不应触发 9 字段违规（防误报）。"""
    tpl = os.path.join(os.path.dirname(HERE), "assets", "report-template.md")
    if not os.path.isfile(tpl):
        return False
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import coverage_gate as cg  # noqa
    r = cg.check_report_fields(tpl)
    return not (r["incomplete"] or r["hypothesis_no_gap"] or r["bad_title"])


# ------------------------------------------------------------------ 主流程

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()

    # Windows 控制台默认 GBK：标题里的 ↔、→ 等字符会直接把自检打崩，
    # 而崩溃信息又掩盖了真正的断言失败。这里只放宽「不可编码字符」的替换。
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass

    base = args.workdir or tempfile.mkdtemp(prefix="fw_selftest_")
    os.makedirs(base, exist_ok=True)
    print(f"[selftest] 工作目录: {base}")

    img, root = build_sample(base)
    metrics = os.path.join(base, "00-metrics.json")
    tiering = os.path.join(base, "02-tiering.json")
    plan = os.path.join(base, "03-audit-plan.md")
    sinks = os.path.join(base, "10-layer1-sinks.json")
    vfull = os.path.join(base, "30-verified-full.md")
    vpart = os.path.join(base, "30-verified-partial.md")
    for p, txt in ((vfull, VERIFIED_FULL), (vpart, VERIFIED_PARTIAL)):
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(txt)

    print("\n[1/40] fw_triage.py — 度量 / 加固画像 / 分层")
    r = run([os.path.join(HERE, "fw_triage.py"), img, "--rootfs", root, "--tier",
             "--budget", "800", "--out", metrics, "--plan", plan, "--pretty"])
    check("fw_triage 退出码 0", r.returncode == 0, r.stderr.strip()[:200])
    if r.returncode != 0:
        print(r.stdout, r.stderr)
        return 1
    d = json.load(open(metrics, encoding="utf-8"))
    elf = {e["file"]: e for e in d["rootfs_analysis"]["elf_detail"]}
    h = elf.get("usr/sbin/httpd", {})
    n = elf.get("usr/lib/libnvram.so", {})
    b = elf.get("bin/busybox", {})
    check("httpd: NX=True", h.get("nx") is True)
    check("httpd: PIE=True", h.get("pie") is True, h.get("etype", ""))
    check("httpd: Canary=True", h.get("canary") is True)
    check("httpd: RELRO=Full", h.get("relro") == "Full", h.get("relro", ""))
    check("httpd: FORTIFY=True", h.get("fortify") is True)
    check("libnvram.so: NX=False", n.get("nx") is False)
    check("libnvram.so: RELRO=None", n.get("relro") == "None", n.get("relro", ""))
    check("busybox: 非 PIE", b.get("pie") is False, b.get("etype", ""))
    t = d["rootfs_analysis"]["tiering"]
    t1 = set(t["t1_list"])
    check("T1 含 www/cgi-bin/ping.cgi", "www/cgi-bin/ping.cgi" in t1)
    check("T1 含 usr/sbin/httpd", "usr/sbin/httpd" in t1)
    check("SKIP 含 usr/share/doc/manual.txt", "usr/share/doc/manual.txt" in set(t["skip_list"]))
    check("T3 含 www/index.html", "www/index.html" in set(t["t3_list"]))
    check("EALB > 0", t["ealoc_total"] > 0, str(t["ealoc_total"]))

    print("\n[2/40] sink_scan.py — Layer 1 危险模式扫描")
    r = run([os.path.join(HERE, "sink_scan.py"), root, "--json", sinks])
    check("sink_scan 退出码 0", r.returncode == 0, r.stderr.strip()[:200])
    if r.returncode != 0:
        return 1
    sd = json.load(open(sinks, encoding="utf-8"))
    key = {(f["rule_id"], f["file"]) for f in sd["findings"]}
    check("命中 P0-B-001 @ usr/sbin/httpd", ("P0-B-001", "usr/sbin/httpd") in key)
    check("命中 P0-C-002 @ www/cgi-bin/ping.cgi", ("P0-C-002", "www/cgi-bin/ping.cgi") in key)
    check("命中 P1-S-020 @ etc/init.d/rcS", ("P1-S-020", "etc/init.d/rcS") in key)
    check("命中 P1-W-020 @ www/goform/setup.cgi", ("P1-W-020", "www/goform/setup.cgi") in key)
    check("etc/passwd 不再误报 P1-S-020", ("P1-S-020", "etc/passwd") not in key)
    check("文档目录被跳过", not any(f["file"].startswith("usr/share/doc") for f in sd["findings"]))

    print("\n[3/40] coverage_gate.py — 覆盖率门禁（不完整应拒绝）")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vpart, "--tiering", tiering])
    check("不完整输入 → 退出码 1", r.returncode == 1, f"rc={r.returncode}")

    print("\n[4/40] coverage_gate.py — 覆盖率门禁（完整应通过）")
    out = os.path.join(base, "40-coverage.md")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tiering, "--out", out])
    check("完整输入 → 退出码 0", r.returncode == 0, r.stdout.strip()[-160:])
    check("门禁报告已生成", os.path.isfile(out))

    vbare = os.path.join(base, "30-verified-bare.md")
    with open(vbare, "w", encoding="utf-8", newline="\n") as f:
        f.write(VERIFIED_BARE)
    out_bare = os.path.join(base, "40-coverage-bare.md")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vbare, "--tiering", tiering, "--out", out_bare])
    check("NOT_FOUND 只有标题 → 退出码 1", r.returncode == 1, f"rc={r.returncode}")
    check("报告指出 NOT_FOUND 缺理由",
          "NOT_FOUND 结论附理由" in open(out_bare, encoding="utf-8").read())

    print("\n[5/40] coverage_gate.py — CVE 纪律检查（版本命中 ≠ 可利用漏洞）")
    bad_rep = os.path.join(base, "report-bad.md")
    with open(bad_rep, "w", encoding="utf-8") as fh:
        fh.write(
            "## 1. 执行摘要\n\n### 漏洞统计\n\n| 优先级 | confirmed |\n|---|---|\n"
            "| P0 | 2 |\n\n"
            "设备存在 CVE-2023-3028，可被远程攻击，CVSS 9.8，优先级 P0。\n\n"
            "busybox 1.31 存在漏洞 CVE-2021-28831，P1。\n\n## 6. 附录\n")
    out_bad = os.path.join(base, "40-coverage-bad.md")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tiering,
             "--report", bad_rep, "--out", out_bad])
    check("把版本命中写成漏洞 → 退出码 1", r.returncode == 1, f"rc={r.returncode}")
    bad_txt = open(out_bad, encoding="utf-8").read()
    check("检出 V1 断言违规", "V1" in bad_txt)
    check("检出 V2 误入漏洞统计", "V2" in bad_txt)
    check("检出 V3 假优先级", "V3" in bad_txt)
    check("检出 V0 缺组件风险区块", "V0" in bad_txt)

    good_rep = os.path.join(base, "report-good.md")
    with open(good_rep, "w", encoding="utf-8") as fh:
        fh.write(
            "## 1. 执行摘要\n\n### 漏洞统计\n\n| 优先级 | confirmed |\n|---|---|\n"
            "| P0 | 1 |\n\n- 组件风险（未验证，不计入合计）：cve-hit 1 条\n\n"
            "## 4. 漏洞详情\n\n"
            "### F-001 · CGI 未认证命令注入\n\n"
            "- 类型: 命令注入\n"
            "- 位置: usr/sbin/httpd @0x2a30\n"
            "- 优先级: P0\n"
            "- 置信度: CONFIRMED\n"
            "- CVSS 3.1: 9.8\n"
            "- Source: HTTP GET /cgi-bin/ping?ip=\n"
            "- Sink: system() @0x2a30\n"
            "- 完整调用链: do_ping -> sprintf -> system\n"
            "- 证据: 0x2a30 bl system\n\n"
            "## 6. 组件风险（未验证）\n\n"
            "> 本节不是漏洞清单，措辞统一为「疑似…尚未验证可达性」。\n\n"
            "| CVE | 组件@版本 | 待验证项 |\n|---|---|---|\n"
            "| CVE-2023-3028 | mqtt 1.0 | 代码是否存在 / 调用链是否存在 |\n\n"
            "疑似存在 CVE-2023-3028，尚未验证可达性。\n\n## 7. 附录\n")
    out_good = os.path.join(base, "40-coverage-good.md")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tiering,
             "--report", good_rep, "--out", out_good])
    check("规范标注（已单列未验证区块）→ 退出码 0", r.returncode == 0,
          r.stdout.strip()[-160:])
    good_txt = open(out_good, encoding="utf-8").read()
    check("无违规", "V1" not in good_txt and "V0" not in good_txt)
    check("报告模板本身不误报", _template_clean())

    # V4：同一 CVE-ID 不得同时作为 ④ 条目与 ⑥ 未验证线索（应「移动」而非「复制」）
    _f001 = ("### F-001 · 组件漏洞\n\n"
             "- 类型: 命令注入\n"
             "- 位置: /usr/sbin/httpd @0xB8600\n"
             "- 优先级: P1\n"
             "- 置信度: CONFIRMED\n"
             "- CVSS 3.1: 7.3\n"
             "- Source: nvram wget_verchk_pid\n"
             "- Sink: system() @0x41E30\n"
             "- 完整调用链: upload → restore → sub_B8600 → system()\n"
             "- 证据: 命中 CVE-2021-28831，反编译见 30-findings-verified.md\n\n")
    dup_rep = os.path.join(base, "report-dup-cve.md")
    with open(dup_rep, "w", encoding="utf-8") as fh:
        fh.write("## 4. 漏洞详情\n\n" + _f001 +
                 "## 6. 组件风险（未验证）\n\n"
                 "- busybox 1.31：疑似存在 CVE-2021-28831，尚未验证可达性\n\n## 7. 附录\n")
    out_dup = os.path.join(base, "40-coverage-dup.md")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tiering,
             "--report", dup_rep, "--out", out_dup])
    check("同 CVE-ID 双现（④+⑥）→ 退出码 1", r.returncode == 1, f"rc={r.returncode}")
    check("检出 V4 复制而非移动", "V4" in open(out_dup, encoding="utf-8").read())

    mig_rep = os.path.join(base, "report-mig-cve.md")
    with open(mig_rep, "w", encoding="utf-8") as fh:
        fh.write("## 4. 漏洞详情\n\n" + _f001 +
                 "## 6. 组件风险（未验证）\n\n"
                 "**已验证并升入第 4 区块的条目**：\n\n"
                 "| CVE | 状态 | 依据 |\n|---|---|---|\n"
                 "| CVE-2021-28831 | `cve-reachable` | 函数 @0x1000 + F-001 |\n\n"
                 "## 7. 附录\n")
    out_mig = os.path.join(base, "40-coverage-mig.md")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tiering,
             "--report", mig_rep, "--out", out_mig])
    check("⑥ 保留指针行（移动语义）→ 退出码 0", r.returncode == 0,
          r.stdout.strip()[-200:])

    print("\n[6/40] coverage_gate.py — 审阅清单三方对齐（计划 ↔ 声明 ↔ 结论）")
    review_bad = os.path.join(base, "25-review-list.md")
    with open(review_bad, "w", encoding="utf-8") as fh:
        fh.write("- [x] `www/cgi-bin/ping.cgi`\n"     # 有结论 → OK
                 "- [x] `usr/sbin/ghost`\n"            # 勾选但无结论 → G3
                 "- [ ] `usr/sbin/upnpd`\n")           # 声明未勾选 → G1
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vpart, "--tiering", tiering,
             "--review-list", review_bad, "--out",
             os.path.join(base, "40-coverage-rl.md")])
    rl_txt = open(os.path.join(base, "40-coverage-rl.md"), encoding="utf-8").read()
    check("审阅清单不一致 → 退出码 1", r.returncode == 1, f"rc={r.returncode}")
    check("检出 G3（勾选无结论）", "G3" in rl_txt and "usr/sbin/ghost" in rl_txt)
    check("检出 G1（声明未勾选）", "G1" in rl_txt and "usr/sbin/upnpd" in rl_txt)

    # 声明集须覆盖计划内的全部 T1/T2 文件（否则 G2），且勾选者均有结论
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import coverage_gate as _cg  # noqa
    plan_files = sorted({r["file"] for r in _cg.parse_plan(plan)
                         if r["tier"] in ("T1", "T2")})
    review_good = os.path.join(base, "25-review-list-good.md")
    with open(review_good, "w", encoding="utf-8") as fh:
        for pf in plan_files:
            fh.write(f"- [x] `{pf}`\n")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tiering,
             "--review-list", review_good, "--out",
             os.path.join(base, "40-coverage-rl2.md")])
    check("审阅清单一致 → 退出码 0", r.returncode == 0,
          r.stdout.strip()[-160:])

    print("\n[7/40] coverage_gate.py — 报告 9 必填字段校验")
    f_bad = os.path.join(base, "report-fields-bad.md")
    with open(f_bad, "w", encoding="utf-8") as fh:
        fh.write(
            "## 4. 漏洞详情\n\n### F-001 · 栈溢出 (Critical)\n\n"
            "- **类型**：stack-buffer-overflow\n"
            "- **位置**：`usr/sbin/httpd:0x2a30`\n"
            "- **优先级**：P0\n\n")   # 缺 6 字段 + 标题含评级
    out_fb = os.path.join(base, "40-coverage-fb.md")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tiering,
             "--report", f_bad, "--out", out_fb])
    fb_txt = open(out_fb, encoding="utf-8").read()
    check("字段缺失 → 退出码 1", r.returncode == 1, f"rc={r.returncode}")
    check("检出字段缺失", "缺失字段" in fb_txt and "CVSS 3.1" in fb_txt)
    check("检出标题含评级", "标题含评级括注" in fb_txt)

    f_good = os.path.join(base, "report-fields-good.md")
    with open(f_good, "w", encoding="utf-8") as fh:
        fh.write(
            "## 4. 漏洞详情\n\n### F-001 · 栈溢出\n\n"
            "- **类型**：stack-buffer-overflow\n"
            "- **位置**：`usr/sbin/httpd:0x2a30`\n"
            "- **优先级**：P0\n"
            "- **置信度**：CONFIRMED\n"
            "- **CVSS 3.1**：`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8\n"
            "- **Source**：HTTP Referer\n"
            "- **Sink**：strcpy @0x2a30\n"
            "- **完整调用链**：1. a @0x1\n"
            "- **证据**：`[E1]` disasm\n")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tiering,
             "--report", f_good, "--out", os.path.join(base, "40-coverage-fg.md")])
    check("9 字段齐全 → 退出码 0", r.returncode == 0, r.stdout.strip()[-160:])
    check("报告模板字段不误报", _template_fields_clean())

    print("\n[8/40] coverage_gate.py — G4 入口级覆盖（文件级 100% ≠ 入口级 100%）")
    tj_g4 = os.path.join(base, "02-tiering-g4.json")
    with open(tj_g4, "w", encoding="utf-8") as fh:
        json.dump({"rootfs_analysis": {"tiering": {"shards": [{"items": [
            {"file": "usr/sbin/httpd", "tier": "T1", "text_kb": 888.24},
            {"file": "lib/libcrypto.so.1.1", "tier": "T1", "text_kb": 1159.65},
        ]}]}}}, fh, ensure_ascii=False)
    ep_missing = os.path.join(base, "entrypoints-missing.json")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tj_g4,
             "--entrypoints", ep_missing, "--out", os.path.join(base, "40-g4a.md")])
    check("缺 entrypoints.json → 退出码 1", r.returncode == 1, f"rc={r.returncode}")

    ep_todo = os.path.join(base, "entrypoints-todo.json")
    with open(ep_todo, "w", encoding="utf-8") as fh:
        json.dump({"schema": "entrypoints/v1", "files": [
            {"file": "usr/sbin/httpd", "handler_table_count": 3,
             "handlers": [{"name": "a.cgi", "conclusion": ""},
                          {"name": "b.cgi", "conclusion": ""},
                          {"name": "c.cgi", "conclusion": ""}]}]}, fh, ensure_ascii=False)
    out_g4b = os.path.join(base, "40-g4b.md")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tj_g4,
             "--entrypoints", ep_todo, "--out", out_g4b])
    g4b = open(out_g4b, encoding="utf-8").read()
    check("枚举齐但 0 处置 → 退出码 1", r.returncode == 1, f"rc={r.returncode}")
    check("检出 G4 入口审计率不足", "入口级覆盖（G4）" in g4b and "0.0%" in g4b)

    ep_ok = os.path.join(base, "entrypoints-ok.json")
    with open(ep_ok, "w", encoding="utf-8") as fh:
        json.dump({"schema": "entrypoints/v1", "files": [
            {"file": "usr/sbin/httpd", "handler_table_count": 3,
             "handlers": [{"name": "a.cgi", "conclusion": "NOT_FOUND"},
                          {"name": "b.cgi", "conclusion": "F-001"},
                          {"name": "c.cgi", "conclusion": "F-002"}]},
            {"file": "lib/libcrypto.so.1.1", "waiver": {"reason": "库"}}]},
            fh, ensure_ascii=False)
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tj_g4,
             "--entrypoints", ep_ok, "--out", os.path.join(base, "40-g4c.md")])
    check("入口枚举 + 全部处置 → 退出码 0", r.returncode == 0, r.stdout.strip()[-160:])

    print("\n[9/40] coverage_gate.py — G5 绕过矩阵（「有防护」≠「防护有效」）")
    vp_bad = os.path.join(base, "30-claim-bad.md")
    with open(vp_bad, "w", encoding="utf-8") as fh:
        fh.write("# 结论\n\n## F-001 · x\n\n- 影响: 已鉴权，不可利用\n")
    vp_good = os.path.join(base, "30-claim-good.md")
    with open(vp_good, "w", encoding="utf-8") as fh:
        fh.write("# 结论\n\n## F-001 · x\n\n- 影响: 已鉴权\n\nbypass_matrix:\n"
                 + "".join(f"| B{i} | 已测·不可绕过 |\n" for i in range(1, 13)))
    vp_neutral = os.path.join(base, "30-claim-neutral.md")
    with open(vp_neutral, "w", encoding="utf-8") as fh:
        fh.write("# 结论\n\n## F-001 · x\n\n- 影响: 无鉴权，未过滤\n")
    check("防护断言缺矩阵 → 检出",
          len(_cg.check_bypass_matrix(vp_bad)["missing_matrix"]) == 1)
    check("完整 B1–B12 矩阵 → 不报",
          not _cg.check_bypass_matrix(vp_good)["missing_matrix"])
    check("「无鉴权 / 未过滤」不误报",
          not _cg.check_bypass_matrix(vp_neutral)["claims"])

    vcf = os.path.join(base, "30-claim-full.md")
    with open(vcf, "w", encoding="utf-8") as fh:
        fh.write(open(vfull, encoding="utf-8").read()
                 + "\n## F-099 · 测试防护断言\n\n- 文件: `www/cgi-bin/ping.cgi`\n"
                   "- 影响: 已有过滤，不可利用\n")
    out_g5 = os.path.join(base, "40-g5.md")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vcf, "--tiering", tiering, "--bypass-check",
             "--out", out_g5])
    check("G5 端到端接入 → 退出码 1", r.returncode == 1, f"rc={r.returncode}")
    check("检出绕过矩阵缺失", "绕过矩阵完备（G5）" in open(out_g5, encoding="utf-8").read())

    print("\n[10/40] coverage_gate.py — G6 跨请求污点溯源（持久化来源须声明写入面）")
    _F = ("- **类型**：命令注入\n- **位置**：`usr/sbin/httpd:0x1`\n- **优先级**：P1\n"
          "- **置信度**：CONFIRMED\n- **CVSS 3.1**：`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8\n"
          "{src}- **Sink**：system()\n- **完整调用链**：1. a @0x1\n- **证据**：`[E1]` disasm\n")
    xr_bad = os.path.join(base, "report-xreq-bad.md")
    with open(xr_bad, "w", encoding="utf-8") as fh:
        fh.write("## 4. 漏洞详情\n\n### F-001 · nvram 值拼入 shell\n\n"
                 + _F.format(src="- **Source**：nvram `wan_ifname`\n"))
    xr_good = os.path.join(base, "report-xreq-good.md")
    with open(xr_good, "w", encoding="utf-8") as fh:
        fh.write("## 4. 漏洞详情\n\n### F-001 · nvram 值拼入 shell\n\n"
                 + _F.format(src="- **Source**：nvram `wan_ifname`（唯一写入面为恢复配置导入）\n"))
    xr_static = os.path.join(base, "report-xreq-static.md")
    with open(xr_static, "w", encoding="utf-8") as fh:
        fh.write("## 4. 漏洞详情\n\n### F-002 · 静态配置 HTTP 源\n\n"
                 + _F.format(src="- **Source**：`updater.conf` 中的 update_server\n"))
    check("持久化来源缺写入面 → 检出",
          len(_cg.check_cross_request(xr_bad)["violations"]) == 1)
    check("声明写入面 → 不报",
          not _cg.check_cross_request(xr_good)["violations"])
    check("静态配置（.conf）不误报",
          _cg.check_cross_request(xr_static)["findings"] == 0)
    out_g6 = os.path.join(base, "40-g6.md")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tiering,
             "--report", xr_bad, "--cross-request", "--out", out_g6])
    g6_txt = open(out_g6, encoding="utf-8").read()
    check("G6 端到端接入 → 退出码 1", r.returncode == 1, f"rc={r.returncode}")
    check("检出跨请求污点溯源缺失", "跨请求污点溯源（G6）" in g6_txt)
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tiering,
             "--report", xr_good, "--cross-request", "--out",
             os.path.join(base, "40-g6b.md")])
    check("声明写入面端到端 → 退出码 0", r.returncode == 0, r.stdout.strip()[-160:])

    print("\n[11/40] coverage_gate.py — G1/G2/G3 自动修复 + 类型→Base 命中")
    out_rec = os.path.join(base, "40-recover.md")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vpart, "--tiering", tiering,
             "--review-list", review_bad, "--auto-recover",
             "--recover-round", "1", "--max-rounds", "2", "--out", out_rec])
    rec_txt = open(out_rec, encoding="utf-8").read()
    check("G2 未声明 → 仍阻断（禁止自动）", r.returncode == 1, f"rc={r.returncode}")
    check("G1/G3 转自动修复计划", "自动修复第 1/2 轮" in rec_txt)
    check("生成 auto-recover.json",
          os.path.isfile(os.path.join(base, "40-recover.auto-recover.json")))
    out_rec3 = os.path.join(base, "40-recover3.md")
    run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
         "--verified", vpart, "--tiering", tiering,
         "--review-list", review_bad, "--auto-recover",
         "--recover-round", "3", "--max-rounds", "2", "--out", out_rec3])
    check("轮次超限 → 回硬门禁",
          "轮次超限" in open(out_rec3, encoding="utf-8").read())

    base_md = os.path.join(os.path.dirname(HERE), "references", "reporting.md")
    tb = _cg.parse_base_table(base_md)
    check("Base 表可解析且 ≥30 行", tb["ok"] and tb["rows"] >= 30, str(tb["rows"]))
    rep_unmapped = os.path.join(base, "report-type-unmapped.md")
    with open(rep_unmapped, "w", encoding="utf-8") as fh:
        fh.write("## 4. 漏洞详情\n\n### F-001 · x\n\n- **类型**：星际传送门滥用\n")
    check("未命中类型 → 报出",
          len(_cg.check_type_base(rep_unmapped, base_md)["unmapped"]) == 1)
    rep_mapped = os.path.join(base, "report-type-mapped.md")
    with open(rep_mapped, "w", encoding="utf-8") as fh:
        fh.write("## 4. 漏洞详情\n\n### F-001 · x\n\n"
                 "- **类型**：硬编码凭据 / 私钥泄露（CWE-798）\n")
    check("可映射类型 → 不报",
          not _cg.check_type_base(rep_mapped, base_md)["unmapped"])

    print("\n[12/40] sink_scan.py — 结构级二次过滤（正则初筛 → 结构确认 / 否定 / 回退）")
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import sink_scan as _ss  # noqa
    sf = os.path.join(base, "struct")
    os.makedirs(sf, exist_ok=True)

    def _w(name: str, text: str) -> str:
        p = os.path.join(sf, name)
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        return p

    def _readtext(p: str) -> str:
        try:
            return open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            return ""

    p_real = _w("real.sh", '#!/bin/sh\neval "$user"\n')                 # 真调用
    p_fake = _w("fake.sh", '#!/bin/sh\n# eval "$a"\necho "eval $a"\n')  # 仅注释 + 字符串
    p_unkn = _w("unknown_script", "import os\nos.system(cmd)\n")        # 无扩展名/无 shebang

    _all = [_ss.compile_rule(r) for r in _ss.load_rules(None)["rules"]]
    thr = _ss.load_rules(None)["thresholds"]
    rs = [r for r in _all if r["id"] == "P0-S-001"]
    rw = [r for r in _all if r["id"] == "P0-W-001"]
    no_eng = {"ast-grep": None, "semgrep": None}
    has_eng = {"ast-grep": os.path.join(sf, "fake-engine"), "semgrep": None}

    def sfile(path: str, rel: str, rules, engines, enabled, fb, st):
        res, _rec = _ss.scan_file(path, rel, rules, thr, [], [], 2, engines, fb, st,
                                  enabled, 5)
        return res

    a = sfile(p_real, "real.sh", rs, no_eng, False, [], {})
    b = sfile(p_fake, "fake.sh", rs, no_eng, False, [], {})
    check("关闭结构引擎 → 正则基线：两文件都命中", len(a) == 1 and len(b) == 1)

    fb, st = [], {}
    b2 = sfile(p_fake, "fake.sh", rs, no_eng, True, fb, st)
    check("引擎缺失 → 回退正则（结果不丢）", len(b2) == 1)
    check("引擎缺失 → 记录 engine-missing",
          any(x["reason"] == "engine-missing" for x in fb),
          json.dumps(fb[:1], ensure_ascii=False))

    fb, st = [], {}
    d = sfile(p_unkn, "unknown_script", rw, has_eng, True, fb, st)
    check("语言不可判 → 回退正则（结果不丢）", len(d) == 1)
    check("语言不可判 → 记录 lang-undetected",
          any(x["reason"] == "lang-undetected" for x in fb),
          json.dumps(fb[:1], ensure_ascii=False))

    _orig_sm = _ss.structural_match
    _ss.structural_match = (lambda eng, binp, lang, pat, path, to:
                            'eval "$user"' in _readtext(path))
    try:
        fb1, st1 = [], {}
        c1 = sfile(p_real, "real.sh", rs, has_eng, True, fb1, st1)
        fb2, st2 = [], {}
        c2 = sfile(p_fake, "fake.sh", rs, has_eng, True, fb2, st2)
        check("结构确认 → 保留命中且标 engine",
              len(c1) == 1 and c1[0]["engine"] == "ast-grep")
        check("结构否定 → 注释/字符串命中被过滤",
              len(c2) == 0 and st2.get("structural_filtered", 0) == 1,
              f"filtered={st2.get('structural_filtered')}")
    finally:
        _ss.structural_match = _orig_sm

    _ss.structural_match = lambda *a, **k: None
    try:
        fb3, st3 = [], {}
        e = sfile(p_real, "real.sh", rs, has_eng, True, fb3, st3)
        check("引擎报错 → 回退正则并记录 engine-error",
              len(e) == 1 and any(x["reason"] == "engine-error" for x in fb3))
    finally:
        _ss.structural_match = _orig_sm

    check("ast-grep rc=1（无命中）→ False，不得当引擎错误",
          _ss.astgrep_exit_result(1, "") is False)
    check("ast-grep rc=0 有输出 → True",
          _ss.astgrep_exit_result(0, '{"x":1}') is True)
    check("ast-grep rc=2 执行错误 → None",
          _ss.astgrep_exit_result(2, "") is None)

    # ── 13. 扫描完整性 + 门禁严格性（改进计划 §3 / §4 / §6 的回归）──────────
    print("\n[13/40] 扫描完整性与门禁严格性")

    sz = os.path.join(base, "scanint")
    os.makedirs(sz, exist_ok=True)
    with open(os.path.join(sz, "big.bin"), "wb") as fh:
        fh.write(b"\x00" * (9 * 1024 * 1024 + 512 * 1024))   # 8 MiB 之后
        fh.write(b"\x00system\x00strcpy\x00")
        fh.write(b"\x00" * 1024)
    with open(os.path.join(sz, "cross.bin"), "wb") as fh:
        fh.write(b"\x00" * (4 * 1024 * 1024 - 3))            # 起点距 4 MiB 边界 3 字节
        fh.write(b"strcpy\x00")
        fh.write(b"\x00" * 4096)

    sj = os.path.join(sz, "out.json")
    run([os.path.join(HERE, "sink_scan.py"), sz, "--json", sj])
    sd = json.load(open(sj, encoding="utf-8"))
    files = {f["file"] for f in sd["findings"]}
    check("sink_scan：8 MiB 之后的危险串仍被扫到", "big.bin" in files, sorted(files))
    check("sink_scan：跨块边界的字符串不漏检", "cross.bin" in files)
    check("sink_scan：完整扫描时 complete=true",
          sd["scan_integrity"]["complete"] is True,
          json.dumps(sd["scan_integrity"]["skip_reason_counts"], ensure_ascii=False))

    sj2 = os.path.join(sz, "out2.json")
    run([os.path.join(HERE, "sink_scan.py"), sz, "--max-file-mb", "1",
         "--json", sj2])
    si = json.load(open(sj2, encoding="utf-8"))["scan_integrity"]
    check("sink_scan：超大文件跳过记入 too-large",
          si["skip_reason_counts"].get("too-large") == 2,
          json.dumps(si["skip_reason_counts"], ensure_ascii=False))
    check("sink_scan：不完整扫描不声称 complete", si["complete"] is False)

    # ── 13.2 候选处置：结构化 vs 文本 ────────────────────────────────────────
    gd = os.path.join(base, "gatev2")
    os.makedirs(gd, exist_ok=True)

    def _gw(name: str, text: str) -> str:
        p = os.path.join(gd, name)
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        return p

    gplan = _gw("plan.md", "# 计划\n\n### A\n\n| 状态 | 文件 | Tier |\n|---|---|---|\n"
                           "| [ ] | `usr/sbin/httpd` | T1 |\n"
                           "| [ ] | `etc/init.d/rcS` | T1 |\n")
    gver = _gw("verified.md", "# 结论\n\n## F-001 · x\n\n- 文件: `usr/sbin/httpd`\n\n"
                             "## NOT_FOUND · y\n\n- 文件: `etc/init.d/rcS`\n"
                             "- 已审计配置解析路径，无外部输入入口\n")
    gbase = ["--plan", gplan, "--verified", gver]
    gsha = hashlib.sha256(open(img, "rb").read()).hexdigest()
    gmanifest = _gw("manifest.json", json.dumps({
        "schema": "firmware-manifest/1.0", "id": "FW-SELFTEST-G13",
        "vendor": "Demo", "product": "Router", "version": "1.0.0",
        "arch": "mips",
        "image": {"path": os.path.relpath(img, gd), "sha256": gsha,
                  "size": os.path.getsize(img)},
    }, ensure_ascii=False, indent=2))
    gaudit = _gw("audit-task.json", json.dumps({
        "schema": "audit-task/1.0", "task_id": "AT-SELFTEST-G13",
        "manifest_id": "FW-SELFTEST-G13", "profile": "strict",
        "created_at": "2026-01-01T00:00:00Z",
        "scope": {"t1_count": 2, "t2_count": 0, "skip_count": 0,
                  "ealb_total": 1200},
        "agents": 1,
    }, ensure_ascii=False, indent=2))
    gstrict = ["--manifest", gmanifest, "--audit-task", gaudit]

    ok_cand = _gw("ok.jsonl", json.dumps(
        {"id": "C-001", "status": "confirmed", "evidence": ["0x2a30"]}) + "\n")
    dup_cand = _gw("dup.jsonl", json.dumps(
        {"id": "C-001", "status": "confirmed", "evidence": ["x"]}) + "\n"
        + json.dumps({"id": "C-001", "status": "not_applicable"}) + "\n")
    bad_cand = _gw("bad.jsonl", json.dumps(
        {"id": "C-009", "status": "looks-fine"}) + "\n")
    noev_cand = _gw("noev.jsonl", json.dumps(
        {"id": "C-010", "status": "confirmed"}) + "\n")
    empty_cand = _gw("empty.jsonl", "")

    check("候选：结构化合法 → 通过",
          run([os.path.join(HERE, "coverage_gate.py")] + gbase
              + ["--candidates", ok_cand]).returncode == 0)
    check("候选：重复 ID → 拒绝",
          run([os.path.join(HERE, "coverage_gate.py")] + gbase
              + ["--candidates", dup_cand]).returncode != 0)
    check("候选：未知状态 → 拒绝",
          run([os.path.join(HERE, "coverage_gate.py")] + gbase
              + ["--candidates", bad_cand]).returncode != 0)
    check("候选：confirmed 无证据 → 拒绝",
          run([os.path.join(HERE, "coverage_gate.py")] + gbase
              + ["--candidates", noev_cand]).returncode != 0)
    check("候选：空清单 → 拒绝",
          run([os.path.join(HERE, "coverage_gate.py")] + gbase
              + ["--candidates", empty_cand]).returncode != 0)
    check("候选：空清单 + 显式 --allow-empty-candidates → 通过",
          run([os.path.join(HERE, "coverage_gate.py")] + gbase
              + ["--candidates", empty_cand,
                 "--allow-empty-candidates"]).returncode == 0)
    check("候选：文件不存在 → 拒绝（不按零候选放过）",
          run([os.path.join(HERE, "coverage_gate.py")] + gbase
              + ["--candidates", os.path.join(gd, "nope.jsonl")]).returncode != 0)

    # ── 13.3 profile：未执行的检查必须可见 ───────────────────────────────────
    gmd = os.path.join(gd, "40.md")
    r = run([os.path.join(HERE, "coverage_gate.py")] + gbase + ["--out", gmd])
    txt = open(gmd, encoding="utf-8").read()
    check("standard：未给 --candidates 时 exit 0 但标 SKIPPED",
          r.returncode == 0 and "SKIPPED" in txt)
    check("standard：结论明确提示仍有检查未执行",
          "未执行" in txt or "SKIPPED" in txt)
    check("strict：必需检查未执行 → 失败",
          run([os.path.join(HERE, "coverage_gate.py")] + gbase
              + ["--profile", "strict"]).returncode != 0)
    check("standard：--require-manifest 缺 manifest → 失败",
          run([os.path.join(HERE, "coverage_gate.py")] + gbase
              + ["--require-manifest"]).returncode != 0)
    check("standard：--require-manifest 且 manifest 合法 → 通过",
          run([os.path.join(HERE, "coverage_gate.py")] + gbase
              + ["--require-manifest", "--manifest", gmanifest]).returncode == 0)

    cfg13m = os.path.join(gd, "gc13-strict-missing.json")
    r = run([os.path.join(HERE, "coverage_gate.py")] + gbase
            + ["--profile", "strict", "--gate-config", cfg13m])
    g13m = json.load(open(cfg13m, encoding="utf-8")) if os.path.isfile(cfg13m) else {}
    rows13m = g13m.get("checks") or []
    mrow13m = next((x for x in rows13m
                    if x.get("name") == "固件清单契约（FirmwareManifest）"), {})
    arow13m = next((x for x in rows13m
                    if x.get("name") == "审计任务契约（AuditTask）"), {})
    check("strict：省略 manifest/audit-task → 两项均记为必需且未执行",
          r.returncode != 0
          and mrow13m.get("status") == "SKIPPED"
          and mrow13m.get("required") is True
          and arow13m.get("status") == "SKIPPED"
          and arow13m.get("required") is True,
          f"M={mrow13m.get('status')}/{mrow13m.get('required')} "
          f"A={arow13m.get('status')}/{arow13m.get('required')}")
    not_exec13 = [b.get("detail", "") for b in (g13m.get("blocked") or [])
                  if b.get("code") == "CHECK_NOT_EXECUTED"]
    check("strict：缺 manifest/audit-task 写入 CHECK_NOT_EXECUTED",
          any("固件清单契约" in d for d in not_exec13)
          and any("审计任务契约" in d for d in not_exec13),
          json.dumps(not_exec13, ensure_ascii=False))

    cfg13v = os.path.join(gd, "gc13-strict-valid.json")
    r = run([os.path.join(HERE, "coverage_gate.py")] + gbase + gstrict
            + ["--profile", "strict", "--gate-config", cfg13v,
               "--out", os.path.join(gd, "40-strict-valid.md")])
    g13v = json.load(open(cfg13v, encoding="utf-8")) if os.path.isfile(cfg13v) else {}
    rows13v = g13v.get("checks") or []
    mrow13v = next((x for x in rows13v
                    if x.get("name") == "固件清单契约（FirmwareManifest）"), {})
    arow13v = next((x for x in rows13v
                    if x.get("name") == "审计任务契约（AuditTask）"), {})
    not_exec13v = [b.get("detail", "") for b in (g13v.get("blocked") or [])
                   if b.get("code") == "CHECK_NOT_EXECUTED"]
    check("strict：合法 manifest/audit-task 执行通过且不再阻断",
          mrow13v.get("status") == "PASS"
          and arow13v.get("status") == "PASS"
          and not any("固件清单契约" in d or "审计任务契约" in d
                      for d in not_exec13v),
          f"M={mrow13v.get('status')} A={arow13v.get('status')} rc={r.returncode}")
    flags13 = g13v.get("flags") or {}
    inputs13 = g13v.get("inputs") or {}
    check("gate-config：strict 记录 manifest/audit-task 强制值与输入哈希",
          flags13.get("require_manifest") is True
          and flags13.get("require_audit_task") is True
          and bool((inputs13.get("manifest") or {}).get("sha256"))
          and bool((inputs13.get("audit_task") or {}).get("sha256")))

    # ── 13.4 报告缺「漏洞详情」区块不得空集通过 ──────────────────────────────
    nos = _gw("report-nosection.md", "# 报告\n\n## 1. 摘要\n\n无。\n")
    check("报告缺「漏洞详情」区块 → 拒绝",
          run([os.path.join(HERE, "coverage_gate.py")] + gbase
              + ["--report", nos]).returncode != 0)

    # ── 13.5 gate-config.json 记录执行清单 ──────────────────────────────────
    cfg = os.path.join(gd, "gate-config.json")
    run([os.path.join(HERE, "coverage_gate.py")] + gbase
        + ["--candidates", ok_cand, "--out", gmd, "--gate-config", cfg])
    gc = json.load(open(cfg, encoding="utf-8")) if os.path.isfile(cfg) else {}
    check("gate-config.json 生成并含档位与检查清单",
          gc.get("profile") == "standard" and len(gc.get("checks") or []) >= 10,
          f"{len(gc.get('checks') or [])} 项")
    check("gate-config.json 记录输入哈希",
          bool((gc.get("inputs") or {}).get("plan", {}).get("sha256")))
    check("gate-config.json 区分 executed 与 total",
          (gc.get("summary") or {}).get("executed", -1)
          < (gc.get("summary") or {}).get("total", -1))

    # ── 14. 文档 ↔ CLI 一致性：文档里的命令必须真能跑 ────────────────────────
    print(f"\n[14/{NGROUPS}] 文档 ↔ CLI 一致性（命令里出现的开关必须真实存在）")
    cmds = doc_commands()
    root = os.path.dirname(HERE)

    missing_script = sorted({s for _, s, _ in cmds
                             if not os.path.isfile(os.path.join(HERE, s))})
    check("文档引用的 scripts/*.py 全部存在", not missing_script,
          f"{len(cmds)} 条命令" if not missing_script else str(missing_script))

    flag_cache: dict = {}
    bad_flags = []
    for doc, script, line in cmds:
        if script not in flag_cache:
            flag_cache[script] = cli_flags(os.path.join(HERE, script))
        # 单独一个 -- 之后是透传给被编排脚本的参数（如 phase5_gate.py -- ...），
        # 不按编排器自己的 --help 校验。
        toks = line.split()
        if "--" in toks:
            toks = toks[:toks.index("--")]
        unknown = set(CLI_FLAG_RE.findall(" ".join(toks))) - flag_cache[script]
        if unknown:
            bad_flags.append(f"{doc}:{script} {sorted(unknown)}")
    check("文档里的 --flag 均存在于对应脚本 CLI", not bad_flags,
          "" if not bad_flags else "; ".join(bad_flags[:3]))

    SHELL_TOKENS = {"&&", "||", "|", ";", "\\", ">", "<", ">>"}
    misused = []
    for doc, script, line in cmds:
        script_path = os.path.join(HERE, script)
        bl = bool_flags(script_path)
        toks = line.split()
        for i, t in enumerate(toks):
            if t in bl and i + 1 < len(toks):
                nxt = toks[i + 1]
                if not nxt.startswith("-") and nxt not in SHELL_TOKENS:
                    misused.append(f"{doc}: {t} {nxt}")
    check("布尔开关未被当成带值参数（如 --tier <path>）", not misused,
          "" if not misused else "; ".join(misused[:3]))

    # 入口文档按任务拆分后，命令细节可以放在被路由的 Reference 里；
    # 这里检查「入口 + 关键 Reference」合起来仍保留必需示例，防止拆分时丢命令。
    doc_corpus = ""
    for name in ("README.md", "SKILL.md", "references/coverage-gate.md",
                 "references/phase-workflow.md", "references/firmware-ingestion.md"):
        p = os.path.join(root, name)
        if os.path.isfile(p):
            doc_corpus += open(p, encoding="utf-8").read() + "\n"
    check("入口文档或路由 Reference：Phase 5 门禁示例用 --profile strict",
          "--profile strict" in doc_corpus)
    check("入口文档或路由 Reference：分层示例同时给出 --rootfs / --tier / --plan",
          all(k in doc_corpus for k in ("--rootfs", "--tier", "--plan")))

    p5_required = ("--report", "--plan", "--verified", "--candidates",
                   "--review-list", "--layer1", "--entrypoints",
                   "--manifest", "--audit-task")
    p5_missing = []
    for doc, script, line in cmds:
        if script != "phase5_gate.py":
            continue
        toks = line.split()
        missing = [f for f in p5_required if f not in toks]
        if missing:
            p5_missing.append(f"{doc}: {sorted(missing)}")
    check("Phase 5 文档命令包含 strict 必需输入", not p5_missing,
          "" if not p5_missing else "; ".join(p5_missing[:3]))

    cg_strict_missing = []
    for doc, script, line in cmds:
        if script != "coverage_gate.py" or "--profile strict" not in line:
            continue
        toks = line.split()
        missing = [f for f in ("--manifest", "--audit-task") if f not in toks]
        if missing:
            cg_strict_missing.append(f"{doc}: {sorted(missing)}")
    check("Coverage Gate strict 文档命令包含 --manifest 与 --audit-task",
          not cg_strict_missing,
          "" if not cg_strict_missing else "; ".join(cg_strict_missing[:3]))

    skill_doc = open(os.path.join(root, "SKILL.md"), encoding="utf-8").read()
    phase_doc = open(os.path.join(root, "references", "phase-workflow.md"),
                     encoding="utf-8").read()
    phase_headings = [
        "## Phase 0 · 定界与度量", "## Phase 1 · 侦察与解包",
        "## Phase 2 · 分层与预算", "## Phase 2.5 · 覆盖矩阵复核",
        "## Phase 3 · 静态审计", "## Phase 4 · 动态验证",
        "## Phase 5 · 门禁、沉淀与报告",
    ]
    check("阶段细节只在 phase-workflow.md 维护，SKILL.md 仅链接",
          all(h in phase_doc for h in phase_headings)
          and "### Phase " not in skill_doc
          and "[references/phase-workflow.md](references/phase-workflow.md)"
          in skill_doc)
    check("停止条件只在 SKILL.md 维护，phase-workflow.md 仅链接",
          "## 10. 失败与停止条件" in skill_doc
          and "出现以下情况必须停止并报告" in skill_doc
          and "出现以下任一情况必须停止并报告" not in phase_doc
          and "[SKILL.md](../SKILL.md) §10" in phase_doc)

    stale_name = []
    for rel in ["README.md", "SKILL.md"] + [
            os.path.join("references", f)
            for f in sorted(os.listdir(os.path.join(root, "references")))
            if f.endswith(".md")]:
        p = os.path.join(root, rel)
        if os.path.isfile(p) and re.search(r"\b20-candidates\.jsonl\b",
                                           open(p, encoding="utf-8").read()):
            stale_name.append(rel)
    check("文档不再使用旧产物名 20-candidates.jsonl", not stale_name,
          "" if not stale_name else ", ".join(stale_name[:3]))

    n_hdr = len(re.findall(r'print\(\s*f?"\\n\[', open(__file__, encoding="utf-8").read()))
    check("组数常量与表头数量一致", n_hdr == NGROUPS, f"表头 {n_hdr} / 常量 {NGROUPS}")

    # ── 15. 高阶污点图：写面/读面必须分属不同 action ──────────────────────────
    print("\n[15/40] taint_graph.py — 跨请求污点图（BDG/ADG）与 G7 门禁")
    tg = os.path.join(base, "tg")
    os.makedirs(tg, exist_ok=True)
    TG = os.path.join(HERE, "taint_graph.py")

    def _facts(name: str, actions: list, target: str = "demo") -> str:
        p = os.path.join(tg, name)
        with open(p, "w", encoding="utf-8") as fh:
            json.dump({"schema": "taint-facts/1.0", "target": target,
                       "store_type": "nvram_0", "actions": actions}, fh,
                      ensure_ascii=False)
        return p

    # 夹具取自 DIR878 实测（vuln_result.txt 原文），地址与 action 名均非编造：
    #   'lan0_management_link': other_get {prog.cgi: {SetRouterLanSettings: {restart_lan:
    #        {('rc','430d1c'): {command_exec: ['4312cc']}}}, ...}}  set {prog.cgi: {SetNetworkSettings: {'43b57c': None}}}
    W1 = {"key": "lan0_management_link", "func": "nvram_safe_set", "addr": "0x43b57c",
          "evidence": "prog.cgi:0x43b57c nvram_safe_set(\"lan0_management_link\", v)"}

    def _read(key: str, addr: str, sink_addr: str, via: str, sink: str = "system",
              binary: str = "rc", **extra) -> dict:
        d = {"key": key, "func": "nvram_safe_get", "addr": addr, "binary": binary,
             "evidence": f"{binary}:{addr} nvram_safe_get({key})",
             "via_control": {"func": "notify_rc", "value": via} if via else None,
             "sink": {"name": sink, "addr": sink_addr}}
        d.update(extra)
        return d

    hops = _facts("facts-ho.json", [
        {"id": "SetNetworkSettings", "binary": "prog.cgi", "writes": [dict(W1)],
         "ipc_control": [{"func": "notify_rc", "value": "start_vlanwanall",
                          "target_action": "SetVLANSettings", "target_binary": "prog.cgi",
                          "evidence": "prog.cgi:0x430f00 notify_rc(...)"}]},
        {"id": "SetRouterLanSettings", "binary": "prog.cgi",
         "reads": [_read("lan0_management_link", "0x430d1c", "0x4312cc", "restart_lan")]},
        {"id": "SetVLANSettings", "binary": "prog.cgi",
         "reads": [_read("lan0_management_link", "0x430d1c", "0x4312cc", "start_vlanwanall")]},
    ])
    g_ho = os.path.join(tg, "graph-ho.json")
    r = run([TG, "build", "--facts", hops, "--out", g_ho, "--strict"])
    g = json.load(open(g_ho, encoding="utf-8"))
    check("BDG 构图：写请求 ≠ 触发读的请求 → 2 条高阶链",
          r.returncode == 0 and g["summary"]["high_order_chains"] == 2
          and g["summary"]["first_order_chains"] == 0,
          f"rc={r.returncode} high={g['summary']['high_order_chains']}")
    check("读点落在别的进程（rc）且带 via_control → 链成立",
          all(c["read"]["binary"] == "rc" and c["read"]["via_control"]["value"]
              for c in g["chains"]))
    check("ADG 边（notify_rc → 目标 action）入图",
          len(g.get("adg") or []) == 1
          and g["adg"][0]["to"]["action"] == "SetVLANSettings")

    # 实测校正：SysLogRemote_IPAddress 是**一阶**——写与触发都是 SetSysLogSettings，
    # 读点却在 rc（other_get 只说「读在别的二进制」，不等于高阶）
    syslog = _facts("facts-syslog.json", [
        {"id": "SetSysLogSettings", "binary": "prog.cgi",
         "writes": [{"key": "SysLogRemote_IPAddress", "func": "nvram_safe_set",
                     "addr": "0x436450", "evidence": "prog.cgi:0x436450 nvram_safe_set(...)"}],
         "reads": [_read("SysLogRemote_IPAddress", "0x451f00", "0x451fc8",
                         "restart_SystemLog")]}])
    g_syslog = os.path.join(tg, "graph-syslog.json")
    r = run([TG, "build", "--facts", syslog, "--out", g_syslog])
    gs = json.load(open(g_syslog, encoding="utf-8"))
    check("写与触发同一请求（即使读点在 rc）→ 判一阶",
          r.returncode == 0 and gs["summary"]["high_order_chains"] == 0
          and gs["summary"]["first_order_chains"] == 1,
          f"high={gs['summary']['high_order_chains']} first={gs['summary']['first_order_chains']}")

    # C5：跨进程读必须给 via_control，否则「请求 2 能到达读点」只是假设
    novia = json.load(open(hops, encoding="utf-8"))
    novia["actions"][1]["reads"][0].pop("via_control")
    novia_p = os.path.join(tg, "facts-novia.json")
    json.dump(novia, open(novia_p, "w", encoding="utf-8"), ensure_ascii=False)
    g_novia = os.path.join(tg, "graph-novia.json")
    r = run([TG, "build", "--facts", novia_p, "--out", g_novia, "--strict"])
    check("跨进程读缺 via_control → 判失败（请求未证明能到达）",
          r.returncode == 1, f"rc={r.returncode}")

    same = _facts("facts-first.json", [
        {"id": "SetSame", "binary": "prog.cgi", "writes": [dict(W1)],
         "reads": [_read("lan0_management_link", "0x43c000", "0x43c100", "",
                         binary="prog.cgi")]}])
    g_first = os.path.join(tg, "graph-first.json")
    run([TG, "build", "--facts", same, "--out", g_first])
    gf = json.load(open(g_first, encoding="utf-8"))
    check("同一 action 内读写 → 判为一阶而非高阶",
          gf["summary"]["high_order_chains"] == 0
          and gf["summary"]["first_order_chains"] == 1)

    noev = json.load(open(hops, encoding="utf-8"))
    del noev["actions"][0]["writes"][0]["evidence"]
    noev_p = os.path.join(tg, "facts-noev.json")
    json.dump(noev, open(noev_p, "w", encoding="utf-8"), ensure_ascii=False)
    g_noev = os.path.join(tg, "graph-noev.json")
    r = run([TG, "build", "--facts", noev_p, "--out", g_noev, "--strict"])
    check("缺 evidence 的链 → 判失败", r.returncode == 1, f"rc={r.returncode}")

    unre = _facts("facts-unre.json", [
        {"id": "SetX", "binary": "prog.cgi",
         "writes": [{"func": "nvram_safe_set", "addr": "0x10", "evidence": "e"}]}])
    g_unre = os.path.join(tg, "graph-unre.json")
    r = run([TG, "build", "--facts", unre, "--out", g_unre, "--strict"])
    gu = json.load(open(g_unre, encoding="utf-8"))
    check("键未恢复 → defect 且判失败",
          r.returncode == 1
          and any(d["kind"] == "key-unrecovered" for d in gu["defects"]))

    # OD-ICP 轻量版：四条常量恢复规则
    dec = os.path.join(tg, "decomp")
    os.makedirs(dec, exist_ok=True)
    with open(os.path.join(dec, "prog_cgi.c"), "w", encoding="utf-8") as fh:
        fh.write(
            'int SetA(int a1, char *a2)\n{\n'
            '  nvram_safe_set("lit_key", a2);\n'
            '  return 0;\n}\n\n'
            'int SetB(int a1, char *a2)\n{\n'
            '  char *k = "local_key";\n'
            '  char buf[64];\n'
            '  char *v = nvram_safe_get(k);\n'
            '  system(v);\n'
            '  snprintf(buf, 64, "%s_%s", "lan0", "link");\n'
            '  nvram_safe_set(buf, a2);\n'
            '  nvram_safe_set(v9, a2);\n'
            '  return 0;\n}\n')
    f_rec = os.path.join(tg, "facts-rec.json")
    r = run([TG, "recover", "--src", dec, "--out", f_rec, "--target", "demo"])
    fr = json.load(open(f_rec, encoding="utf-8"))
    wl = [w.get("key") for a in fr["actions"] for w in a["writes"]]
    rl = [x.get("key") for a in fr["actions"] for x in a["reads"]]
    check("常量恢复：字面量 + 局部常量 + 缓冲区填充",
          r.returncode == 0 and "lit_key" in wl and "lan0_link" in wl
          and "local_key" in rl, f"W={wl} R={rl}")
    check("常量恢复：拼不出来的记为 unknown（不猜）",
          any(u["func"] == "nvram_safe_set" for u in fr["unrecovered"]))
    check("常量恢复：不再把 process_call 当存储键",
          all(w["func"] != "system" for a in fr["actions"] for w in a["writes"]))
    check("常量恢复：read 的候选 sink 只作提示不入链",
          any(x.get("sink_candidates") for a in fr["actions"] for x in a["reads"])
          and all("sink" not in x for a in fr["actions"] for x in a["reads"]))

    # G7 端到端：好图通过 / 声称高阶却只有一阶 → 失败 / strict 缺图 → 失败
    rep_ho = os.path.join(tg, "report-ho.md")
    with open(rep_ho, "w", encoding="utf-8") as fh:
        fh.write("## 4. 漏洞详情\n\n### F-001 · 高阶命令注入\n\n"
                 "- **类型**：命令注入\n- **位置**：`prog.cgi:0x4312cc`\n"
                 "- **优先级**：P1\n- **置信度**：CONFIRMED\n"
                 "- **CVSS 3.1**：9.8\n"
                 "- **Source**：nvram `lan0_management_link`（写入面 SetNetworkSettings）\n"
                 "- **Sink**：system() @0x4312cc\n- **完整调用链**：写 → 读 → sink\n"
                 "- **证据**：taint-graph H-001\n")
    out_g7 = os.path.join(tg, "40-g7.md")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tiering,
             "--taint-graph", g_ho, "--report", rep_ho, "--out", out_g7])
    check("G7：跨 action 图 → 通过", r.returncode == 0, r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tiering,
             "--taint-graph", g_first, "--report", rep_ho,
             "--out", os.path.join(tg, "40-g7b.md")])
    check("G7：报告声称高阶但只有一阶链 → 失败", r.returncode == 1,
          f"rc={r.returncode}")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tiering,
             "--taint-graph", g_noev, "--report", rep_ho,
             "--out", os.path.join(tg, "40-g7c.md")])
    check("G7：缺 evidence → 失败", r.returncode == 1, f"rc={r.returncode}")

    cfg_g7 = os.path.join(tg, "gate-config.json")
    r = run([os.path.join(HERE, "coverage_gate.py"), "--plan", plan,
             "--verified", vfull, "--tiering", tiering,
             "--report", rep_ho, "--profile", "strict",
             "--manifest", gmanifest, "--audit-task", gaudit,
             "--gate-config", cfg_g7,
             "--out", os.path.join(tg, "40-g7d.md")])
    rows = json.load(open(cfg_g7, encoding="utf-8"))["checks"] \
        if os.path.isfile(cfg_g7) else []
    row = next((x for x in rows if x["name"].startswith("跨请求污点图")), {})
    check("strict：声称高阶但未给图 → G7 记为必需且未执行",
          row.get("status") == "SKIPPED" and row.get("required") is True
          and r.returncode != 0, f"{row.get('status')}/{row.get('required')}")

    # ── 16. 候选输入契约：解析失败必须可见，strict 只吃版本化输入 ─────────────
    print("\n[16/40] 候选输入契约：解析失败可见 / strict 只接受版本化输入")
    cd16 = os.path.join(base, "cand")
    os.makedirs(cd16, exist_ok=True)

    def _cf(name: str, text: str) -> str:
        pth = os.path.join(cd16, name)
        with open(pth, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        return pth

    def _cf_gate(name: str, extra: list) -> tuple:
        cfg = os.path.join(cd16, name)
        rr = run([os.path.join(HERE, "coverage_gate.py")] + extra
                 + ["--gate-config", cfg])
        doc = json.load(open(cfg, encoding="utf-8")) if os.path.isfile(cfg) else {}
        return rr, doc

    cver = _cf("verif.md", open(gver, encoding="utf-8").read() + "\n- C-999 已处置\n")
    env_ok = _cf("env.json", json.dumps({"schema": "candidates/1.0", "candidates": [
        {"id": "C-001", "status": "confirmed", "evidence": ["0x2a30"]}]}) + "\n")
    bad_line = _cf("badline.jsonl", json.dumps(
        {"id": "C-001", "status": "confirmed", "evidence": ["x"]}) + "\n{oops: 1}\n")
    plain = _cf("plain.txt", "C-999 已处置\n")
    empty_env = _cf("empty-env.json", json.dumps(
        {"schema": "candidates/1.0", "candidates": []}) + "\n")
    rep40 = os.path.join(cd16, "40.md")

    rr, g16 = _cf_gate("gc16.json", gbase + ["--candidates", bad_line, "--out", rep40])
    ci = (g16.get("candidate_input") or {})
    txt16 = open(rep40, encoding="utf-8").read() if os.path.isfile(rep40) else ""
    check("候选：非法 JSON 行 → 整体失败（不再静默跳过）",
          rr.returncode == 1, f"rc={rr.returncode}")
    check("候选：解析错误逐行记录（含行号）",
          ci.get("parse_complete") is False and ci.get("parse_errors") == 1,
          json.dumps(ci, ensure_ascii=False))
    check("候选：报告列出解析失败的行与原因",
          "候选文件解析失败" in txt16 and "| 2 |" in txt16
          and "Expecting" in txt16)
    check("候选：解析失败进入机器可读 blocked",
          any(b.get("code") == "CAND_PARSE_ERROR"
              for b in (g16.get("blocked") or [])))

    rr = run([os.path.join(HERE, "coverage_gate.py")] + gbase
             + ["--candidates", env_ok, "--out", rep40])
    check("候选：envelope（candidates/1.0）→ standard 通过", rr.returncode == 0,
          f"rc={rr.returncode}")

    rr, g16b = _cf_gate("gc16b.json", gbase + gstrict + [
        "--candidates", env_ok, "--profile", "strict", "--out", rep40])
    row = next((x for x in (g16b.get("checks") or [])
                if x["name"].startswith("候选处置率")), {})
    check("strict：envelope 候选记为 structured 且通过",
          row.get("status") == "PASS"
          and (g16b.get("candidate_input") or {}).get("mode") == "structured",
          json.dumps(row, ensure_ascii=False))

    rr, g16c = _cf_gate("gc16c.json", gbase + gstrict + [
        "--candidates", ok_cand, "--profile", "strict", "--out", rep40])
    check("strict：未声明 schema 的 JSONL → 阻断为未版本化输入",
          rr.returncode != 0 and any(
              b.get("code") == "CAND_INPUT_INVALID"
              for b in (g16c.get("blocked") or [])),
          json.dumps((g16c.get("candidate_input") or {}), ensure_ascii=False))

    rr = run([os.path.join(HERE, "coverage_gate.py")] + gbase
             + ["--candidates", plain, "--out", rep40])
    check("候选：纯文本未声明兼容模式 → 拒绝", rr.returncode == 1, f"rc={rr.returncode}")
    rr, g16d = _cf_gate("gc16d.json", ["--plan", gplan, "--verified", cver,
                                       "--candidates", plain,
                                       "--legacy-text-candidates", "--out", rep40])
    txt16d = open(rep40, encoding="utf-8").read() if os.path.isfile(rep40) else ""
    check("--legacy-text-candidates：兼容模式可用且在报告里披露",
          rr.returncode == 0
          and (g16d.get("candidate_input") or {}).get("mode") == "legacy-text"
          and "兼容模式" in txt16d,
          json.dumps((g16d.get("candidate_input") or {}), ensure_ascii=False))
    rr, g16e = _cf_gate("gc16e.json", gbase + gstrict + [
        "--candidates", plain, "--legacy-text-candidates", "--profile", "strict",
        "--out", rep40])
    check("strict：即使显式开启兼容模式也不放行",
          rr.returncode != 0, f"rc={rr.returncode}")

    rr, g16f = _cf_gate("gc16f.json", gbase + gstrict + [
        "--candidates", empty_env, "--allow-empty-candidates",
        "--profile", "strict", "--out", rep40])
    row = next((x for x in (g16f.get("checks") or [])
                if x["name"].startswith("候选处置率")), {})
    check("strict：合法空清单 + 显式 allow → 候选项通过（旧逻辑永远失败）",
          row.get("status") == "PASS", json.dumps(row, ensure_ascii=False))

    rr, g16g = _cf_gate("gc16g.json", gbase + [
        "--candidates", os.path.join(cd16, "gone.jsonl"),
        "--allow-empty-candidates", "--out", rep40])
    check("候选：文件缺失即使 allow-empty 也失败",
          rr.returncode == 1
          and any(b.get("code") == "CAND_INPUT_INVALID"
                  for b in (g16g.get("blocked") or [])),
          f"rc={rr.returncode}")

    # ── 17. 扫描完整性 / 阶段状态 / 结构引擎：降级可见，且 strict 能阻断 ─────
    print("\n[17/40] 扫描完整性与阶段状态：降级可见、可阻断")
    sd17 = os.path.join(base, "scangate")
    os.makedirs(sd17, exist_ok=True)
    layer1_partial = os.path.join(sz, "out2.json")
    rep17 = os.path.join(sd17, "40.md")

    def _g17(name: str, extra: list) -> tuple:
        cfg = os.path.join(sd17, name)
        rr = run([os.path.join(HERE, "coverage_gate.py")] + gbase + extra
                 + ["--out", rep17, "--gate-config", cfg])
        doc = json.load(open(cfg, encoding="utf-8")) if os.path.isfile(cfg) else {}
        return rr, doc

    rr, g17 = _g17("gc17.json", ["--layer1", layer1_partial])
    sc = (g17.get("scan_integrity") or {})
    check("Layer 1 有截断/跳过 → 门禁失败（不当作没发现）",
          rr.returncode == 1 and sc.get("verdict") == "partial",
          json.dumps(sc, ensure_ascii=False))
    check("扫描缺口写入机器可读 blocked",
          any(b.get("code") == "LAYER1_SCAN_GAP"
              for b in (g17.get("blocked") or [])))
    check("报告披露扫描完整性缺口",
          os.path.isfile(rep17)
          and "扫描完整性与阶段状态" in open(rep17, encoding="utf-8").read())

    wv = os.path.join(sd17, "waiver.json")
    with open(wv, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"schema": "scan-waiver/1.0", "files": [
            {"path": "big.bin", "reason": "too-large", "approved_by": "selftest"},
            {"path": "cross.bin", "reason": "too-large",
             "approved_by": "selftest"}]}, fh, ensure_ascii=False, indent=2)
    rr, g17b = _g17("gc17b.json", ["--layer1", layer1_partial, "--scan-waiver", wv])
    check("显式豁免全部缺口 → 通过，但结论是 scoped 而非 complete",
          rr.returncode == 0
          and (g17b.get("scan_integrity") or {}).get("verdict") == "scoped"
          and (g17b.get("scan_integrity") or {}).get("waived", 0) >= 1,
          json.dumps((g17b.get("scan_integrity") or {}), ensure_ascii=False))

    st_bad = os.path.join(sd17, "stages-partial.json")
    with open(st_bad, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"schema": "audit-stages/1.0", "stages": [
            {"name": "layer2-auth", "status": "partial",
             "fallback_reason": "未完成认证矩阵"}]}, fh, ensure_ascii=False)
    rr, g17c = _g17("gc17c.json", ["--stages", st_bad])
    check("必需阶段 partial → 阻断（STAGE_NOT_SUCCESS）",
          rr.returncode == 1 and any(
              b.get("code") == "STAGE_NOT_SUCCESS"
              for b in (g17c.get("blocked") or [])),
          f"rc={rr.returncode}")

    st_ok = os.path.join(sd17, "stages-ok.json")
    with open(st_ok, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"schema": "audit-stages/1.0", "stages": [
            {"name": "layer2-auth", "status": "success"}]}, fh, ensure_ascii=False)
    rr = run([os.path.join(HERE, "coverage_gate.py")] + gbase
             + ["--stages", st_ok, "--out", rep17])
    check("必需阶段全部 success → 通过", rr.returncode == 0, f"rc={rr.returncode}")

    l1_eng = os.path.join(sd17, "layer1-engine-failed.json")
    with open(layer1_partial, encoding="utf-8") as fh:
        l1d = json.load(fh)
    l1d["engine_status"] = {"structural_enabled": True, "verdict": "failed",
                            "engines": {"ast-grep": True}, "rules_with_structural": 3,
                            "structural_confirmed": 1, "regex_fallback": 2,
                            "fallbacks": [{"file": "usr/sbin/httpd",
                                           "reason": "engine-error"}]}
    with open(l1_eng, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(l1d, fh, ensure_ascii=False)
    rr, g17d = _g17("gc17d.json", ["--layer1", l1_eng])
    rows17 = {x["name"]: x for x in (g17d.get("checks") or [])}
    eng = rows17.get("结构引擎完整性") or {}
    check("结构引擎报错 → 即使未加参数也判失败（不当作成功确认）",
          eng.get("status") == "FAIL" and rr.returncode == 1,
          f"{eng.get('status')} rc={rr.returncode}")

    l1_pt = os.path.join(sd17, "layer1-engine-partial.json")
    l1d["engine_status"] = {"structural_enabled": True, "verdict": "partial",
                            "engines": {"semgrep": True}, "rules_with_structural": 3,
                            "structural_confirmed": 2, "regex_fallback": 1,
                            "fallbacks": []}
    with open(l1_pt, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(l1d, fh, ensure_ascii=False)
    rr, g17d2 = _g17("gc17d2.json", ["--layer1", l1_pt])
    eng2 = next((x for x in (g17d2.get("checks") or [])
                 if x["name"] == "结构引擎完整性"), {})
    check("结构引擎部分降级、未要求严格 → 记为 WARN（不升级为阻断）",
          eng2.get("status") == "WARN",
          f"{eng2.get('status')} rc={rr.returncode}")
    check("gate-config 记录 warn 计数",
          (g17d2.get("summary") or {}).get("warn", 0) >= 1,
          json.dumps((g17d2.get("summary") or {}), ensure_ascii=False))
    rr, g17e = _g17("gc17e.json", ["--layer1", l1_pt, "--require-structural"])
    eng = next((x for x in (g17e.get("checks") or [])
                if x["name"] == "结构引擎完整性"), {})
    check("--require-structural：引擎降级 → 失败",
          rr.returncode == 1 and eng.get("status") == "FAIL",
          f"{eng.get('status')} rc={rr.returncode}")

    cfg17f = os.path.join(sd17, "gc17f.json")
    rr = run([os.path.join(HERE, "coverage_gate.py")] + gbase + gstrict
             + ["--profile", "strict", "--gate-config", cfg17f,
                "--out", rep17])
    g17f = json.load(open(cfg17f, encoding="utf-8")) if os.path.isfile(cfg17f) else {}
    row = next((x for x in (g17f.get("checks") or [])
                if x["name"].startswith("扫描完整性")), {})
    check("strict：未给 --layer1 → 扫描完整性记为必需且未执行",
          rr.returncode != 0 and row.get("status") == "SKIPPED"
          and row.get("required") is True,
          f"{row.get('status')}/{row.get('required')} rc={rr.returncode}")

    # ── 18. 结构化契约 / 固件清单 / EALB 校准 ────────────────────────────────
    print("\n[18/40] 契约校验（contracts.py）、FirmwareManifest、EALB 校准")
    cd18 = os.path.join(base, "contracts")
    os.makedirs(cd18, exist_ok=True)
    CONTRACTS = os.path.join(HERE, "contracts.py")

    rr = run([CONTRACTS, "--list"])
    check("contracts.py --list 列出受支持的 schema",
          rr.returncode == 0 and "firmware-manifest/1.0" in (rr.stdout or "")
          and "candidates/1.0" in (rr.stdout or ""))

    sha_img = hashlib.sha256(open(img, "rb").read()).hexdigest()
    man_ok = os.path.join(cd18, "manifest.json")
    with open(man_ok, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"schema": "firmware-manifest/1.0", "id": "FW-SELFTEST",
                   "vendor": "Demo", "product": "Router", "version": "1.0.0",
                   "arch": "mips",
                   "image": {"path": os.path.relpath(img, cd18),
                             "sha256": sha_img,
                             "size": os.path.getsize(img)}},
                  fh, ensure_ascii=False, indent=2)
    check("contracts.py：合法 FirmwareManifest 通过",
          run([CONTRACTS, "--kind", "firmware-manifest",
               "--file", man_ok]).returncode == 0)

    man_bad = os.path.join(cd18, "manifest-bad-fields.json")
    with open(man_bad, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"schema": "firmware-manifest/1.0", "id": "FW-SELFTEST",
                   "image": {"path": "x", "sha256": sha_img}},
                  fh, ensure_ascii=False)
    check("contracts.py：缺 vendor/product/arch → 报错",
          run([CONTRACTS, "--kind", "firmware-manifest",
               "--file", man_bad]).returncode == 1)

    man_hash = os.path.join(cd18, "manifest-bad-hash.json")
    with open(man_hash, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"schema": "firmware-manifest/1.0", "id": "FW-SELFTEST",
                   "vendor": "Demo", "product": "Router", "version": "1.0.0",
                   "arch": "mips",
                   "image": {"path": os.path.relpath(img, cd18),
                             "sha256": "0" * 64,
                             "size": os.path.getsize(img)}},
                  fh, ensure_ascii=False)
    cfg18 = os.path.join(cd18, "gc18.json")
    rr = run([os.path.join(HERE, "coverage_gate.py")] + gbase
             + ["--manifest", man_ok, "--out", os.path.join(cd18, "40.md"),
                "--gate-config", cfg18])
    g18 = json.load(open(cfg18, encoding="utf-8")) if os.path.isfile(cfg18) else {}
    mrow = next((x for x in (g18.get("checks") or [])
                 if x["name"].startswith("固件清单契约")), {})
    check("门禁：合法清单 → PASS 且核对镜像哈希",
          rr.returncode == 0 and mrow.get("status") == "PASS"
          and (g18.get("manifest") or {}).get("image_verified") is True,
          json.dumps(mrow, ensure_ascii=False))
    rr, g18b = _cf_gate("gc18b.json", gbase + ["--manifest", man_hash,
                                               "--out", os.path.join(cd18, "41.md")])
    check("门禁：镜像哈希不符 → 阻断（MANIFEST_HASH_MISMATCH）",
          rr.returncode == 1 and any(
              b.get("code") == "MANIFEST_HASH_MISMATCH"
              for b in (g18b.get("blocked") or [])),
          f"rc={rr.returncode}")

    task_ok = os.path.join(cd18, "audit-task.json")
    with open(task_ok, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"schema": "audit-task/1.0", "task_id": "AT-SELFTEST",
                   "manifest_id": "FW-SELFTEST", "profile": "strict",
                   "created_at": "2026-01-01T00:00:00Z",
                   "scope": {"t1_count": 3, "t2_count": 2, "skip_count": 0,
                             "ealb_total": 1200},
                   "agents": 2}, fh, ensure_ascii=False, indent=2)
    check("contracts.py：合法 AuditTask 通过",
          run([CONTRACTS, "--kind", "audit-task",
               "--file", task_ok]).returncode == 0)

    cfg18c = os.path.join(cd18, "gc18c.json")
    rr = run([os.path.join(HERE, "coverage_gate.py")] + gbase
             + ["--manifest", man_ok, "--audit-task", task_ok,
                "--gate-config", cfg18c,
                "--out", os.path.join(cd18, "42.md")])
    g18c = json.load(open(cfg18c, encoding="utf-8")) if os.path.isfile(cfg18c) else {}
    arow = next((x for x in (g18c.get("checks") or [])
                 if x["name"].startswith("审计任务契约")), {})
    check("门禁：合法 AuditTask → PASS 且与清单一致",
          rr.returncode == 0 and arow.get("status") == "PASS"
          and (g18c.get("audit_task") or {}).get("task_id") == "AT-SELFTEST",
          json.dumps(arow, ensure_ascii=False))

    task_bad = os.path.join(cd18, "audit-task-mismatch.json")
    with open(task_bad, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"schema": "audit-task/1.0", "task_id": "AT-SELFTEST",
                   "manifest_id": "FW-OTHER", "profile": "standard",
                   "created_at": "2026-01-01T00:00:00Z",
                   "scope": {"t1_count": 0, "t2_count": 0, "skip_count": 0,
                             "ealb_total": 0},
                   "agents": 1}, fh, ensure_ascii=False, indent=2)
    cfg18d = os.path.join(cd18, "gc18d.json")
    rr = run([os.path.join(HERE, "coverage_gate.py")] + gbase
             + ["--manifest", man_ok, "--audit-task", task_bad,
                "--gate-config", cfg18d,
                "--out", os.path.join(cd18, "43.md")])
    g18d = json.load(open(cfg18d, encoding="utf-8")) if os.path.isfile(cfg18d) else {}
    check("门禁：AuditTask.manifest_id 与 --manifest 不一致 → 阻断",
          rr.returncode == 1 and any(
              b.get("code") == "AUDIT_TASK_MISMATCH"
              for b in (g18d.get("blocked") or [])),
          f"rc={rr.returncode}")

    EALBC = os.path.join(HERE, "ealb_calib.py")
    ej = os.path.join(cd18, "ealb.json")
    rr = run([EALBC, "predict", "--ealb", "1200", "--json", ej])
    ed = json.load(open(ej, encoding="utf-8")) if os.path.isfile(ej) else {}
    check("EALB：给单点预算与模型状态（heuristic 必须显式）",
          rr.returncode == 0 and ed.get("status") == "heuristic"
          and ed.get("minutes", 0) > 0, json.dumps(ed, ensure_ascii=False))

    meas = os.path.join(os.path.dirname(HERE), "assets",
                        "ealb-measures-sample.jsonl")
    ej2 = os.path.join(cd18, "ealb-eval.json")
    rr = run([EALBC, "evaluate", "--records", meas, "--json", ej2])
    ee = json.load(open(ej2, encoding="utf-8")) if os.path.isfile(ej2) else {}
    check("EALB：实测评估给出 MAE/MAPE 并在样本不足时拒绝称 calibrated",
          rr.returncode == 0 and ee.get("status") == "heuristic"
          and ((ee.get("targets") or {}).get("minutes") or {}).get("mape") is not None,
          json.dumps((ee.get("targets") or {}).get("minutes") or {},
                     ensure_ascii=False))

    print("\n[19/40] sandbox_run.py — 不可信固件的隔离边界（fail-closed）")
    SANDBOX = os.path.join(HERE, "sandbox_run.py")
    sb_dir = os.path.join(base, "sandbox")
    os.makedirs(sb_dir, exist_ok=True)

    rr = run([SANDBOX, "--check"])
    try:
        chk = json.loads(rr.stdout or "{}")
    except ValueError:
        chk = {}
    check("sandbox --check 输出可解析 JSON，且 host_fallback 恒为 false",
          bool(chk) and chk.get("host_fallback") is False
          and chk.get("mode") in ("check", "sandbox", "fail-closed", "host-opt-in"),
          (rr.stderr or "")[-200:])

    sb_auto = os.path.join(sb_dir, "auto.json")
    rr = run([SANDBOX, "--firmware", root, "--cmd", "echo ok",
              "--json", sb_auto, "--timeout", "30"])
    try:
        d_auto = json.load(open(sb_auto, encoding="utf-8"))
    except (OSError, ValueError):
        d_auto = {}
    if chk.get("mode") == "fail-closed":
        check("sandbox：运行时不可用 → 退出 3 且拒绝执行（不回落宿主机）",
              rr.returncode == 3 and d_auto.get("mode") == "fail-closed"
              and d_auto.get("host_fallback") is False
              and d_auto.get("ok") is False,
              f"rc={rr.returncode}")
    else:
        check("sandbox：运行时可用时走隔离链路（成功或命令失败都不是 host 回退）",
              rr.returncode in (0, 1, 124)
              and d_auto.get("host_fallback") is False,
              f"rc={rr.returncode}")

    rr = run([SANDBOX, "--firmware", root, "--mode", "host"])
    check("sandbox：--mode host 缺显式授权 → 拒绝（退出 4）",
          rr.returncode == 4, f"rc={rr.returncode}")

    sb_host = os.path.join(sb_dir, "host.json")
    rr = run([SANDBOX, "--firmware", root, "--mode", "host",
              "--i-understand-host-risk", "--cmd", "echo ok",
              "--json", sb_host, "--timeout", "30"])
    try:
        d_host = json.load(open(sb_host, encoding="utf-8"))
    except (OSError, ValueError):
        d_host = {}
    fw_hash = ((d_host.get("mounts") or {}).get("firmware") or {}).get("sha256") or ""
    check("sandbox：显式授权后执行，JSON 标注 host-opt-in 且 host_fallback=false",
          rr.returncode == 0 and d_host.get("mode") == "host-opt-in"
          and d_host.get("host_fallback") is False,
          f"rc={rr.returncode}")
    check("sandbox：宿主机执行也记录固件指纹（64 位 sha256）",
          bool(re.fullmatch(r"[0-9a-f]{64}", fw_hash)), fw_hash[:16])

    check("contracts.py：sandbox-run JSON 通过契约校验",
          os.path.isfile(sb_host)
          and run([CONTRACTS, "--kind", "sandbox-run",
                   "--file", sb_host]).returncode == 0)

    rr = run([SANDBOX, "--firmware", root, "--out",
              os.path.join(root, "out"), "--mode", "host",
              "--i-understand-host-risk", "--cmd", "echo ok"])
    check("sandbox：--out 落在固件目录内 → 拒绝（挂载重叠）",
          rr.returncode == 4, f"rc={rr.returncode}")

    # ── 20. 基准评估：指标可复算、严格模式不吞未复核标签、回归可阻断 ──────────
    print("\n[20/40] bench_eval.py — 基准评估（precision/recall/回归阻断）")
    BENCH = os.path.join(HERE, "bench_eval.py")
    bench_manifest = os.path.join(os.path.dirname(HERE), "assets", "bench", "manifest.json")
    bd = os.path.join(base, "bench")
    os.makedirs(bd, exist_ok=True)

    check("bench：合成基准集清单存在", os.path.isfile(bench_manifest), bench_manifest)
    if not os.path.isfile(bench_manifest):
        check("bench：基准集清单缺失，无法评估", False)
    else:
        bench_findings = os.path.join(bd, "findings.json")
        with open(bench_findings, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({
                "schema": "layer1-sinks/1.3",
                "tool": "sink_scan",
                "findings": [{
                    "rule_id": "P0-C-001",
                    "priority": "P0",
                    "category": "cmd-exec",
                    "file": "samples/B-001/usr/sbin/httpd",
                    "location": "16",
                    "symbol": "system",
                    "match": "system(cmd);",
                }],
            }, fh, ensure_ascii=False, indent=2)

        b1 = os.path.join(bd, "bench-result.json")
        rr = run([BENCH, "--manifest", bench_manifest, "--findings", bench_findings,
                  "--split", "all", "--json", b1, "--quiet"])
        try:
            d1 = json.load(open(b1, encoding="utf-8"))
        except (OSError, ValueError):
            d1 = {}
        cm = d1.get("confusion_matrix") or {}
        micro = (d1.get("metrics") or {}).get("micro") or {}
        check("bench：合成基准退出码 0", rr.returncode == 0, rr.stderr.strip()[:160])
        check("bench：混淆矩阵为 1 TP / 0 FP / 3 FN",
              cm.get("tp") == 1 and cm.get("fp") == 0 and cm.get("fn") == 3,
              json.dumps(cm, ensure_ascii=False))
        check("bench：precision/recall 可复算",
              micro.get("precision") == 1.0 and micro.get("recall") == 0.25,
              f"P={micro.get('precision')} R={micro.get('recall')}")
        prov = d1.get("provisional") or {}
        check("bench：未复核标签只进 provisional，不冒充权威结论",
              prov.get("authoritative") is False
              and (prov.get("labels_included") or 0) >= 1,
              f"labels_included={prov.get('labels_included')}")

        bs = os.path.join(bd, "bench-strict.json")
        rr = run([BENCH, "--manifest", bench_manifest, "--findings", bench_findings,
                  "--split", "all", "--strict", "--json", bs, "--quiet"])
        try:
            ds = json.load(open(bs, encoding="utf-8"))
        except (OSError, ValueError):
            ds = {}
        check("bench：--strict 不计算 provisional 指标",
              rr.returncode == 0 and ds.get("provisional") is None,
              f"rc={rr.returncode}")

        check("contracts.py：bench-manifest 通过契约校验",
              run([CONTRACTS, "--kind", "bench-manifest",
                   "--file", bench_manifest]).returncode == 0)

        base_out = os.path.join(bd, "bench-baseline.json")
        if d1:
            d1["metrics"]["micro"]["recall"] = 1.0
            d1["metrics"]["micro"]["f1"] = 1.0
            d1["baseline"] = None
            with open(base_out, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(d1, fh, ensure_ascii=False, indent=2)
        br = os.path.join(bd, "bench-regression.json")
        rr = run([BENCH, "--manifest", bench_manifest, "--findings", bench_findings,
                  "--split", "all", "--baseline", base_out, "--json", br, "--quiet"])
        try:
            db = json.load(open(br, encoding="utf-8"))
        except (OSError, ValueError):
            db = {}
        check("bench：相对基线召回暴跌 → 退出码 3 且标记 regression",
              rr.returncode == 3 and db.get("regression") is True,
              f"rc={rr.returncode} reasons={db.get('regression_reasons')}")

        # P1-02：匹配必须同时看定位、类型（类别+CWE）与证据；相邻行
        # 不同 CWE、同位置不同类别都不得计 TP；一个 finding 只能贡献一个 TP。
        p102_findings = os.path.join(bd, "findings-cwe.json")
        with open(p102_findings, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({
                "schema": "layer1-sinks/1.3",
                "tool": "sink_scan",
                "findings": [
                    {"rule_id": "R1", "category": "command-injection", "cwe": "CWE-78",
                     "file": "samples/B-001/usr/sbin/httpd", "line": 16,
                     "symbol": "system", "match": "system(cmd);"},
                    {"rule_id": "R2", "category": "command-injection", "cwe": "CWE-89",
                     "file": "samples/B-001/usr/sbin/httpd", "line": 17,
                     "symbol": "system", "match": "system(cmd2);"},
                    {"rule_id": "R3", "category": "path-traversal", "cwe": "CWE-22",
                     "file": "samples/B-001/usr/sbin/httpd", "line": 16,
                     "symbol": "system", "match": "system(cmd);"},
                    {"rule_id": "R4", "category": "buffer-overflow", "cwe": "CWE-121",
                     "file": "samples/B-002/usr/sbin/upnpd", "line": 17,
                     "symbol": "strcpy", "match": "strcpy(dst, src);"},
                    {"rule_id": "R5", "category": "buffer-overflow", "cwe": "CWE-121",
                     "file": "samples/B-002/usr/sbin/upnpd", "line": 17,
                     "symbol": "strcpy", "match": "strcpy(dst2, src);"},
                ],
            }, fh, ensure_ascii=False, indent=2)
        p102_json = os.path.join(bd, "bench-cwe.json")
        p102_md = os.path.join(bd, "bench-cwe.md")
        rr = run([BENCH, "--manifest", bench_manifest, "--findings", p102_findings,
                  "--json", p102_json, "--md", p102_md, "--quiet"])
        try:
            dc = json.load(open(p102_json, encoding="utf-8"))
        except (OSError, ValueError):
            dc = {}
        cm = dc.get("confusion_matrix") or {}
        check("bench：CWE/类别不兼容不得靠相邻行计 TP（2 TP / 2 FP / 2 FN）",
              rr.returncode == 0 and cm.get("tp") == 2 and cm.get("fp") == 2
              and cm.get("fn") == 2,
              json.dumps(cm, ensure_ascii=False))
        matching = dc.get("matching") or {}
        mstats = matching.get("stats") or {}
        decisions = (matching.get("decisions") or {}).get("items") or []
        by_pair = {(row.get("label_id"), row.get("finding_index")): row for row in decisions}
        adj = by_pair.get(("L-001", 1)) or {}
        check("bench：相邻行不同 CWE 被类型阶段拒绝，并披露 unrelated",
              mstats.get("pairs") == 5 and mstats.get("rejected_by_type") == 2
              and adj.get("type_ok") is False and adj.get("cwe_relation") == "unrelated"
              and "CWE" in str(adj.get("reason")),
              json.dumps(adj, ensure_ascii=False)[:240])
        same_pos = by_pair.get(("L-001", 2)) or {}
        check("bench：同位置不同类别被类型阶段拒绝",
              same_pos.get("type_ok") is False
              and same_pos.get("category_relation") == "different",
              json.dumps(same_pos, ensure_ascii=False)[:240])
        child = by_pair.get(("L-002", 3)) or {}
        check("bench：CWE-120 标签接受更具体的 CWE-121（父子关系）",
              child.get("matched") is True and child.get("cwe_relation") == "finding-child",
              json.dumps(child, ensure_ascii=False)[:240])
        dups = (dc.get("details") or {}).get("duplicate_reviewed_matches") or {}
        check("bench：同一标签多个候选只计 1 TP，其余进 duplicate 不进 FP",
              (dups.get("count") or 0) >= 1 and not any(
                  row.get("index") == 4 for row in
                  ((dc.get("details") or {}).get("false_positives") or {}).get("items") or []
              ),
              f"duplicates={dups.get('count')}")
        fns = (dc.get("details") or {}).get("false_negatives") or {}
        fn_reasons = {row.get("label_id"): row.get("reason") for row in fns.get("items") or []}
        check("bench：FN 原因说明无同文件候选，不笼统写“未命中”",
              "没有 finding 候选" in str(fn_reasons.get("L-003")),
              str(fn_reasons.get("L-003"))[:160])
        try:
            report_text = open(p102_md, encoding="utf-8").read()
        except OSError:
            report_text = ""
        check("bench：报告披露匹配策略、决策与类型拒绝原因",
              "匹配策略与未匹配原因" in report_text
              and "类型不兼容" in report_text
              and "CWE 采用等价或父子关系兼容" in report_text)
        # P1-03：真实基准必须逐样本登记来源、授权、哈希、解包清单和标签依据；
        # 合成集可以留空，但 --require-real 下缺项必须拒绝。这里构造一个最小
        # 合规真实集（1 漏洞 + 1 安全 + 1 困难负样本），再做缺项负测。
        p103_root = os.path.join(bd, "real-bench")
        p103_samples = os.path.join(p103_root, "samples")
        os.makedirs(p103_samples, exist_ok=True)
        p103_specs = [
            ("R-VULN", "vuln", b"system(cmd);\n"),
            ("R-SAFE", "safe", b"int main(void){return 0;}\n"),
            ("R-HARD", "hard-negative", b"int main(void){return 1;}\n"),
        ]
        p103_manifest = {
            "schema": "bench-manifest/1.0",
            "rule_version": "test-1",
            "tool_version": "test-1",
            "dataset": {
                "name": "real-fixture",
                "version": "1.0",
                "created": "2026-11-01",
                "kind": "real",
                "license": "authorized-test-only",
                "description": "P1-03 合规性负测夹具",
                "real_firmware": "Acme/AC-1200@1.0.0",
                "curation": {
                    "custodian": "Acme PSIRT",
                    "review_process": "two-person independent review",
                    "reviewed_at": "2026-11-01",
                },
            },
            "splits": {"dev": ["R-VULN", "R-SAFE"], "holdout": ["R-HARD"]},
            "samples": [],
        }
        for sid, kind, payload in p103_specs:
            sdir = os.path.join(p103_samples, sid)
            os.makedirs(sdir, exist_ok=True)
            fpath = os.path.join(sdir, "fw.bin")
            with open(fpath, "wb") as fh:
                fh.write(payload)
            digest = hashlib.sha256(payload).hexdigest()
            sample = {
                "id": sid,
                "path": f"samples/{sid}/fw.bin",
                "sha256": digest,
                "size": len(payload),
                "files": [{"path": "fw.bin", "sha256": digest, "size": len(payload)}],
                "arch": "mips",
                "kind": kind,
                "source": "https://example.invalid/firmware/AC-1200-1.0.0.bin",
                "license": "authorized-test-only",
                "authorization": "written lab authorization 2026-10-01",
                "acquired_at": "2026-10-02",
                "vendor": "Acme",
                "model": "AC-1200",
                "hardware": "rev B",
                "firmware_version": "1.0.0",
                "filesystem": "squashfs",
                "distribution": {"allowed": False, "terms": "internal test only"},
                "unpack": {"method": "manual", "rootfs": ".", "key_files": ["fw.bin"]},
                "notes": "P1-03 fixture",
                "labels": [],
            }
            if kind in ("safe", "hard-negative"):
                sample["negative_evidence"] = "reviewed all endpoints; no sink reachable"
            if kind == "vuln":
                sample["labels"] = [{
                    "id": "L-R-VULN",
                    "category": "command-injection",
                    "cwe": "CWE-78",
                    "file": "fw.bin",
                    "line": 1,
                    "symbol": "system",
                    "severity": "high",
                    "evidence": "system(cmd);",
                    "review": "reviewed",
                    "reviewer": "bob",
                    "labeler": "alice",
                    "reviewed_at": "2026-10-20",
                    "basis": "manual source review plus CWE-78 mapping",
                }]
            p103_manifest["samples"].append(sample)
        p103_path = os.path.join(p103_root, "manifest.json")
        with open(p103_path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(p103_manifest, fh, ensure_ascii=False, indent=2)

        def _p103_run(doc, name):
            path = os.path.join(p103_root, name)
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(doc, fh, ensure_ascii=False, indent=2)
            return run([BENCH, "validate", "--manifest", path, "--require-real"])

        rr = _p103_run(p103_manifest, "manifest-ok.json")
        check("bench：合规真实基准通过 --require-real", rr.returncode == 0,
              (rr.stdout + rr.stderr)[-400:])
        hard_negative_only = json.loads(json.dumps(p103_manifest))
        hard_negative_only["samples"] = [
            sample for sample in hard_negative_only["samples"] if sample["kind"] != "safe"
        ]
        hard_negative_only["splits"]["dev"] = [
            sample_id
            for sample_id in hard_negative_only["splits"]["dev"]
            if sample_id != "R-SAFE"
        ]
        rr = _p103_run(hard_negative_only, "manifest-hard-negative-only.json")
        check("bench：hard-negative 可满足真实负样本门槛", rr.returncode == 0,
              (rr.stdout + rr.stderr)[-400:])
        bad = json.loads(json.dumps(p103_manifest))
        bad["samples"][0].pop("vendor", None)
        rr = _p103_run(bad, "manifest-no-vendor.json")
        check("bench：真实样本缺厂商登记被拒", rr.returncode == 1 and "vendor" in (rr.stdout + rr.stderr),
              (rr.stdout + rr.stderr)[-300:])
        bad = json.loads(json.dumps(p103_manifest))
        bad["samples"][0]["labels"][0].pop("basis", None)
        rr = _p103_run(bad, "manifest-no-basis.json")
        check("bench：真实标签缺依据被拒", rr.returncode == 1 and "basis" in (rr.stdout + rr.stderr),
              (rr.stdout + rr.stderr)[-300:])
        bad = json.loads(json.dumps(p103_manifest))
        bad["samples"][0]["labels"][0]["reviewer"] = "alice"
        rr = _p103_run(bad, "manifest-self-review.json")
        check("bench：复核人与标注人相同被拒", rr.returncode == 1 and "reviewer" in (rr.stdout + rr.stderr),
              (rr.stdout + rr.stderr)[-300:])
        bad = json.loads(json.dumps(p103_manifest))
        bad["samples"][1].pop("negative_evidence", None)
        rr = _p103_run(bad, "manifest-no-negative.json")
        check("bench：负样本缺分析证据被拒", rr.returncode == 1 and "negative_evidence" in (rr.stdout + rr.stderr),
              (rr.stdout + rr.stderr)[-300:])

        p103_findings = os.path.join(p103_root, "findings-empty.json")
        with open(p103_findings, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({"schema": "layer1-sinks/1.3", "findings": []}, fh)
        p103_json = os.path.join(p103_root, "result.json")
        p103_md = os.path.join(p103_root, "report.md")
        rr = run([BENCH, "evaluate", "--manifest", p103_path,
                  "--findings", p103_findings, "--require-real",
                  "--json", p103_json, "--md", p103_md, "--quiet"])
        try:
            d103 = json.load(open(p103_json, encoding="utf-8"))
        except (OSError, ValueError):
            d103 = {}
        check("bench：真实集结果 synthetic=false 且保留数据集类型",
              rr.returncode == 0 and d103.get("synthetic") is False
              and (d103.get("dataset") or {}).get("kind") == "real",
              f"rc={rr.returncode} kind={(d103.get('dataset') or {}).get('kind')}")
        try:
            p103_md_text = open(p103_md, encoding="utf-8").read()
        except OSError:
            p103_md_text = ""
        p103_md_bytes = p103_md_text.encode("utf-8")
        check("bench：Markdown 报告只以一个换行结尾",
              rr.returncode == 0
              and p103_md_bytes.endswith(b"\n")
              and not p103_md_bytes.endswith(b"\n\n"),
              repr(p103_md_bytes[-8:]))
        check("bench：真实集报告按文件系统/厂商分层并声明自报边界",
              "真实固件" in p103_md_text and "按文件系统" in p103_md_text
              and "按厂商/来源" in p103_md_text
              and "自报元数据" in p103_md_text,
              p103_md_text[:160])
    # ── 21. 黑板：契约 / 事件日志 / 快照恢复 / 状态机 ────────────────────────
    print("\n[21/40] board_* — 黑板契约、事件日志、快照恢复与状态转换")
    BOARD = os.path.join(HERE, "board_store.py")
    BEV = os.path.join(HERE, "board_events.py")
    BTR = os.path.join(HERE, "board_transitions.py")
    b21 = os.path.join(base, "board21")
    os.makedirs(b21, exist_ok=True)
    FW21 = "a" * 64
    TGT21 = "b" * 64
    RUN21 = "RUN-SELFTEST"

    def _wj(name: str, obj) -> str:
        path = os.path.join(b21, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(obj, fh, ensure_ascii=False, indent=2)
        return path

    def _rj(path: str):
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def _pj(text: str):
        try:
            return json.loads(text)
        except (TypeError, ValueError):
            return {}

    fact_ok = _wj("fact.json", {
        "schema": "fact/1.0", "fact_id": "F-21", "run_id": RUN21,
        "firmware_sha256": FW21, "type": "firmware",
        "value": {"id": "FW-21"}, "evidence_refs": ["E-21"],
        "source": {"type": "static", "tool": "selftest"},
        "observed_at": "2026-01-01T00:00:00Z"})
    check("contracts.py：Fact 合法样本通过",
          run([CONTRACTS, "--kind", "fact", "--file", fact_ok]).returncode == 0)
    fact_bad = _wj("fact-bad.json", {
        "schema": "fact/1.0", "fact_id": "F-21", "run_id": RUN21,
        "firmware_sha256": FW21, "type": "firmware",
        "value": {"id": "FW-21"}, "source": {"type": "static"},
        "observed_at": "2026-01-01T00:00:00Z"})
    check("contracts.py：Fact 缺 evidence_refs → 拒绝",
          run([CONTRACTS, "--kind", "fact", "--file", fact_bad]).returncode == 1)

    intent_ok = _wj("intent.json", {
        "schema": "intent/1.0", "intent_id": "I-21", "run_id": RUN21,
        "firmware_sha256": FW21, "type": "dynamic-validation", "status": "open",
        "from": ["F-21"], "description": "验证命令注入", "dedupe_key": "I-21-key",
        "creator": "selftest", "created_at": "2026-01-01T00:00:00Z",
        "target": "usr/sbin/httpd"})
    check("contracts.py：Intent 合法样本通过",
          run([CONTRACTS, "--kind", "intent", "--file", intent_ok]).returncode == 0)
    intent_bad = _wj("intent-bad.json", {
        "schema": "intent/1.0", "intent_id": "I-21", "run_id": RUN21,
        "firmware_sha256": FW21, "type": "dynamic-validation", "status": "claimed",
        "from": ["F-21"], "description": "缺少 worker", "dedupe_key": "I-21-key",
        "creator": "selftest", "created_at": "2026-01-01T00:00:00Z",
        "target": "usr/sbin/httpd"})
    check("contracts.py：claimed Intent 缺 worker/claimed_at → 拒绝",
          run([CONTRACTS, "--kind", "intent", "--file", intent_bad]).returncode == 1)

    emu_ok = _wj("emu.json", {
        "schema": "emulation-result/1.0", "emulation_id": "EM-21",
        "run_id": RUN21, "intent_id": "I-21", "firmware_sha256": FW21,
        "backend": "qiling", "backend_version": "1.4", "status": "SUCCESS",
        "environment": {"arch": "mips"}, "started_at": "2026-01-01T00:00:00Z",
        "finished_at": "2026-01-01T00:01:00Z"})
    check("contracts.py：EmulationResult 合法样本通过",
          run([CONTRACTS, "--kind", "emulation-result", "--file", emu_ok]).returncode == 0)
    emu_bad = _wj("emu-bad.json", {
        "schema": "emulation-result/1.0", "emulation_id": "EM-21",
        "run_id": RUN21, "intent_id": "I-21", "firmware_sha256": FW21,
        "backend": "qiling", "backend_version": "1.4", "status": "TIMED_OUT",
        "environment": {"arch": "mips"}, "finished_at": "2026-01-01T00:01:00Z"})
    check("contracts.py：TIMED_OUT 缺 failure → 拒绝",
          run([CONTRACTS, "--kind", "emulation-result", "--file", emu_bad]).returncode == 1)

    ws21 = os.path.join(b21, "main")
    rr = run([BOARD, "init", "--workspace", ws21, "--run-id", RUN21,
              "--firmware-sha256", FW21, "--manifest-id", "FW-21"])
    check("board_store：init 生成事件日志与快照",
          rr.returncode == 0
          and os.path.isfile(os.path.join(ws21, "audit-events.jsonl"))
          and os.path.isfile(os.path.join(ws21, "audit-board.json")),
          f"rc={rr.returncode}")
    board_json = os.path.join(ws21, "audit-board.json")
    check("contracts.py：初始化后的 BoardState 通过契约",
          run([CONTRACTS, "--kind", "board-state", "--file", board_json]).returncode == 0)
    ev_path = os.path.join(ws21, "audit-events.jsonl")
    event_json = os.path.join(b21, "event.json")
    with open(ev_path, encoding="utf-8") as fh:
        first_event = fh.readline()
    with open(event_json, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(first_event)
    check("contracts.py：BoardEvent 通过契约",
          run([CONTRACTS, "--kind", "board-event", "--file", event_json]).returncode == 0)

    cand21 = _wj("candidate.json", {
        "id": "C-21", "status": "hypothesis", "type": "command-injection",
        "file": "usr/sbin/httpd", "run_id": RUN21, "firmware_sha256": FW21,
        "target_sha256": TGT21})
    run([BOARD, "add", "--workspace", ws21, "--kind", "candidate", "--file", cand21])
    rr = run([BOARD, "add", "--workspace", ws21, "--kind", "candidate",
              "--file", cand21])
    dup = _pj(rr.stdout)
    check("board_store：重复记录同一候选是幂等的（不重复落盘）",
          rr.returncode == 0 and dup.get("duplicate") is True,
          f"rc={rr.returncode}")

    chain_json = os.path.join(b21, "chain.json")
    rr = run([BEV, "verify", "--events", ev_path, "--json", chain_json])
    chain = _rj(chain_json)
    check("board_events：事件日志带完整哈希链（hash_chain=complete）",
          rr.returncode == 0 and chain.get("hash_chain") == "complete"
          and len(str(chain.get("last_hash") or "")) == 64,
          f"rc={rr.returncode} chain={chain.get('hash_chain')}")

    with open(ev_path, encoding="utf-8") as fh:
        ev_lines = [ln for ln in fh.read().splitlines() if ln.strip()]
    tampered = os.path.join(b21, "tampered.jsonl")
    with open(tampered, "w", encoding="utf-8", newline="\n") as fh:
        for i, line in enumerate(ev_lines):
            obj = json.loads(line)
            if i == 0:
                obj["payload"]["phase"] = "P1"
            fh.write(json.dumps(obj, ensure_ascii=False,
                                separators=(",", ":")) + "\n")
    rr = run([BEV, "verify", "--events", tampered])
    check("board_events：篡改历史事件 → HASH_MISMATCH",
          rr.returncode == 1 and "HASH_MISMATCH" in (rr.stdout + rr.stderr),
          f"rc={rr.returncode}")

    torn_ws = os.path.join(b21, "torn")
    os.makedirs(torn_ws, exist_ok=True)
    torn_ev = os.path.join(torn_ws, "audit-events.jsonl")
    shutil.copy2(ev_path, torn_ev)
    with open(torn_ev, "a", encoding="utf-8", newline="\n") as fh:
        fh.write('{"schema": "board-event/1.0", "seq":')
    rr = run([BOARD, "show", "--workspace", torn_ws])
    check("崩溃恢复：不完整尾行可回放完整前缀",
          rr.returncode == 0, f"rc={rr.returncode}")
    cand_torn = _wj("candidate-torn.json", {
        "id": "C-TORN", "status": "hypothesis", "type": "command-injection",
        "file": "usr/sbin/httpd", "run_id": RUN21, "firmware_sha256": FW21,
        "target_sha256": TGT21})
    rr = run([BOARD, "add", "--workspace", torn_ws, "--kind", "candidate",
              "--file", cand_torn])
    torn_files = [n for n in os.listdir(torn_ws) if ".torn-" in n]
    rr2 = run([BEV, "verify", "--events", torn_ev])
    check("崩溃恢复：append 前隔离不完整尾行并截断",
          rr.returncode == 0 and bool(torn_files) and rr2.returncode == 0,
          f"rc={rr.returncode} torn={len(torn_files)} verify={rr2.returncode}")

    corrupt_ws = os.path.join(b21, "corrupt")
    os.makedirs(corrupt_ws, exist_ok=True)
    corrupt_ev = os.path.join(corrupt_ws, "audit-events.jsonl")
    with open(corrupt_ev, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(ev_lines[0] + "\n")
        fh.write("{not-json}\n")
        for line in ev_lines[1:]:
            fh.write(line + "\n")
    rr = run([BOARD, "show", "--workspace", corrupt_ws])
    check("崩溃恢复：中间损坏拒绝静默跳过（EVENTS_CORRUPT）",
          rr.returncode == 1 and "EVENTS_CORRUPT" in rr.stderr,
          f"rc={rr.returncode}")

    rr = run([BOARD, "transition", "--workspace", ws21, "--candidate", "C-21",
              "--to", "validated", "--reason", "直接跳"])
    check("状态机：hypothesis → validated 被拒绝",
          rr.returncode == 1 and "ILLEGAL_TRANSITION" in rr.stderr,
          f"rc={rr.returncode}")
    check("状态机：hypothesis → pending_static_analysis 合法",
          run([BOARD, "transition", "--workspace", ws21, "--candidate", "C-21",
               "--to", "pending_static_analysis", "--reason", "静态分析"]).returncode == 0)
    check("状态机：pending_static_analysis → pending_dynamic_validation 合法",
          run([BOARD, "transition", "--workspace", ws21, "--candidate", "C-21",
               "--to", "pending_dynamic_validation", "--reason", "进入动态"]).returncode == 0)

    # R-02：confirmed 的每个判据都必须绑定可复核的原始产物；这里生成三份
    # 真实文件，记录其 SHA256，后面由 evidence_verify 重新计算核对。
    art_root = os.path.join(b21, "artifacts")
    os.makedirs(art_root, exist_ok=True)

    def _artifact21(name: str, payload: dict) -> dict:
        body = (json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        path = os.path.join(art_root, name)
        with open(path, "wb") as fh:
            fh.write(body)
        return {"path": name, "sha256": hashlib.sha256(body).hexdigest(),
                "size": len(body), "tool": "qiling", "tool_version": "1.4.11",
                "firmware_sha256": FW21, "target_sha256": TGT21}

    art_call = _artifact21("call-path.json", {
        "cfg_nodes": ["/cgi-bin/upnp", "execve"],
        "cfg_edges": [["/cgi-bin/upnp", "execve"]],
        "function": "execve", "offset": "0x401000"})
    art_call.update({"cfg_nodes": ["/cgi-bin/upnp", "execve"],
                     "cfg_edges": [["/cgi-bin/upnp", "execve"]],
                     "function": "execve", "offset": "0x401000"})
    art_input = _artifact21("input-origin.json", {
        "request_id": "REQ-21", "field": "cmd",
        "propagation": [{"from": "HTTP query", "to": "cmd"}]})
    art_input.update({"request_id": "REQ-21", "field": "cmd",
                      "propagation": [{"from": "HTTP query", "to": "cmd"}]})
    art_sink = _artifact21("sink-exec.json", {
        "trace_event": {"type": "execve", "sink": "execve"},
        "function": "execve", "argv": ["/bin/sh", "-c", "id"]})
    art_sink.update({"trace_event": {"type": "execve", "sink": "execve"},
                     "function": "execve", "argv": ["/bin/sh", "-c", "id"]})

    ev21 = _wj("evidence.json", {
        "schema": "evidence/1.1", "evidence_id": "E-21", "run_id": RUN21,
        "firmware_sha256": FW21, "target_sha256": TGT21, "type": "emulation",
        "observed_at": "2026-01-01T00:00:00Z", "status": "parsed",
        "source": {"type": "emulation", "tool": "qiling"},
        "event": {"type": "execve", "trigger": True},
        "supports": [
            {"criterion": "sink_reachable", "kind": "call-path",
             "details": {"path": ["/cgi-bin/upnp", "execve"],
                         "function": "execve", "offset": "0x401000",
                         "artifact": art_call}},
            {"criterion": "user_controlled_input", "kind": "input-origin",
             "details": {"origin": "HTTP query", "field": "cmd",
                         "artifact": art_input}},
            {"criterion": "command_execution", "kind": "sink-execution",
             "details": {"sink": "execve", "argv": ["/bin/sh", "-c", "id"],
                         "artifact": art_sink}}]})
    check("board_store：记录证据",
          run([BOARD, "add", "--workspace", ws21, "--kind", "evidence",
               "--file", ev21]).returncode == 0)
    policy21 = _wj("policy.json", {
        "vuln_type": "command-injection", "target_sha256": TGT21,
        "artifact_root": art_root,
        "criteria": {"sink_reachable": True, "user_controlled_input": True,
                     "command_execution": True},
        "criterion_evidence": {"sink_reachable": ["E-21"],
                               "user_controlled_input": ["E-21"],
                               "command_execution": ["E-21"]}})
    rr = run([BOARD, "transition", "--workspace", ws21, "--candidate", "C-21",
              "--to", "validated", "--reason", "复现成功",
              "--evidence", "E-21", "--policy", policy21])
    shown = _pj(run([BOARD, "show", "--workspace", ws21]).stdout)
    check("状态机：pending_dynamic_validation → validated（证据+类型化判据）",
          rr.returncode == 0, f"rc={rr.returncode}")
    state21 = _rj(board_json)
    check("board_store：validated 写入快照且带转换历史",
          any(c.get("id") == "C-21" and c.get("status") == "validated"
              and c.get("history") for c in state21.get("candidates") or []))
    rr = run([BOARD, "transition", "--workspace", ws21, "--candidate", "C-21",
              "--to", "confirmed", "--reason", "动态复现",
              "--evidence", "E-21", "--policy", policy21])
    state21c = _rj(board_json)
    check("状态机：validated → confirmed（动态复现后进入最终态）",
          rr.returncode == 0
          and any(c.get("id") == "C-21" and c.get("status") == "confirmed"
                  for c in state21c.get("candidates") or []),
          f"rc={rr.returncode} err={rr.stderr.strip()[:300]}")

    # ── A02：confirmed 只接受运行时证据 + 逐判据绑定 ─────────────────────
    ev_conf_sta = _wj("evidence-confirm-static.json", {
        "schema": "evidence/1.1", "evidence_id": "E-CONF-STA", "run_id": RUN21,
        "firmware_sha256": FW21, "target_sha256": TGT21, "type": "static",
        "observed_at": "2026-01-01T00:00:00Z", "status": "parsed",
        "source": {"type": "static", "tool": "sink_scan", "path": "usr/sbin/httpd"}})
    cand_conf_sta = _wj("cand-confirm-static.json", {
        "id": "C-CONF-STA", "status": "validated", "type": "command-injection",
        "run_id": RUN21, "firmware_sha256": FW21, "target_sha256": TGT21})
    out_conf_sta = os.path.join(b21, "confirm-static.json")
    run([BTR, "check", "--candidate", cand_conf_sta, "--to", "confirmed",
         "--evidence", ev_conf_sta, "--policy", policy21, "--run-id", RUN21,
         "--firmware-sha256", FW21, "--json", out_conf_sta, "--quiet"])
    r = _rj(out_conf_sta)
    check("A02 confirmed 拒绝纯静态证据 → CONFIRM_EVIDENCE_REQUIRED",
          r.get("code") == "CONFIRM_EVIDENCE_REQUIRED", r.get("code", ""))

    policy_no_ce = _wj("policy-no-ce.json", {
        "vuln_type": "command-injection", "target_sha256": TGT21,
        "criteria": {"sink_reachable": True, "user_controlled_input": True,
                     "command_execution": True}})
    cand_conf_dyn = _wj("cand-confirm-dyn.json", {
        "id": "C-CONF-DYN", "status": "validated", "type": "command-injection",
        "run_id": RUN21, "firmware_sha256": FW21, "target_sha256": TGT21})
    out_conf_noce = os.path.join(b21, "confirm-no-ce.json")
    run([BTR, "check", "--candidate", cand_conf_dyn, "--to", "confirmed",
         "--evidence", ev21, "--policy", policy_no_ce, "--run-id", RUN21,
         "--firmware-sha256", FW21, "--json", out_conf_noce, "--quiet"])
    r = _rj(out_conf_noce)
    check("A02 confirmed 缺 criterion_evidence → CONFIRM_CRITERIA_EVIDENCE_REQUIRED",
          r.get("code") == "CONFIRM_CRITERIA_EVIDENCE_REQUIRED", r.get("code", ""))

    policy_bad_ce = _wj("policy-bad-ce.json", {
        "vuln_type": "command-injection", "target_sha256": TGT21,
        "criteria": {"sink_reachable": True, "user_controlled_input": True,
                     "command_execution": True},
        "criterion_evidence": {"sink_reachable": ["E-MISSING"],
                               "user_controlled_input": ["E-21"],
                               "command_execution": ["E-21"]}})
    out_conf_badce = os.path.join(b21, "confirm-bad-ce.json")
    run([BTR, "check", "--candidate", cand_conf_dyn, "--to", "confirmed",
         "--evidence", ev21, "--policy", policy_bad_ce, "--run-id", RUN21,
         "--firmware-sha256", FW21, "--json", out_conf_badce, "--quiet"])
    r = _rj(out_conf_badce)
    check("A02 confirmed 判据引用不存在的证据 → CONFIRM_EVIDENCE_REF_NOT_FOUND",
          r.get("code") == "CONFIRM_EVIDENCE_REF_NOT_FOUND", r.get("code", ""))

    ev_notrig = _wj("evidence-notrig.json", {
        "schema": "evidence/1.1", "evidence_id": "E-NOTRIG", "run_id": RUN21,
        "firmware_sha256": FW21, "target_sha256": TGT21, "type": "emulation",
        "observed_at": "2026-01-01T00:00:00Z", "status": "parsed",
        "source": {"type": "emulation", "tool": "qiling"},
        "event": {"type": "open"},
        "supports": [
            {"criterion": "sink_reachable", "kind": "call-path",
             "details": {"path": ["/cgi-bin/upnp", "execve"]}},
            {"criterion": "user_controlled_input", "kind": "input-origin",
             "details": {"origin": "HTTP query", "field": "cmd"}},
            {"criterion": "command_execution", "kind": "sink-execution",
             "details": {"sink": "execve", "argv": ["/bin/sh", "-c", "id"]}}]})
    cand_poc = _wj("cand-confirm-poc.json", {
        "id": "C-CONF-POC", "status": "validated", "type": "command-injection",
        "run_id": RUN21, "firmware_sha256": FW21, "target_sha256": TGT21,
        "poc": "system('id')"})
    policy_notrig = _wj("policy-notrig.json", {
        "vuln_type": "command-injection", "target_sha256": TGT21,
        "criteria": {"sink_reachable": True, "user_controlled_input": True,
                     "command_execution": True},
        "criterion_evidence": {"sink_reachable": ["E-NOTRIG"],
                               "user_controlled_input": ["E-NOTRIG"],
                               "command_execution": ["E-NOTRIG"]}})
    out_conf_poc = os.path.join(b21, "confirm-poc.json")
    run([BTR, "check", "--candidate", cand_poc, "--to", "confirmed",
         "--evidence", ev_notrig, "--policy", policy_notrig, "--run-id", RUN21,
         "--firmware-sha256", FW21, "--json", out_conf_poc, "--quiet"])
    r = _rj(out_conf_poc)
    check("A02 confirmed 不接受候选自带 poc 兜底 → MISSING_TRIGGER_CONTEXT",
          r.get("code") == "MISSING_TRIGGER_CONTEXT", r.get("code", ""))

    # P1-01：引用存在不等于语义支持。没有 supports → UNSUPPORTED；supports 里
    # 只有 sink-execution 却声称输入可控 → SEMANTICS。两者都必须拒绝。
    ev_sem_none = _wj("evidence-sem-none.json", {
        "schema": "evidence/1.1", "evidence_id": "E-SEM-NONE", "run_id": RUN21,
        "firmware_sha256": FW21, "target_sha256": TGT21, "type": "emulation",
        "observed_at": "2026-01-01T00:00:00Z", "status": "parsed",
        "source": {"type": "emulation", "tool": "qiling"},
        "event": {"type": "execve", "trigger": True}})
    ev_sem_wrong = _wj("evidence-sem-wrong.json", {
        "schema": "evidence/1.1", "evidence_id": "E-SEM-WRONG", "run_id": RUN21,
        "firmware_sha256": FW21, "target_sha256": TGT21, "type": "emulation",
        "observed_at": "2026-01-01T00:00:00Z", "status": "parsed",
        "source": {"type": "emulation", "tool": "qiling"},
        "event": {"type": "execve", "trigger": True},
        "supports": [
            {"criterion": "sink_reachable", "kind": "call-path",
             "details": {"path": ["/cgi-bin/upnp", "execve"]}},
            {"criterion": "user_controlled_input", "kind": "sink-execution",
             "details": {"sink": "execve", "argv": ["/bin/sh"]}},
            {"criterion": "command_execution", "kind": "sink-execution",
             "details": {"sink": "execve", "argv": ["/bin/sh"]}}]})
    cand_sem = _wj("cand-sem.json", {
        "id": "C-CONF-SEM", "status": "validated", "type": "command-injection",
        "run_id": RUN21, "firmware_sha256": FW21, "target_sha256": TGT21})
    for tag, evp, eid, expected in (
            ("none", ev_sem_none, "E-SEM-NONE", "CONFIRM_CRITERION_UNSUPPORTED"),
            ("wrong", ev_sem_wrong, "E-SEM-WRONG", "CONFIRM_CRITERION_SEMANTICS")):
        pol = _wj(f"policy-sem-{tag}.json", {
            "vuln_type": "command-injection", "target_sha256": TGT21,
            "criteria": {"sink_reachable": True, "user_controlled_input": True,
                         "command_execution": True},
            "criterion_evidence": {"sink_reachable": [eid],
                                   "user_controlled_input": [eid],
                                   "command_execution": [eid]}})
        out = os.path.join(b21, f"confirm-sem-{tag}.json")
        run([BTR, "check", "--candidate", cand_sem, "--to", "confirmed",
             "--evidence", evp, "--policy", pol, "--run-id", RUN21,
             "--firmware-sha256", FW21, "--json", out, "--quiet"])
        rr = _rj(out)
        check(f"A02/P1-01 判据语义不足（{tag}）→ {expected}",
              rr.get("code") == expected, rr.get("code", ""))

    rr = run([BOARD, "transition", "--workspace", ws21, "--candidate", "C-21",
              "--to", "validated", "--reason", "重开"])
    check("状态机：终态不可再转换（TERMINAL_STATE）",
          rr.returncode == 1 and "TERMINAL_STATE" in rr.stderr)
    check("board_store：verify 校验快照与事件链一致",
          run([BOARD, "verify", "--workspace", ws21]).returncode == 0)

    bad_ev = _wj("evidence-bad-run.json", {
        "schema": "evidence/1.1", "evidence_id": "E-BAD", "run_id": "RUN-OTHER",
        "firmware_sha256": FW21, "target_sha256": TGT21, "type": "emulation",
        "observed_at": "2026-01-01T00:00:00Z", "status": "parsed",
        "source": {"type": "emulation", "tool": "qiling"},
        "event": {"type": "execve", "trigger": True}})
    pending = _wj("pending.json", {
        "id": "C-X", "status": "pending_dynamic_validation",
        "type": "command-injection", "run_id": RUN21,
        "firmware_sha256": FW21, "target_sha256": TGT21})
    out21 = os.path.join(b21, "transition-bad.json")
    run([BTR, "check", "--candidate", pending, "--to", "validated",
         "--evidence", bad_ev, "--policy", policy21, "--run-id", RUN21,
         "--firmware-sha256", FW21, "--json", out21, "--quiet"])
    check("状态机：跨 run 证据不得用于 validated（EVIDENCE_NOT_BOUND_TO_RUN）",
          _rj(out21).get("code") == "EVIDENCE_NOT_BOUND_TO_RUN",
          json.dumps(_rj(out21), ensure_ascii=False)[:160])

    static_ev = _wj("evidence-static.json", {
        "schema": "evidence/1.1", "evidence_id": "E-STA", "run_id": RUN21,
        "firmware_sha256": FW21, "target_sha256": TGT21, "type": "static",
        "observed_at": "2026-01-01T00:00:00Z", "status": "parsed",
        "source": {"type": "static", "tool": "sink_scan", "path": "usr/sbin/httpd"}})
    out21b = os.path.join(b21, "transition-static.json")
    run([BTR, "check", "--candidate", pending, "--to", "validated",
         "--evidence", static_ev, "--policy", policy21, "--run-id", RUN21,
         "--firmware-sha256", FW21, "--json", out21b, "--quiet"])
    check("状态机：静态证据不能证明命令执行（MISSING_TRIGGER_CONTEXT）",
          _rj(out21b).get("code") == "MISSING_TRIGGER_CONTEXT",
          _rj(out21b).get("code", ""))
    out21c = os.path.join(b21, "transition-ok.json")
    run([BTR, "check", "--candidate", pending, "--to", "validated",
         "--evidence", ev21, "--policy", policy21, "--run-id", RUN21,
         "--firmware-sha256", FW21, "--json", out21c, "--quiet"])
    check("状态机：同 run 动态证据 + 全判据 → validated",
          _rj(out21c).get("code") == "OK", _rj(out21c).get("code", ""))

    # ── M6 / EV-01..EV-10：证据与状态转换强绑定（负面用例）────────────────
    def _without(row: dict, key: str) -> dict:
        out = dict(row)
        out.pop(key, None)
        return out

    def _cand_ev(**over) -> dict:
        row = {"id": "C-EV", "status": "pending_dynamic_validation",
               "type": "command-injection", "run_id": RUN21,
               "firmware_sha256": FW21, "target_sha256": TGT21}
        row.update(over)
        return row

    def _btr_case(name: str, cand_obj: dict, ev_objs: list,
                  policy_path: str = policy21) -> dict:
        cpath = _wj(f"ev-{name}-cand.json", cand_obj)
        epaths = [_wj(f"ev-{name}-{j}.json", ev) for j, ev in enumerate(ev_objs)]
        out = os.path.join(b21, f"ev-{name}-out.json")
        cmd = [BTR, "check", "--candidate", cpath, "--to", "validated",
               "--policy", policy_path, "--json", out, "--quiet"]
        for ep in epaths:
            cmd += ["--evidence", ep]
        run(cmd)
        return _rj(out)

    ev21_row = _rj(ev21)
    bad_ev_row = _rj(bad_ev)
    static_ev_row = _rj(static_ev)

    r = _btr_case("01", _without(_cand_ev(), "run_id"), [])
    check("EV-01 候选缺 run_id → CANDIDATE_RUN_ID_MISSING",
          r.get("code") == "CANDIDATE_RUN_ID_MISSING", r.get("code", ""))
    r = _btr_case("02", _without(_cand_ev(), "firmware_sha256"), [])
    check("EV-02 候选缺 firmware_sha256 → CANDIDATE_FIRMWARE_MISSING",
          r.get("code") == "CANDIDATE_FIRMWARE_MISSING", r.get("code", ""))
    r = _btr_case("03", _cand_ev(), [bad_ev_row])
    check("EV-03 证据 run_id 与候选不一致 → EVIDENCE_NOT_BOUND_TO_RUN",
          r.get("code") == "EVIDENCE_NOT_BOUND_TO_RUN", r.get("code", ""))

    ev_fw_bad = dict(ev21_row, evidence_id="E-FW", firmware_sha256="c" * 64)
    r = _btr_case("04", _cand_ev(), [ev_fw_bad])
    check("EV-04 证据固件哈希与候选不一致 → FIRMWARE_MISMATCH",
          r.get("code") == "FIRMWARE_MISMATCH", r.get("code", ""))

    ev_no_target = _without(dict(ev21_row, evidence_id="E-NT"), "target_sha256")
    r = _btr_case("05", _cand_ev(), [ev_no_target])
    check("EV-05 规则要求目标但证据缺 target_sha256 → TARGET_HASH_REQUIRED",
          r.get("code") == "TARGET_HASH_REQUIRED", r.get("code", ""))

    ev_no_schema = _without(dict(ev21_row, evidence_id="E-NS"), "schema")
    r = _btr_case("06", _cand_ev(), [ev_no_schema])
    check("EV-06 证据缺 schema → EVIDENCE_SCHEMA_REQUIRED",
          r.get("code") == "EVIDENCE_SCHEMA_REQUIRED", r.get("code", ""))

    nc_dir = os.path.join(b21, "nocontracts")
    os.makedirs(nc_dir, exist_ok=True)
    nc_btr = os.path.join(nc_dir, "board_transitions.py")
    shutil.copyfile(BTR, nc_btr)
    nc_cand = _wj("ev-07-cand.json", _cand_ev())
    nc_out = os.path.join(b21, "ev-07-out.json")
    run([nc_btr, "check", "--candidate", nc_cand, "--to", "validated",
         "--evidence", ev21, "--policy", policy21, "--json", nc_out, "--quiet"])
    check("EV-07 contracts.py 不可导入 → CONTRACT_UNAVAILABLE（fail-closed）",
          _rj(nc_out).get("code") == "CONTRACT_UNAVAILABLE",
          _rj(nc_out).get("code", ""))

    r = _btr_case("08", _cand_ev(), [ev21_row, bad_ev_row])
    check("EV-08 多条证据中一条来自其他 run → 整体拒绝",
          r.get("code") == "EVIDENCE_NOT_BOUND_TO_RUN", r.get("code", ""))

    ev_revoked = dict(ev21_row, evidence_id="E-REV", revoked=True,
                      revoked_at="2026-01-01T00:00:00Z")
    r = _btr_case("09", _cand_ev(), [ev_revoked])
    check("EV-09 已撤销证据 → EVIDENCE_REVOKED",
          r.get("code") == "EVIDENCE_REVOKED", r.get("code", ""))

    ev_expired = dict(ev21_row, evidence_id="E-EXP",
                      expires_at="2020-01-01T00:00:00Z")
    r = _btr_case("09b", _cand_ev(), [ev_expired])
    check("EV-09b 已过期证据 → EVIDENCE_EXPIRED",
          r.get("code") == "EVIDENCE_EXPIRED", r.get("code", ""))

    ev_conflict_a = dict(ev21_row, evidence_id="E-CA", conflict_group="CG-21")
    ev_conflict_b = dict(static_ev_row, evidence_id="E-CB", conflict_group="CG-21")
    r = _btr_case("10", _cand_ev(), [ev_conflict_a, ev_conflict_b])
    check("EV-10 同一冲突组内结论不一致 → EVIDENCE_CONFLICT",
          r.get("code") == "EVIDENCE_CONFLICT", r.get("code", ""))

    ev_supersedes = dict(ev21_row, evidence_id="E-SUP", supersedes=["E-21"])
    r = _btr_case("11", _cand_ev(), [ev21_row, ev_supersedes])
    check("EV-11 证据声明取代同时选中的证据 → EVIDENCE_SUPERSEDES_CONFLICT",
          r.get("code") == "EVIDENCE_SUPERSEDES_CONFLICT", r.get("code", ""))

    ev_life = _wj("evidence-life.json", dict(
        ev21_row, evidence_id="E-LIFE", revoked=False,
        source={"type": "emulation", "tool": "qiling",
                "tool_version": "1.4.11", "reliability": "high"}))
    check("contracts.py：Evidence 生命周期可选字段合法时通过",
          run([CONTRACTS, "--kind", "evidence", "--file", ev_life]).returncode == 0)
    ev_life_bad = _wj("evidence-life-bad.json", dict(
        ev21_row, evidence_id="E-LIFE-BAD", revoked=True))
    check("contracts.py：revoked=true 缺 revoked_at → 拒绝",
          run([CONTRACTS, "--kind", "evidence", "--file", ev_life_bad]).returncode == 1)
    ev_rel_bad = _wj("evidence-rel-bad.json", dict(
        ev21_row, evidence_id="E-REL-BAD",
        source={"type": "emulation", "tool": "qiling", "reliability": "certain"}))
    check("contracts.py：source.reliability 非法 → 拒绝",
          run([CONTRACTS, "--kind", "evidence", "--file", ev_rel_bad]).returncode == 1)

    ws_ref = os.path.join(b21, "refcheck")
    run([BOARD, "init", "--workspace", ws_ref, "--run-id", RUN21,
         "--firmware-sha256", FW21])
    ref_cand = _wj("ref-cand.json", {
        "id": "C-REF", "status": "pending_dynamic_validation",
        "type": "command-injection", "target_sha256": TGT21})
    run([BOARD, "add", "--workspace", ws_ref, "--kind", "candidate",
         "--file", ref_cand])
    rr = run([BOARD, "transition", "--workspace", ws_ref, "--candidate", "C-REF",
              "--to", "validated", "--reason", "引用不存在的证据",
              "--evidence", "E-MISSING", "--policy", policy21])
    check("board_store：引用不存在的 evidence → EVIDENCE_REF_NOT_FOUND",
          rr.returncode == 1 and "EVIDENCE_REF_NOT_FOUND" in rr.stderr,
          f"rc={rr.returncode} err={rr.stderr[:120]}")

    risk_bad = _wj("risk.json", {
        "candidate_id": "C-21", "status": "ACCEPTED_WITH_RISK",
        "reason": "暂缓修复", "approved_by": "owner",
        "evidence_refs": ["E-21"]})
    check("风险处置：ACCEPTED_WITH_RISK 不得写成候选状态",
          run([BTR, "risk", "--file", risk_bad]).returncode == 1)

    ws_bt = os.path.join(b21, "backtrack")
    run([BOARD, "init", "--workspace", ws_bt, "--run-id", RUN21,
         "--firmware-sha256", FW21, "--phase", "P4"])
    run([BOARD, "add", "--workspace", ws_bt, "--kind", "evidence", "--file", ev21])
    rr = run([BOARD, "backtrack", "--workspace", ws_bt, "--from-phase", "P4",
              "--to-phase", "P2", "--reason", "仿真不可用，回到静态复核",
              "--evidence", "E-21"])
    bt_state = _rj(os.path.join(ws_bt, "audit-board.json"))
    check("黑板：BACKTRACK 记录回退并把 phase 置回 P2",
          rr.returncode == 0 and bt_state.get("phase") == "P2"
          and len(bt_state.get("backtracks") or []) == 1,
          f"phase={bt_state.get('phase')} rc={rr.returncode}")
    rr = run([BOARD, "backtrack", "--workspace", ws_bt, "--from-phase", "P4",
              "--to-phase", "P1", "--reason", "阶段声明不符", "--evidence", "E-21"])
    check("黑板：from_phase 与当前阶段不一致 → PHASE_MISMATCH",
          rr.returncode == 1 and "PHASE_MISMATCH" in rr.stderr)

    ws_re = os.path.join(b21, "recover")
    run([BOARD, "init", "--workspace", ws_re, "--run-id", RUN21,
         "--firmware-sha256", FW21])
    run([BOARD, "add", "--workspace", ws_re, "--kind", "candidate", "--file", cand21])
    os.remove(os.path.join(ws_re, "audit-board.json"))
    shown = _pj(run([BOARD, "show", "--workspace", ws_re]).stdout)
    check("黑板：快照删除后从事件日志恢复，并标记 recovered",
          shown.get("recovered") is True and shown.get("revision", 0) >= 2,
          f"recovered={shown.get('recovered')} rev={shown.get('revision')}")
    check("黑板：恢复出的候选仍在",
          os.path.isfile(os.path.join(ws_re, "audit-board.json"))
          and any(c.get("id") == "C-21"
                  for c in _rj(os.path.join(ws_re, "audit-board.json")).get("candidates") or []))

    corrupt = os.path.join(b21, "corrupt.jsonl")
    shutil.copyfile(os.path.join(ws_re, "audit-events.jsonl"), corrupt)
    with open(corrupt, "a", encoding="utf-8", newline="\n") as fh:
        fh.write("{not-json\n")
    rr = run([BEV, "verify", "--events", corrupt])
    check("事件日志：非法行必须报 PARSE_ERROR，不得静默跳过",
          rr.returncode == 1 and "PARSE_ERROR" in rr.stdout)

    imp_ws = os.path.join(b21, "import")
    man21 = _wj("manifest.json", {
        "id": "FW-21", "vendor": "Demo", "product": "Router", "version": "1.0",
        "arch": "arm", "image": {"path": "fw.bin", "sha256": FW21, "size": 1}})
    l1_21 = _wj("layer1.json", {
        "schema": "layer1-sinks/1.3", "tool": "sink_scan", "findings": []})
    cand_doc = os.path.join(b21, "cand.jsonl")
    with open(cand_doc, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"schema": "candidates/1.0", "candidates": [
            {"id": "C-21", "status": "hypothesis"}]}, fh, ensure_ascii=False)
        fh.write("\n")
    run([BOARD, "init", "--workspace", imp_ws, "--run-id", RUN21,
         "--firmware-sha256", FW21])
    rr1 = run([BOARD, "import", "--workspace", imp_ws, "--manifest", man21,
               "--layer1", l1_21, "--candidates", cand_doc])
    rr2 = run([BOARD, "import", "--workspace", imp_ws, "--manifest", man21,
               "--layer1", l1_21, "--candidates", cand_doc])
    rep1 = _pj(rr1.stdout)
    rep2 = _pj(rr2.stdout)
    check("黑板：Phase 0–5 产物可导入（manifest/layer1/candidates）",
          rr1.returncode == 0
          and (rep1.get("items") or {}).get("candidates", {}).get("added") == 1,
          f"rc={rr1.returncode}")
    check("黑板：重复导入产物不重复落盘",
          rr2.returncode == 0
          and (rep2.get("items") or {}).get("candidates", {}).get("duplicates") == 1)
    check("黑板：导入后 verify 通过且计数一致",
          run([BOARD, "verify", "--workspace", imp_ws]).returncode == 0
          and (rep2.get("summary") or {}).get("counts", {}).get("candidates") == 1)

    fact_store = _wj("fact-store.json", {
        "schema": "fact/1.0", "fact_id": "F-21", "run_id": RUN21,
        "firmware_sha256": FW21, "type": "firmware",
        "value": {"id": "FW-21"}, "evidence_refs": ["E-21"],
        "source": {"type": "static", "tool": "selftest"},
        "observed_at": "2026-01-01T00:00:00Z"})
    check("board_store：记录 Fact 并绑定已有证据",
          run([BOARD, "add", "--workspace", ws21, "--kind", "fact",
               "--file", fact_store]).returncode == 0)

    intent_store = _wj("intent-store.json", {
        "schema": "intent/1.0", "intent_id": "I-21", "run_id": RUN21,
        "firmware_sha256": FW21, "type": "dynamic-validation", "status": "open",
        "from": ["F-21"], "description": "验证命令注入", "dedupe_key": "I-21-key",
        "creator": "selftest", "created_at": "2026-01-01T00:00:00Z",
        "target": "usr/sbin/httpd"})
    rr = run([BOARD, "add", "--workspace", ws21, "--kind", "intent",
              "--file", intent_store])
    check("board_store：记录 Intent 并绑定事实来源", rr.returncode == 0,
          f"rc={rr.returncode}")
    rr = run([BOARD, "intent", "--workspace", ws21, "--intent", "I-21",
              "--to-status", "claimed", "--worker", "worker-1"])
    st21 = _rj(board_json)
    check("黑板：Intent claim 写入 worker 与 claimed_at",
          rr.returncode == 0
          and any(i.get("intent_id") == "I-21" and i.get("status") == "claimed"
                  and i.get("worker") == "worker-1" and i.get("claimed_at")
                  for i in st21.get("intents") or []),
          f"rc={rr.returncode}")

    hint_store = _wj("hint-store.json", {
        "schema": "hint/1.0", "hint_id": "H-21", "run_id": RUN21,
        "firmware_sha256": FW21, "content": "优先检查 upnpd 的 SOAP 处理",
        "creator": "selftest", "created_at": "2026-01-01T00:00:00Z"})
    check("board_store：记录 Hint（提示单独存放，不作为证据）",
          run([BOARD, "add", "--workspace", ws21, "--kind", "hint",
               "--file", hint_store]).returncode == 0)

    emu_store = _wj("emulation-store.json", {
        "schema": "emulation-result/1.0", "emulation_id": "EM-21",
        "run_id": RUN21, "intent_id": "I-21", "firmware_sha256": FW21,
        "backend": "qiling", "backend_version": "1.4", "status": "SUCCESS",
        "environment": {"arch": "mips"}, "observations": [],
        "started_at": "2026-01-01T00:00:00Z",
        "finished_at": "2026-01-01T00:01:00Z"})
    check("board_store：记录 EmulationResult 并关联 Intent",
          run([BOARD, "add", "--workspace", ws21, "--kind", "emulation",
               "--file", emu_store]).returncode == 0)
    st21 = _rj(board_json)
    check("黑板：Fact/Intent/Hint/Emulation 落盘后 verify 仍通过",
          any(e.get("emulation_id") == "EM-21"
              for e in st21.get("emulation_results") or [])
          and run([BOARD, "verify", "--workspace", ws21]).returncode == 0)

    print("\n[22/40] resource_manager.py — 资源准入、并发排队与执行路径清单")
    RM = os.path.join(HERE, "resource_manager.py")
    EXECP = os.path.join(HERE, "exec_paths.py")
    q22 = os.path.join(base, "resource22")
    os.makedirs(q22, exist_ok=True)
    fw22 = os.path.join(q22, "fw")
    os.makedirs(fw22, exist_ok=True)
    with open(os.path.join(fw22, "README"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("synthetic rootfs\n")

    def _w22(name: str, obj) -> str:
        path = os.path.join(q22, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(obj, fh, ensure_ascii=False, indent=2)
        return path

    def _r22(path: str):
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def _env22(extra=None):
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env.update(extra or {})
        return env

    strict_pol = _w22("policy-strict.json", {
        "schema": "sandbox-policy/1.0", "max_concurrency": 1,
        "queue_timeout_s": 5, "max_total_seconds": 30, "max_timeout_s": 20,
        "max_memory_mb": 512, "max_cpus": 1, "max_pids": 64,
        "allowed_images": ["debian:bookworm-slim"], "allow_host": False})
    rr = run([RM, "validate", "--policy", strict_pol])
    pd = _pj(rr.stdout)
    check("resource_manager：策略通过校验并给出策略 sha256",
          rr.returncode == 0 and pd.get("ok") is True
          and len(str(pd.get("sha256") or "")) == 64,
          f"rc={rr.returncode}")

    bad_pol = _w22("policy-bad.json", {
        "schema": "sandbox-policy/1.0", "max_concurrency": 1,
        "queue_timeout_s": 5, "max_total_seconds": 30, "max_timeout_s": 20,
        "max_memory_mb": 512, "max_cpus": 1, "max_pids": 64,
        "allow_host": True, "surprise": 1})
    rr = run([RM, "validate", "--policy", bad_pol])
    codes = [e.get("code") for e in (_pj(rr.stdout).get("errors") or [])
             if isinstance(e, dict)]
    check("resource_manager：未知策略字段被拒绝（UNKNOWN_FIELD）",
          rr.returncode == 1 and "UNKNOWN_FIELD" in codes,
          f"rc={rr.returncode} codes={codes}")

    # 资源上限逐项拒绝：每项只越过一个上限，确保失败原因可归因。
    def _reject(name, extra, code):
        out = os.path.join(q22, name + ".json")
        args = [SANDBOX, "--firmware", fw22, "--policy", strict_pol,
                "--json", out, "--timeout", "10", "--pids", "64"] + extra
        rr = run(args)
        adm = _r22(out).get("admission") or {}
        check("资源准入：" + name + " → " + code + "（退出 4，未执行）",
              rr.returncode == 4 and adm.get("code") == code,
              f"rc={rr.returncode} code={adm.get('code')}")

    _reject("timeout-limit", ["--timeout", "30"], "TIMEOUT_LIMIT")
    _reject("memory-limit", ["--memory", "2g"], "MEMORY_LIMIT")
    _reject("cpu-limit", ["--cpus", "4"], "CPU_LIMIT")
    _reject("pids-limit", ["--pids", "256"], "PIDS_LIMIT")
    _reject("image-limit", ["--image", "evil:latest"], "IMAGE_NOT_ALLOWED")

    out = os.path.join(q22, "host-forbidden.json")
    rr = run([SANDBOX, "--firmware", fw22, "--mode", "host",
              "--i-understand-host-risk", "--cmd", "echo ok",
              "--policy", strict_pol, "--timeout", "10", "--pids", "64",
              "--json", out])
    adm = _r22(out).get("admission") or {}
    check("资源准入：策略禁止 host 模式 → HOST_FORBIDDEN（不得回落）",
          rr.returncode == 4 and adm.get("code") == "HOST_FORBIDDEN",
          f"rc={rr.returncode} code={adm.get('code')}")

    slot_pol = _w22("policy-slots.json", {
        "schema": "sandbox-policy/1.0", "max_concurrency": 1,
        "queue_timeout_s": 10, "max_total_seconds": 120, "max_timeout_s": 60,
        "max_memory_mb": 1024, "max_cpus": 2, "max_pids": 256,
        "allowed_images": None, "allow_host": True})
    slots = os.path.join(q22, "slots")
    # 用系统自带的等待命令占住槽位：不依赖编译器，也避免 Windows 上
    # cmd /c 对「带空格的解释器路径」加引号时的解析差异。
    cmd_slow = "ping -n 4 127.0.0.1" if os.name == "nt" else "sleep 4"
    host_args = [SANDBOX, "--firmware", fw22, "--mode", "host",
                 "--i-understand-host-risk", "--policy", slot_pol,
                 "--state-dir", slots, "--timeout", "20", "--cmd", cmd_slow]
    p1 = subprocess.Popen([PY] + host_args + ["--json", os.path.join(q22, "p1.json")],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, encoding="utf-8", errors="replace")
    time.sleep(0.8)
    q_out = os.path.join(q22, "queue-timeout.json")
    rr = run(host_args[:-2] + ["--cmd", "echo ok", "--queue-timeout", "0.2",
                               "--json", q_out])
    qd = _r22(q_out)
    check("资源准入：并发槽位被占用时排队，排队超时 → 退出 5 且未启动命令",
          rr.returncode == 5
          and (qd.get("admission") or {}).get("code") == "QUEUE_TIMEOUT"
          and qd.get("command") == [] and qd.get("exit_code") is None,
          f"rc={rr.returncode} code={(qd.get('admission') or {}).get('code')}")

    q_ok = os.path.join(q22, "queue-ok.json")
    rr = run(host_args[:-2] + ["--cmd", "echo ok", "--queue-timeout", "10",
                               "--json", q_ok])
    qd = _r22(q_ok)
    check("资源准入：排队后获得槽位并执行，wait_s > 0 记入 JSON",
          rr.returncode == 0
          and (qd.get("admission") or {}).get("decision") == "admitted"
          and ((qd.get("admission") or {}).get("slots") or {}).get("wait_s", 0) > 0.05,
          f"rc={rr.returncode} wait={(qd.get('admission') or {}).get('slots', {}).get('wait_s')}")
    p1.communicate(timeout=30)
    check("资源准入：槽位持有进程正常结束（锁可释放）",
          p1.returncode == 0, f"rc={p1.returncode}")

    p2 = subprocess.Popen([PY] + host_args + ["--json", os.path.join(q22, "p2.json")],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, encoding="utf-8", errors="replace")
    time.sleep(0.8)
    b_out = os.path.join(q22, "budget.json")
    rr = run(host_args[:-2] + ["--cmd", "echo ok", "--queue-timeout", "5",
                               "--budget", "1.5", "--json", b_out])
    bd = _r22(b_out)
    check("资源准入：排队耗尽总预算 → 退出 5 且未启动命令",
          rr.returncode == 5
          and (bd.get("admission") or {}).get("code") == "BUDGET_EXHAUSTED"
          and bd.get("command") == [],
          f"rc={rr.returncode} code={(bd.get('admission') or {}).get('code')}")
    p2.communicate(timeout=30)

    fake = os.path.join(q22, "fake_runtime.py")
    with open(fake, "w", encoding="utf-8", newline="\n") as fh:
        fh.write('import json, os, sys, time\n'
                 'def rec(ev):\n'
                 '    p = os.environ.get("FAKE_DOCKER_LOG")\n'
                 '    if p:\n'
                 '        with open(p, "a", encoding="utf-8") as f:\n'
                 '            f.write(json.dumps({"event": ev, "argv": sys.argv[1:]},'
                 ' ensure_ascii=False) + "\\n")\n'
                 'if len(sys.argv) > 1 and sys.argv[1] == "version":\n'
                 '    rec("version"); print("1.0-fake"); sys.exit(0)\n'
                 'if len(sys.argv) > 1 and sys.argv[1] == "run":\n'
                 '    rec("run"); time.sleep(float(os.environ.get("FAKE_SLEEP", "0")));'
                 ' sys.exit(int(os.environ.get("FAKE_EXIT", "0")))\n'
                 'if len(sys.argv) > 1 and sys.argv[1] == "rm":\n'
                 '    rec("rm"); sys.exit(0)\n'
                 'sys.exit(2)\n')
    flog = os.path.join(q22, "fake.log")
    if os.path.isfile(flog):
        os.remove(flog)
    fenv = _env22({"FAKE_DOCKER_LOG": flog})
    s_out = os.path.join(q22, "sandbox-ok.json")
    rr = run([SANDBOX, "--runtime-bin", fake, "--firmware", fw22,
              "--policy", slot_pol, "--state-dir", slots, "--timeout", "10",
              "--json", s_out], env=fenv)
    sd = _r22(s_out)
    check("sandbox：自定义运行时走隔离链路（--runtime-bin 只接受可信配置）",
          rr.returncode == 0 and sd.get("mode") == "sandbox"
          and (sd.get("command") or [])[:2] == [PY, fake]
          and (sd.get("admission") or {}).get("decision") == "admitted",
          f"rc={rr.returncode} mode={sd.get('mode')}")
    check("contracts.py：sandbox-run/1.1（含 admission）通过契约校验",
          os.path.isfile(s_out)
          and run([CONTRACTS, "--kind", "sandbox-run", "--file", s_out]).returncode == 0)

    input_file = os.path.join(q22, "single-firmware.bin")
    with open(input_file, "wb") as fh:
        fh.write(b"single-file-firmware-fixture\n")
    input_sha = hashlib.sha256(open(input_file, "rb").read()).hexdigest()
    file_out = os.path.join(q22, "single-firmware.json")
    rr = run([SANDBOX, "--runtime-bin", fake, "--firmware", input_file,
              "--policy", slot_pol, "--state-dir", slots, "--timeout", "10",
              "--json", file_out], env=fenv)
    fd22 = _r22(file_out)
    file_mount = (fd22.get("mounts") or {}).get("firmware") or {}
    file_cmd = fd22.get("command") or []
    ep_index = file_cmd.index("--entrypoint") if "--entrypoint" in file_cmd else -1
    check("sandbox：单文件固件只读挂载、记录文件哈希，并覆盖镜像 ENTRYPOINT",
          rr.returncode == 0
          and file_mount.get("sha256") == input_sha
          and file_mount.get("read_only") is True
          and file_mount.get("target") == "/firmware/input.bin"
          and ep_index >= 0
          and file_cmd[ep_index + 1:ep_index + 4]
          == ["/bin/sh", "debian:bookworm-slim", "-c"],
          f"rc={rr.returncode} target={file_mount.get('target')}")

    import sandbox_extract as extractor
    extract_args = extractor.build_parser().parse_args([
        "--input", input_file, "--out", os.path.join(q22, "extract-out")])
    extract_argv = extractor.build_sandbox_argv(extract_args)
    check("sandbox_extract：固定经 sandbox 模式调用 unblob，不暴露 host 选项",
          extract_argv[extract_argv.index("--mode") + 1] == "sandbox"
          and extract_argv[extract_argv.index("--firmware") + 1] == input_file
          and "--i-understand-host-risk" not in extract_argv
          and "unblob --extract-dir {out}/unblob-extracted" in
          extract_argv[extract_argv.index("--cmd") + 1],
          " ".join(extract_argv[-6:]))

    # 容器以宿主 uid 运行；只有宿主为 root 时才降到 65534。无论哪种情况都
    # 不能把输出目录放开到 other 可写（旧实现 OR 0o1007 会留下世界可写目录）。
    perm_out = os.path.join(q22, "sandbox-out")
    p_out = os.path.join(q22, "sandbox-perm.json")
    rr = run([SANDBOX, "--runtime-bin", fake, "--firmware", fw22,
              "--out", perm_out, "--policy", slot_pol, "--state-dir", slots,
              "--timeout", "10", "--json", p_out], env=fenv)
    perm_mode = stat.S_IMODE(os.stat(perm_out).st_mode) if os.path.isdir(perm_out) else 0
    check("sandbox：输出目录不授予 other 写权限（不再 OR 0o1007）",
          rr.returncode == 0 and bool(perm_mode & 0o700)
          and (os.name != "posix" or not perm_mode & 0o002),
          f"rc={rr.returncode} mode={oct(perm_mode)}")

    t_out = os.path.join(q22, "sandbox-timeout.json")
    rr = run([SANDBOX, "--runtime-bin", fake, "--firmware", fw22,
              "--policy", slot_pol, "--state-dir", slots, "--timeout", "1",
              "--json", t_out],
             env=_env22({"FAKE_DOCKER_LOG": flog, "FAKE_SLEEP": "5"}))
    td = _r22(t_out)
    out_path = ((td.get("mounts") or {}).get("out") or {}).get("path") or ""
    log_text = ""
    if os.path.isfile(flog):
        log_text = open(flog, encoding="utf-8").read()
    check("sandbox：超时 → 退出 124、记录 timed_out、调用 rm 清理容器",
          rr.returncode == 124 and td.get("timed_out") is True
          and '"event": "rm"' in log_text,
          f"rc={rr.returncode} log={log_text[-120:]}")
    check("sandbox：超时后临时输出目录被删除，不在宿主机留下产物",
          bool(out_path) and not os.path.exists(out_path),
          out_path)

    ep_out = os.path.join(q22, "exec-paths.json")
    rr = run([EXECP, "--root", HERE, "--json", ep_out])
    epd = _r22(ep_out)
    counts = epd.get("counts") or {}
    check("exec_paths：执行路径清单完整，sandbox 边界与静态分析器均分类",
          rr.returncode == 0 and epd.get("ok") is True
          and counts.get("sandbox-boundary", 0) >= 3
          and counts.get("host-static-analyzer", 0) >= 2
          and not (epd.get("unclassified") or []),
          f"rc={rr.returncode} counts={counts}")

    badroot = os.path.join(q22, "unclassified")
    os.makedirs(badroot, exist_ok=True)
    with open(os.path.join(badroot, "bad.py"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("import subprocess\nsubprocess.run(['true'])\n")
    bad_out = os.path.join(q22, "exec-bad.json")
    rr = run([EXECP, "--root", badroot, "--json", bad_out])
    check("exec_paths：出现未分类执行路径时退出 1（新调用点不得静默漏网）",
          rr.returncode == 1 and _r22(bad_out).get("ok") is False,
          f"rc={rr.returncode}")

    print("\n[23/40] adapter_emba.py — 离线解析 EMBA 产物、三类观察与黑板导入")
    ADAPTER = os.path.join(HERE, "adapter_emba.py")
    q23 = os.path.join(base, "emba23")
    src23 = os.path.join(os.path.dirname(HERE), "assets", "emba-sample")
    logs23 = os.path.join(q23, "logs")
    os.makedirs(q23, exist_ok=True)
    shutil.copytree(src23, logs23)
    FW23 = "b" * 64
    RUN23 = "RUN-EMBA-23"

    def _w23(name: str, obj) -> str:
        path = os.path.join(q23, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(obj, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        return path

    def _r23(path: str):
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def _copy23(name: str) -> str:
        dst = os.path.join(q23, name)
        shutil.copytree(logs23, dst)
        return dst

    def _emba(name: str, logs: str = "", extra=None):
        out = os.path.join(q23, name + ".json")
        args = [ADAPTER, "parse", "--logs", logs or logs23,
                "--run-id", RUN23, "--firmware-sha256", FW23,
                "--json", "--out", out] + list(extra or [])
        rr = run(args)
        return rr, _r23(out), out

    rr, d23, emba_ok = _emba("ok")
    facts23 = d23.get("facts") or []
    evid23 = d23.get("evidence") or []
    by_type23 = {}
    for f in facts23:
        by_type23.setdefault(f.get("type"), []).append(f)
    check("adapter_emba：离线解析 EMBA 夹具成功，不启动仿真/EMBA",
          rr.returncode == 0 and d23.get("status") == "parsed"
          and not d23.get("errors"),
          f"rc={rr.returncode} status={d23.get('status')}")
    check("adapter_emba：从 F50 提取 EMBA 版本并绑定 run/固件",
          (d23.get("tool") or {}).get("version") == "1.4.0"
          and d23.get("run_id") == RUN23
          and d23.get("firmware_sha256") == FW23,
          str(d23.get("tool")))
    check("adapter_emba：事实/证据计数与内容一致",
          len(facts23) == 13 and len(evid23) == 13
          and (d23.get("counts") or {}).get("facts") == 13
          and (d23.get("counts") or {}).get("evidence") == 13,
          f"facts={len(facts23)} evidence={len(evid23)}")
    check("adapter_emba：静态服务 / 运行进程 / 端口响应三类事实齐全且类型互异",
          all(by_type23.get(t) for t in
              ("service", "runtime-process", "port-response")),
          str(sorted(by_type23)))
    expect_obs = {"service": "static-discovery",
                  "runtime-process": "runtime-process",
                  "port-response": "port-response"}
    check("adapter_emba：三类观察的 value.observation 与 Fact.type 一一对应",
          all((f.get("value") or {}).get("observation") == want
              for typ, want in expect_obs.items()
              for f in by_type23.get(typ, [])),
          "observation 与 type 必须同源")
    ev_by_id = {e.get("evidence_id"): e for e in evid23}
    expect_ev = {"service": "static", "runtime-process": "emulation",
                 "port-response": "dynamic"}
    check("adapter_emba：三类观察引用不同证据类型，不能互相升级",
          all((ev_by_id.get(ref) or {}).get("type") == want
              for typ, want in expect_ev.items()
              for f in by_type23.get(typ, [])
              for ref in f.get("evidence_refs") or []),
          str(expect_ev))
    pr_val = (by_type23.get("port-response") or [{}])[0].get("value") or {}
    pr_ports = {p.get("port") for p in pr_val.get("ports") or []}
    pr_trigger = any(((ev_by_id.get(r) or {}).get("event") or {}).get("trigger") is True
                     for r in (by_type23.get("port-response") or [{}])[0].get("evidence_refs") or [])
    check("adapter_emba：端口响应解析出 80/tcp 与 443/tcp，且带触发事件",
          pr_ports == {80, 443} and pr_trigger, str(pr_val))

    logs_noport = _copy23("logs-noport")
    l10_noport = os.path.join(logs_noport, "csv_logs", "l10_system_emulation.csv")
    with open(l10_noport, encoding="utf-8", newline="") as fh:
        noport_rows = fh.read().splitlines()
    noport_cols = noport_rows[1].split(";")
    noport_cols[6] = "0"
    noport_cols[7] = ""
    noport_rows[1] = ";".join(noport_cols)
    with open(l10_noport, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(noport_rows) + "\n")
    rr_np, d_np, _ = _emba("noport", logs_noport)
    np_types = {f.get("type") for f in d_np.get("facts") or []}
    check("adapter_emba：L10 无开放端口时不生成 port-response，只留限制说明",
          rr_np.returncode == 0 and d_np.get("status") == "parsed"
          and "port-response" not in np_types
          and any("没有开放的端口响应" in x
                  for x in d_np.get("limitations") or []),
          f"rc={rr_np.returncode} types={sorted(np_types)}")

    fw_val = (by_type23.get("firmware") or [{}])[0].get("value") or {}
    stage_val = (by_type23.get("stage") or [{}])[0].get("value") or {}
    check("adapter_emba：真实 F50 的 NA 列填充不污染数字字段与状态值",
          fw_val.get("files") == 1234 and fw_val.get("directories") == 321
          and (fw_val.get("cves") or {}).get("cve_counter") == 5
          and stage_val.get("system_emulation_state") == "booted;IP_DET",
          f"files={fw_val.get('files')} state={stage_val.get('system_emulation_state')}")
    check("adapter_emba：F50 用户态仿真是计数而非状态字符串，标志位保留原样",
          stage_val.get("user_emulation_count") == 2
          and stage_val.get("user_emulation_state_raw") == "2"
          and "IP_DET" in (stage_val.get("system_emulation_flags") or []),
          str(stage_val))
    file_facts = by_type23.get("file") or []
    elf_facts = by_type23.get("elf") or []
    check("adapter_emba：P99 的 PE32 落成 file Fact，不冒充 ELF",
          len(file_facts) == 1
          and (file_facts[0].get("value") or {}).get("format") == "PE32"
          and (file_facts[0].get("value") or {}).get("path") == "usr/bin/setup.exe"
          and all((f.get("value") or {}).get("format") == "ELF"
                  for f in elf_facts),
          str([(f.get("value") or {}).get("path") for f in file_facts + elf_facts]))
    check("adapter_emba：L10 的 IP address / Network mode 展示前缀已剥离",
          pr_val.get("ip") == "192.168.0.1"
          and pr_val.get("network_mode") == "default"
          and (pr_val.get("ip_raw") or "").startswith("IP address:"),
          f"ip={pr_val.get('ip')} mode={pr_val.get('network_mode')}")
    dep_vals = [(d.get("value") or {}) for d in by_type23.get("dependency") or []]
    check("adapter_emba：S09 表头 version_rule 实为 app_name，类型列按 static/emulation 解析",
          {v.get("app_name") for v in dep_vals} == {"dropbear", "libcurl"}
          and all(v.get("mode") == "static" for v in dep_vals),
          str(dep_vals))
    rr2, d23b, emba_ok2 = _emba("ok-again")
    same_bytes = (open(emba_ok, "rb").read() == open(emba_ok2, "rb").read())
    check("adapter_emba：同一份产物重复解析字节稳定（ID/排序/时间不漂移）",
          rr2.returncode == 0 and same_bytes and d23 == d23b)
    check("contracts.py：emba-import 通过契约校验",
          run([CONTRACTS, "--kind", "emba-import",
               "--file", emba_ok]).returncode == 0)
    rr_strict, _, _ = _emba("strict", extra=["--strict"])
    check("adapter_emba：完整产物在 --strict 下仍为 parsed（rc0）",
          rr_strict.returncode == 0, f"rc={rr_strict.returncode}")

    logs_nof50 = _copy23("logs-nof50")
    os.remove(os.path.join(logs_nof50, "csv_logs", "f50_base_aggregator.csv"))
    rr_nf, d_nf, emba_nf = _emba("nof50", logs_nof50)
    nf_codes = [e.get("code") for e in d_nf.get("errors") or []]
    check("adapter_emba：缺 F50 → status=failed + F50_MISSING（rc1）",
          rr_nf.returncode == 1 and d_nf.get("status") == "failed"
          and "F50_MISSING" in nf_codes,
          f"rc={rr_nf.returncode} codes={nf_codes}")
    rr_ver, d_ver, _ = _emba("version", extra=["--expect-version", "9.9.9"])
    ver_codes = [e.get("code") for e in d_ver.get("errors") or []]
    check("adapter_emba：EMBA 版本不符 → EMBA_VERSION_MISMATCH（rc1）",
          rr_ver.returncode == 1 and "EMBA_VERSION_MISMATCH" in ver_codes,
          f"rc={rr_ver.returncode} codes={ver_codes}")
    fw_file = os.path.join(q23, "not-firmware.bin")
    with open(fw_file, "wb") as fh:
        fh.write(b"not the firmware")
    rr_fw, d_fw, _ = _emba("fwmismatch", extra=["--firmware", fw_file])
    fw_codes = [e.get("code") for e in d_fw.get("errors") or []]
    check("adapter_emba：--firmware 实算哈希与声明不符 → FIRMWARE_MISMATCH（rc1）",
          rr_fw.returncode == 1 and "FIRMWARE_MISMATCH" in fw_codes,
          f"rc={rr_fw.returncode} codes={fw_codes}")

    logs_nol10 = _copy23("logs-nol10")
    os.remove(os.path.join(logs_nol10, "csv_logs", "l10_system_emulation.csv"))
    rr_pa, d_pa, _ = _emba("partial", logs_nol10)
    pa_codes = [e.get("code") for e in d_pa.get("errors") or []]
    check("adapter_emba：缺可选日志 → status=partial + MISSING_ARTIFACT（rc0）",
          rr_pa.returncode == 0 and d_pa.get("status") == "partial"
          and "MISSING_ARTIFACT" in pa_codes,
          f"rc={rr_pa.returncode} codes={pa_codes}")
    rr_ps, _, _ = _emba("partial-strict", logs_nol10, ["--strict"])
    check("adapter_emba：partial 在 --strict 下退出 3，不伪装成完整解析",
          rr_ps.returncode == 3, f"rc={rr_ps.returncode}")

    logs_err = _copy23("logs-error")
    with open(os.path.join(logs_err, "emba_error.log"), "w",
              encoding="utf-8", newline="\n") as fh:
        fh.write("qemu: could not load firmware image\n")
    rr_er, d_er, _ = _emba("errlog", logs_err)
    er_codes = [e.get("code") for e in d_er.get("errors") or []]
    check("adapter_emba：非空 emba_error.log → partial + EMBA_ERROR_LOG",
          rr_er.returncode == 0 and d_er.get("status") == "partial"
          and "EMBA_ERROR_LOG" in er_codes,
          f"rc={rr_er.returncode} codes={er_codes}")
    er_stage = [f for f in d_er.get("facts") or []
                if (f.get("value") or {}).get("source") == "emba_error"]
    check("adapter_emba：错误日志事实仍是 static-discovery，并带失败标记",
          len(er_stage) == 1
          and (er_stage[0].get("value") or {}).get("observation") == "static-discovery"
          and (er_stage[0].get("value") or {}).get("failure") is True
          and (er_stage[0].get("value") or {}).get("error_lines") == 1
          and (d_er.get("counts") or {}).get("static-discovery") == 11,
          str(er_stage[0].get("value") if er_stage else None))

    rr_req, d_req, _ = _emba("require-ok", extra=["--require", "p99"])
    check("adapter_emba：--require 显式要求产物满足时记录 satisfied",
          rr_req.returncode == 0
          and (d_req.get("requirements") or {}).get("required") == ["p99"]
          and (d_req.get("requirements") or {}).get("satisfied") == ["p99"]
          and not (d_req.get("requirements") or {}).get("missing"),
          str(d_req.get("requirements")))
    logs_req = _copy23("logs-no-p99")
    os.remove(os.path.join(logs_req, "csv_logs", "p99_prepare_analyzer.csv"))
    rr_rm, d_rm, _ = _emba("require-missing", logs_req, ["--require", "p99"])
    rm_codes = [e.get("code") for e in d_rm.get("errors") or []]
    check("adapter_emba：--require 的产物缺失 → failed + MISSING_REQUIRED_ARTIFACT",
          rr_rm.returncode == 1 and d_rm.get("status") == "failed"
          and "MISSING_REQUIRED_ARTIFACT" in rm_codes
          and (d_rm.get("requirements") or {}).get("missing") == ["p99"],
          f"rc={rr_rm.returncode} codes={rm_codes}")
    rr_rb, _, _ = _emba("require-bad", extra=["--require", "nope"])
    check("adapter_emba：--require 未知角色 → rc2 BAD_REQUIRE，不静默忽略",
          rr_rb.returncode == 2 and "BAD_REQUIRE" in rr_rb.stderr,
          f"rc={rr_rb.returncode} err={rr_rb.stderr.strip()[:120]}")

    ws23 = os.path.join(q23, "board")
    run([BOARD, "init", "--workspace", ws23, "--run-id", RUN23,
         "--firmware-sha256", FW23])
    imp1 = run([BOARD, "import", "--workspace", ws23,
                "--emba", emba_ok])
    rep1 = _pj(imp1.stdout)
    imp2 = run([BOARD, "import", "--workspace", ws23,
                "--emba", emba_ok])
    rep2 = _pj(imp2.stdout)
    item1 = (rep1.get("items") or {}).get("emba") or {}
    item2 = (rep2.get("items") or {}).get("emba") or {}
    check("黑板：EMBA 产物按 evidence→fact 导入，计数与适配器一致",
          imp1.returncode == 0
          and ((item1.get("evidence") or {}).get("added") == 13)
          and ((item1.get("facts") or {}).get("added") == 13),
          f"rc={imp1.returncode} item={item1}")
    check("黑板：重复导入 EMBA 产物全部去重，不重复落盘",
          imp2.returncode == 0
          and ((item2.get("evidence") or {}).get("duplicates") == 13)
          and ((item2.get("facts") or {}).get("duplicates") == 13),
          f"rc={imp2.returncode} item={item2}")
    st23 = _r23(os.path.join(ws23, "audit-board.json"))
    fact_types23 = {f.get("type") for f in st23.get("facts") or []}
    check("黑板：三类观察以不同 Fact.type 共存，verify 通过",
          {"service", "runtime-process", "port-response"} <= fact_types23
          and (st23.get("counters") or {}).get("facts") == 13
          and run([BOARD, "verify", "--workspace", ws23]).returncode == 0,
          str(sorted(fact_types23)))

    ws_bad = os.path.join(q23, "board-run-mismatch")
    run([BOARD, "init", "--workspace", ws_bad, "--run-id", "RUN-OTHER",
         "--firmware-sha256", FW23])
    rr_bad = run([BOARD, "import", "--workspace", ws_bad, "--emba", emba_ok])
    check("黑板：EMBA 产物的 run_id 与黑板不一致 → RUN_MISMATCH（rc1）",
          rr_bad.returncode == 1 and "RUN_MISMATCH" in rr_bad.stderr,
          f"rc={rr_bad.returncode} err={rr_bad.stderr.strip()[:120]}")
    ws_fail = os.path.join(q23, "board-emba-failed")
    run([BOARD, "init", "--workspace", ws_fail, "--run-id", RUN23,
         "--firmware-sha256", FW23])
    rr_fail = run([BOARD, "import", "--workspace", ws_fail, "--emba", emba_nf])
    check("黑板：status=failed 的 EMBA 产物拒绝导入（EMBA_FAILED，rc1）",
          rr_fail.returncode == 1 and "EMBA_FAILED" in rr_fail.stderr,
          f"rc={rr_fail.returncode} err={rr_fail.stderr.strip()[:120]}")

    bad_obs = json.loads(json.dumps(d23))
    for row in bad_obs.get("facts") or []:
        if row.get("type") == "service":
            row["value"]["observation"] = "runtime-process"
            break
    bad_obs_path = _w23("bad-observation.json", bad_obs)
    rr_bo = run([CONTRACTS, "--kind", "emba-import", "--file", bad_obs_path])
    check("contracts.py：把静态服务改写成运行进程 → OBSERVATION_MISMATCH",
          rr_bo.returncode == 1 and "OBSERVATION_MISMATCH" in rr_bo.stdout,
          f"rc={rr_bo.returncode}")

    bad_req = json.loads(json.dumps(d23))
    bad_req["requirements"] = {"required": ["p99"], "satisfied": [],
                               "missing": ["p99"]}
    bad_req_path = _w23("bad-requirements.json", bad_req)
    rr_br = run([CONTRACTS, "--kind", "emba-import", "--file", bad_req_path])
    check("contracts.py：requirements 声称缺失却仍 parsed → REQUIREMENTS_INCONSISTENT",
          rr_br.returncode == 1
          and "REQUIREMENTS_INCONSISTENT" in rr_br.stdout,
          f"rc={rr_br.returncode}")

    print("\n[24/40] emu_plan.py / emu_run.py — M4 计划、沙箱执行与结果分类")
    EMUPLAN = os.path.join(HERE, "emu_plan.py")
    EMURUN = os.path.join(HERE, "emu_run.py")
    q24 = os.path.join(base, "m4")
    fw24 = os.path.join(q24, "fw")
    rootfs24 = os.path.join(fw24, "rootfs")
    os.makedirs(os.path.join(rootfs24, "bin"), exist_ok=True)
    os.makedirs(os.path.join(rootfs24, "sbin"), exist_ok=True)
    os.makedirs(os.path.join(rootfs24, "etc"), exist_ok=True)
    os.makedirs(os.path.join(fw24, "boot"), exist_ok=True)
    build_elf(os.path.join(rootfs24, "bin", "sh"), etype=2, nx=True,
              relro=True, canary=False, machine=8)
    os.chmod(os.path.join(rootfs24, "bin", "sh"), 0o755)
    kernel24 = os.path.join(fw24, "boot", "vmlinux")
    with open(kernel24, "wb") as fh:
        fh.write(b"not a real kernel image\n")
    image24 = os.path.join(fw24, "rootfs.img")
    with open(image24, "wb") as fh:
        fh.truncate(4 * 1024 * 1024)
        fh.seek(1080)
        fh.write(b"\x53\xef")
    RUN24 = "RUN-M4-24"
    INTENT24 = "INTENT-M4-24"
    FW24 = "c" * 64

    def _w24(name: str, obj) -> str:
        path = os.path.join(q24, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(obj, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        return path

    def _r24(path: str):
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def _plan24(out: str, extra=None):
        return run([EMUPLAN, "--rootfs", rootfs24, "--firmware-root", fw24,
                    "--kernel", kernel24, "--image-out", image24,
                    "--arch", "mipsel", "--init", "/bin/sh",
                    "--json", out, "--quiet"] + list(extra or []))

    plan0_path = os.path.join(q24, "plan-no-run.json")
    rr_plan = _plan24(plan0_path)
    plan0 = _r24(plan0_path)
    check("emu_plan：合成 rootfs/内核/ext2 镜像生成 ready 计划",
          rr_plan.returncode == 0 and plan0.get("status") == "ready"
          and not plan0.get("blockers"),
          f"rc={rr_plan.returncode} status={plan0.get('status')} "
          f"blockers={plan0.get('blockers')}")
    check("emu_plan：ready 计划通过 emulation-plan 契约",
          run([CONTRACTS, "--kind", "emulation-plan",
               "--file", plan0_path]).returncode == 0)
    check("emu_plan：QEMU argv 固定 serial=/out/serial.log、-snapshot 与 -kernel",
          (plan0.get("qemu") or {}).get("machine") == "malta"
          and "file:/out/serial.log" in ((plan0.get("qemu") or {}).get("argv") or [])
          and "-snapshot" in ((plan0.get("qemu") or {}).get("argv") or [])
          and "-kernel" in ((plan0.get("qemu") or {}).get("argv") or []),
          str((plan0.get("qemu") or {}).get("argv")))
    check("emu_plan：已有 ext2 镜像时不再要求重建",
          (plan0.get("image") or {}).get("exists") is True
          and (plan0.get("image") or {}).get("fs") == "ext2"
          and not (plan0.get("build") or {}).get("required"),
          str(plan0.get("image")))
    plan_md = os.path.join(q24, "plan.md")
    rr_md = run([EMUPLAN, "--rootfs", rootfs24, "--firmware-root", fw24,
                 "--kernel", kernel24, "--image-out", image24,
                 "--arch", "mipsel", "--init", "/bin/sh",
                 "--md", plan_md, "--quiet"])
    check("emu_plan：--md 写出中文计划，说明计划成功不等于仿真成功",
          rr_md.returncode == 0 and os.path.isfile(plan_md)
          and "不证明启动一定成功" in open(plan_md, encoding="utf-8").read(),
          f"rc={rr_md.returncode}")

    rr_chk = run([EMURUN, "--plan", plan0_path, "--check"])
    check("emu_run：--check 缺 run/intent/固件哈希 → rc3，不执行 QEMU",
          rr_chk.returncode == 3
          and "RUN_ID_MISSING" in rr_chk.stderr
          and "INTENT_ID_MISSING" in rr_chk.stderr,
          f"rc={rr_chk.returncode} err={rr_chk.stderr.strip()[:180]}")

    plan1_path = os.path.join(q24, "plan.json")
    _plan24(plan1_path, ["--run-id", RUN24, "--intent-id", INTENT24,
                         "--firmware-sha256", FW24])
    plan1 = _r24(plan1_path)
    rr_ready = run([EMURUN, "--plan", plan1_path, "--check"])
    check("emu_run：--check 对完整计划返回 rc0",
          rr_ready.returncode == 0 and "[ready]" in rr_ready.stdout,
          f"rc={rr_ready.returncode}")

    stale = json.loads(json.dumps(plan1))
    stale["image"]["sha256"] = "0" * 64
    stale_path = _w24("plan-stale.json", stale)
    rr_stale = run([EMURUN, "--plan", stale_path, "--check"])
    check("emu_run：镜像哈希与计划不符 → rc3 IMAGE_HASH_MISMATCH",
          rr_stale.returncode == 3 and "IMAGE_HASH_MISMATCH" in rr_stale.stderr,
          f"rc={rr_stale.returncode} err={rr_stale.stderr.strip()[:180]}")

    blocked_out = os.path.join(q24, "blocked-out")
    blocked_json = os.path.join(q24, "blocked.json")
    rr_blocked = run([EMURUN, "--plan", plan0_path, "--out", blocked_out,
                      "--json", blocked_json, "--quiet"])
    blocked = _r24(blocked_json)
    check("emu_run：计划复核失败仍写 BLOCKED 结果，且没有启动沙箱",
          rr_blocked.returncode == 3 and blocked.get("status") == "BLOCKED"
          and (blocked.get("failure") or {}).get("category") == "plan-blocked"
          and not os.path.exists(os.path.join(blocked_out, "sandbox-run.json")),
          f"rc={rr_blocked.returncode} status={blocked.get('status')}")

    fake = os.path.join(q24, "fake_sandbox.py")
    FAKE24 = r'''import argparse, json, os, sys
ap = argparse.ArgumentParser()
ap.add_argument("--out", required=True)
ap.add_argument("--json", required=True)
ap.add_argument("--md", default="")
ap.add_argument("--image", default="")
ap.add_argument("--mode", default="sandbox")
ap.add_argument("--cmd", default="")
a, _ = ap.parse_known_args()
here = os.path.dirname(os.path.abspath(__file__))
mode = open(os.path.join(here, "mode.txt"), encoding="utf-8").read().strip()
texts = {
    "success": "Linux version 5.10.0 (builder@x)\nconsole [ttyS0] enabled\nFreeing unused kernel memory: 1024K\nPlease press Enter to activate this console\n",
    "panic": "Linux version 5.10.0 (builder@x)\nKernel panic - not syncing: VFS: Unable to mount root fs on unknown-block(0,0)\n",
    "partial": "Linux version 5.10.0 (builder@x)\nFreeing unused kernel memory: 1024K\n",
    "empty": "",
    "kernel-format": "",
}
stderrs = {
    "kernel-format": "qemu-system-mips: could not load kernel '/firmware/vmlinux': The image is not ELF\n",
}
os.makedirs(a.out, exist_ok=True)
with open(os.path.join(a.out, "serial.log"), "w", encoding="utf-8", newline="\n") as fh:
    fh.write(texts.get(mode, ""))
doc = {"schema": "sandbox-run/1.1", "tool": "sandbox_run.py", "version": "1.1",
       "mode": "sandbox", "host_fallback": False, "image": a.image,
       "command": a.cmd, "exit_code": 0, "timed_out": False, "ok": True,
       "stderr_head": stderrs.get(mode, ""),
       "admission": {"decision": "admitted"},
       "started_at": "2026-01-01T00:00:00Z",
       "finished_at": "2026-01-01T00:00:01Z"}
with open(a.json, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(doc, fh, ensure_ascii=False)
if a.md:
    with open(a.md, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("# fake sandbox\n")
sys.exit(0)
'''
    with open(fake, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(FAKE24)

    def _mode24(name: str) -> None:
        with open(os.path.join(q24, "mode.txt"), "w",
                  encoding="utf-8", newline="\n") as fh:
            fh.write(name + "\n")

    def _emu24(name: str, mode: str):
        _mode24(mode)
        out = os.path.join(q24, "out-" + name)
        res_path = os.path.join(q24, "result-" + name + ".json")
        md_path = os.path.join(q24, "result-" + name + ".md")
        rr = run([EMURUN, "--plan", plan1_path, "--out", out,
                  "--timeout", "5", "--sandbox-script", fake,
                  "--json", res_path, "--md", md_path, "--quiet"])
        return rr, _r24(res_path), res_path, md_path

    rr_ok, res_ok, ok_path, ok_md = _emu24("success", "success")
    check("emu_run：串口出现 console-ready → SUCCESS（rc0），超时记录实际值",
          rr_ok.returncode == 0 and res_ok.get("status") == "SUCCESS"
          and (res_ok.get("resource_usage") or {}).get("timeout_s") == 5,
          f"rc={rr_ok.returncode} status={res_ok.get('status')} "
          f"usage={res_ok.get('resource_usage')}")
    check("emu_run：成功结果通过 emulation-result 契约",
          run([CONTRACTS, "--kind", "emulation-result",
               "--file", ok_path]).returncode == 0)
    env24 = res_ok.get("environment") or {}
    check("emu_run：结果记录 sandbox 模式且 host_fallback=false",
          env24.get("mode") == "sandbox"
          and env24.get("host_fallback") is False
          and env24.get("sandbox_mode") == "sandbox",
          str(env24))
    check("emu_run：仿真观察不升级为漏洞结论",
          res_ok.get("evidence_refs") == []
          and "finding" not in res_ok
          and all(o.get("type") == "emulation"
                  for o in res_ok.get("observations") or []),
          str(res_ok.get("observations")))
    check("emu_run：产物含串口与沙箱报告，Markdown 明确不是漏洞结论",
          any("serial.log" in str(a.get("path"))
              for a in res_ok.get("artifacts") or [])
          and os.path.isfile(ok_md)
          and "不是漏洞结论" in open(ok_md, encoding="utf-8").read(),
          f"artifacts={len(res_ok.get('artifacts') or [])}")

    rr_panic, res_panic, panic_path, _ = _emu24("panic", "panic")
    check("emu_run：VFS 挂载失败优先归类为 rootfs-mount（rc1 FAILED）",
          rr_panic.returncode == 1 and res_panic.get("status") == "FAILED"
          and (res_panic.get("failure") or {}).get("category") == "rootfs-mount"
          and run([CONTRACTS, "--kind", "emulation-result",
                   "--file", panic_path]).returncode == 0,
          f"rc={rr_panic.returncode} failure={res_panic.get('failure')}")

    rr_part, res_part, part_path, _ = _emu24("partial", "partial")
    check("emu_run：只有内核启动日志 → PARTIAL，并列出未覆盖内容",
          rr_part.returncode == 1 and res_part.get("status") == "PARTIAL"
          and res_part.get("limitations")
          and run([CONTRACTS, "--kind", "emulation-result",
                   "--file", part_path]).returncode == 0,
          f"rc={rr_part.returncode} status={res_part.get('status')}")

    rr_empty, res_empty, empty_path, _ = _emu24("empty", "empty")
    check("emu_run：串口为空 → FAILED boot-no-output（rc1）",
          rr_empty.returncode == 1 and res_empty.get("status") == "FAILED"
          and (res_empty.get("failure") or {}).get("category") == "boot-no-output"
          and run([CONTRACTS, "--kind", "emulation-result",
                   "--file", empty_path]).returncode == 0,
          f"rc={rr_empty.returncode} failure={res_empty.get('failure')}")

    rr_kf, res_kf, kf_path, _ = _emu24("kernel-format", "kernel-format")
    check("emu_run：QEMU 拒绝非 ELF 内核 → kernel-format（rc1 FAILED）",
          rr_kf.returncode == 1 and res_kf.get("status") == "FAILED"
          and (res_kf.get("failure") or {}).get("category") == "kernel-format"
          and (res_kf.get("failure") or {}).get("retryable") is False
          and run([CONTRACTS, "--kind", "emulation-result",
                   "--file", kf_path]).returncode == 0,
          f"rc={rr_kf.returncode} failure={res_kf.get('failure')}")

    check("emu_run：每次执行都重新运行沙箱，不复用上一次结果",
          (res_ok.get("emulation_id") != res_panic.get("emulation_id"))
          and (res_panic.get("emulation_id") != res_part.get("emulation_id")),
          f"{res_ok.get('emulation_id')} / {res_panic.get('emulation_id')}")

    SERVICE_SELFTEST = os.path.join(HERE, "emu_service_selftest.py")
    rr_service = run([SERVICE_SELFTEST])
    check("emu_service_selftest：服务级运行记录与黑板回写",
          rr_service.returncode == 0
          and "[emu_service_selftest]" in rr_service.stdout,
          f"rc={rr_service.returncode} out={rr_service.stdout[-180:]}")

    print("\n[25/40] adapter_qiling.py — 计划、事件过滤、证据归一化与黑板导入")
    ADAPTERQ = os.path.join(HERE, "adapter_qiling.py")
    q25 = os.path.join(base, "qiling25")
    fw25 = os.path.join(q25, "fw")
    rootfs25 = os.path.join(fw25, "rootfs")
    os.makedirs(os.path.join(rootfs25, "usr", "sbin"), exist_ok=True)
    tgt25 = os.path.join(rootfs25, "usr", "sbin", "httpd")
    with open(tgt25, "wb") as fh:
        fh.write(b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
                 + struct.pack("<HHIIIIIHHHHHH", 2, 8, 1, 0, 52, 0, 0,
                               52, 32, 0, 0, 0, 0))
    os.chmod(tgt25, 0o755)
    RUN25 = "RUN-QL-25"
    INTENT25 = "INTENT-QL-25"
    FW25 = "d" * 64

    def _w25(name: str, obj) -> str:
        path = os.path.join(q25, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(obj, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        return path

    def _r25(path: str):
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def _qplan25(name: str, marker: bool = True):
        out = os.path.join(q25, name + ".json")
        args = [ADAPTERQ, "plan", "--target", tgt25, "--firmware-root", fw25,
                "--rootfs", rootfs25, "--run-id", RUN25,
                "--intent-id", INTENT25, "--firmware-sha256", FW25,
                "--json", out, "--quiet"]
        if marker:
            args += ["--trigger-marker", "MAGIC"]
        rr = run(args)
        return rr, _r25(out), out

    rr_plan25, plan25, plan25_path = _qplan25("plan")
    check("adapter_qiling：合成 MIPS rootfs 生成 ready 计划，过滤标记写入 filters",
          rr_plan25.returncode == 0 and plan25.get("status") == "ready"
          and (plan25.get("filters") or {}).get("trigger_markers") == ["MAGIC"]
          and str(plan25.get("plan_id") or "").startswith("QPL-"),
          f"rc={rr_plan25.returncode} plan={plan25.get('plan_id')}")
    check("adapter_qiling：ready 计划通过 qiling-plan 契约",
          run([CONTRACTS, "--kind", "qiling-plan",
               "--file", plan25_path]).returncode == 0)

    rr_nomark, plan_nomark, _ = _qplan25("plan-no-marker", marker=False)
    nomark_codes = [b.get("code") for b in plan_nomark.get("blockers") or []]
    check("adapter_qiling：没有 trigger_marker → blocked + TRIGGER_MARKERS_MISSING（rc3）",
          rr_nomark.returncode == 3 and plan_nomark.get("status") == "blocked"
          and "TRIGGER_MARKERS_MISSING" in nomark_codes,
          f"rc={rr_nomark.returncode} codes={nomark_codes}")

    events25 = os.path.join(q25, "events.jsonl")
    raw25 = [
        {"seq": 1, "mechanism": "syscall", "hook": "connect", "phase": "enter",
         "args": {"addr": "10.0.0.1"}},
        {"seq": 2, "mechanism": "api", "hook": "system", "phase": "enter",
         "args": {"command": "MAGIC reboot"}},
        {"seq": 3, "mechanism": "syscall", "hook": "execve", "phase": "enter",
         "args": {"pathname": "/bin/sh"}, "classified_as": "sink-hit"},
        {"seq": 4, "mechanism": "api", "hook": "system", "phase": "enter",
         "args": {"command": "ls"}, "classified_as": "sink-hit"},
    ]
    with open(events25, "w", encoding="utf-8", newline="\n") as fh:
        for row in raw25:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    empty25 = os.path.join(q25, "empty.jsonl")
    with open(empty25, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("")

    def _parse25(name: str, sandbox: str = "", runner: str = "",
                 events: str = ""):
        out = os.path.join(q25, name + ".json")
        args = [ADAPTERQ, "parse", "--plan", plan25_path,
                "--events", events or events25, "--json", out, "--quiet"]
        if sandbox:
            args += ["--sandbox", sandbox]
        if runner:
            args += ["--runner", runner]
        rr = run(args)
        return rr, _r25(out), out

    rr_q, qdoc, qdoc_path = _parse25("import")
    qevents = qdoc.get("events") or []
    sink25 = [e for e in qevents if e.get("classified_as") == "sink-hit"]
    observed25 = [e for e in qevents if e.get("classified_as") == "observed"]
    check("adapter_qiling：只有 sink_hook 且命中 trigger_marker 才升级为 sink-hit",
          rr_q.returncode == 0 and len(sink25) == 1
          and sink25[0].get("hook") == "system"
          and sink25[0].get("trigger") is True
          and len(observed25) == 3,
          f"rc={rr_q.returncode} sink={len(sink25)} observed={len(observed25)}")
    check("adapter_qiling：普通 connect() 与无标记 system 只记 observed，不生成漏洞证据",
          all(e.get("trigger") is False for e in observed25 if e.get("hook") == "connect")
          and len(qdoc.get("result", {}).get("evidence_refs") or []) == 1
          and (qdoc.get("result", {}).get("evidence_refs") or [""])[0].startswith("E-QL-EVT-"),
          str(qdoc.get("result", {}).get("evidence_refs")))
    check("adapter_qiling：runner 自报 sink-hit 但未命中标记 → 降级并写 warning",
          (qdoc.get("counts") or {}).get("sink_hits") == 1
          and any("已降级为 observed" in x for x in qdoc.get("limitations") or []),
          str(qdoc.get("counts")))
    check("adapter_qiling：SUCCESS 只是执行完成，导入包仍为 partial（有降级警告）",
          (qdoc.get("result") or {}).get("status") == "SUCCESS"
          and qdoc.get("status") == "partial",
          f"result={(qdoc.get('result') or {}).get('status')} doc={qdoc.get('status')}")
    check("contracts.py：qiling-import 通过契约校验",
          run([CONTRACTS, "--kind", "qiling-import",
               "--file", qdoc_path]).returncode == 0)

    sink_path = _w25("event-sink.json", sink25[0])
    check("contracts.py：sink-hit 事件通过 qiling-event 契约",
          run([CONTRACTS, "--kind", "qiling-event",
               "--file", sink_path]).returncode == 0)
    bad_sink = json.loads(json.dumps(sink25[0]))
    bad_sink["trigger"] = False
    bad_sink_path = _w25("event-bad-sink.json", bad_sink)
    rr_bs = run([CONTRACTS, "--kind", "qiling-event", "--file", bad_sink_path])
    check("contracts.py：sink-hit 缺 trigger=true → 契约拒绝",
          rr_bs.returncode == 1 and "trigger" in rr_bs.stdout,
          f"rc={rr_bs.returncode}")
    bad_obs = json.loads(json.dumps(observed25[0]))
    bad_obs["trigger"] = True
    bad_obs_path = _w25("event-bad-observed.json", bad_obs)
    rr_bo = run([CONTRACTS, "--kind", "qiling-event", "--file", bad_obs_path])
    check("contracts.py：observed 不得声称 trigger=true",
          rr_bo.returncode == 1 and "trigger" in rr_bo.stdout,
          f"rc={rr_bo.returncode}")

    sandbox_host = _w25("sandbox-host.json", {
        "mode": "host", "host_fallback": True, "exit_code": 0,
        "timed_out": False})
    rr_host, qhost, _ = _parse25("host-fallback", sandbox=sandbox_host,
                                  events=empty25)
    check("adapter_qiling：sandbox 报告 host_fallback → BLOCKED，拒绝宿主机结果（rc3）",
          rr_host.returncode == 3 and (qhost.get("result") or {}).get("status") == "BLOCKED"
          and (qhost.get("result") or {}).get("failure", {}).get("category")
          == "policy-blocked",
          f"rc={rr_host.returncode} status={(qhost.get('result') or {}).get('status')}")
    sandbox_timeout = _w25("sandbox-timeout.json", {
        "mode": "sandbox", "host_fallback": False, "exit_code": 124,
        "timed_out": True})
    rr_to, qto, _ = _parse25("timeout", sandbox=sandbox_timeout,
                              events=empty25)
    check("adapter_qiling：沙箱超时 → TIMED_OUT（rc124），与 FAILED 区分",
          rr_to.returncode == 124
          and (qto.get("result") or {}).get("status") == "TIMED_OUT"
          and (qto.get("result") or {}).get("failure", {}).get("retryable") is True,
          f"rc={rr_to.returncode} status={(qto.get('result') or {}).get('status')}")
    runner_bad = _w25("runner-bad.json", {
        "ok": False, "exit_code": 1,
        "error": {"category": "crash", "message": "target crashed",
                  "retryable": False}})
    sandbox_fail = _w25("sandbox-fail.json", {
        "mode": "sandbox", "host_fallback": False, "exit_code": 1,
        "timed_out": False})
    rr_fail, qfail, _ = _parse25("runner-fail", sandbox=sandbox_fail,
                                  runner=runner_bad,
                                  events=empty25)
    check("adapter_qiling：runner 报告失败 → FAILED（rc1），failure 可回溯",
          rr_fail.returncode == 1
          and (qfail.get("result") or {}).get("status") == "FAILED"
          and (qfail.get("result") or {}).get("failure", {}).get("category") == "crash",
          f"rc={rr_fail.returncode} status={(qfail.get('result') or {}).get('status')}")

    runner_hook_non = _w25("runner-hook-non-sink.json", {
        "ok": True, "status": "completed", "exit_code": 0, "event_count": 0,
        "hook_errors": [{"hook": "getenv", "mechanism": "api",
                         "error": "TypeError: symbol not found"}],
        "error": None})
    rr_hn, qhn, _ = _parse25("hook-non-sink", runner=runner_hook_non,
                              events=empty25)
    hlim = " ".join(qhn.get("limitations") or [])
    check("adapter_qiling：非 sink Hook 未安装只记 limitation，不伪造 failure 事件",
          rr_hn.returncode == 0
          and (qhn.get("result") or {}).get("status") == "SUCCESS"
          and (qhn.get("counts") or {}).get("failure_events") == 0
          and "getenv" in hlim and "跳过" in hlim,
          f"rc={rr_hn.returncode} status={(qhn.get('result') or {}).get('status')} counts={qhn.get('counts')}")

    runner_hook_sink = _w25("runner-hook-sink.json", {
        "ok": True, "status": "completed", "exit_code": 0, "event_count": 0,
        "hook_errors": [{"hook": "system", "mechanism": "api",
                         "error": "TypeError: symbol not found"}],
        "error": None})
    rr_hs, qhs, _ = _parse25("hook-sink", runner=runner_hook_sink,
                              events=empty25)
    check("adapter_qiling：声明的 sink Hook 未安装 → PARTIAL，不冒充完整覆盖",
          rr_hs.returncode == 1
          and (qhs.get("result") or {}).get("status") == "PARTIAL"
          and qhs.get("status") == "partial"
          and any("sink hook" in x for x in qhs.get("limitations") or []),
          f"rc={rr_hs.returncode} status={(qhs.get('result') or {}).get('status')} doc={qhs.get('status')}")

    ws25 = os.path.join(q25, "board")
    run([BOARD, "init", "--workspace", ws25, "--run-id", RUN25,
         "--firmware-sha256", FW25])
    ev_boot = _w25("boot-evidence.json", {
        "schema": "evidence/1.1", "evidence_id": "E-BOOT-25",
        "run_id": RUN25, "firmware_sha256": FW25, "type": "static",
        "observed_at": "2026-11-01T00:00:00Z", "status": "parsed",
        "source": {"type": "manual", "tool": "selftest", "path": tgt25},
    })
    fact_boot = _w25("boot-fact.json", {
        "schema": "fact/1.0", "fact_id": "F-BOOT-25", "run_id": RUN25,
        "firmware_sha256": FW25, "type": "firmware",
        "observed_at": "2026-11-01T00:00:00Z", "value": {"id": "FW-25"},
        "evidence_refs": ["E-BOOT-25"],
        "source": {"type": "manual", "tool": "selftest"},
    })
    intent25 = _w25("intent.json", {
        "schema": "intent/1.0", "intent_id": INTENT25, "run_id": RUN25,
        "firmware_sha256": FW25, "type": "emulation", "status": "open",
        "from": ["F-BOOT-25"], "description": "验证 httpd 的命令注入路径",
        "dedupe_key": "intent-ql-25", "creator": "selftest",
        "created_at": "2026-11-01T00:00:00Z", "target": tgt25,
    })
    for path, kind in ((ev_boot, "evidence"), (fact_boot, "fact"),
                       (intent25, "intent")):
        run([BOARD, "add", "--workspace", ws25, "--kind", kind,
             "--file", path])
    imp1 = run([BOARD, "import", "--workspace", ws25, "--qiling", qdoc_path])
    rep1 = _pj(imp1.stdout)
    item1 = (rep1.get("items") or {}).get("qiling") or {}
    imp2 = run([BOARD, "import", "--workspace", ws25, "--qiling", qdoc_path])
    rep2 = _pj(imp2.stdout)
    item2 = (rep2.get("items") or {}).get("qiling") or {}
    check("黑板：Qiling 产物按 evidence→fact→EmulationResult 导入",
          imp1.returncode == 0
          and ((item1.get("evidence") or {}).get("added") == 3)
          and ((item1.get("facts") or {}).get("added") == 3)
          and ((item1.get("result") or {}).get("status") == "SUCCESS"),
          f"rc={imp1.returncode} item={item1}")
    check("黑板：重复导入 Qiling 产物全部去重，revision 不增长",
          imp2.returncode == 0
          and ((item2.get("evidence") or {}).get("duplicates") == 3)
          and ((item2.get("facts") or {}).get("duplicates") == 3)
          and ((item2.get("result") or {}).get("duplicate") is True),
          f"rc={imp2.returncode} item={item2}")
    st25 = _r25(os.path.join(ws25, "audit-board.json"))
    results25 = st25.get("emulation_results") or []
    check("黑板：Qiling 结果绑定 Intent 与固件，verify 通过",
          len(results25) == 1
          and results25[0].get("intent_id") == INTENT25
          and results25[0].get("firmware_sha256") == FW25
          and run([BOARD, "verify", "--workspace", ws25]).returncode == 0,
          f"results={len(results25)}")

    ws_missing = os.path.join(q25, "board-no-intent")
    run([BOARD, "init", "--workspace", ws_missing, "--run-id", RUN25,
         "--firmware-sha256", FW25])
    rr_mi = run([BOARD, "import", "--workspace", ws_missing,
                 "--qiling", qdoc_path])
    check("黑板：Intent 不在黑板时拒绝导入 Qiling 结果（QILING_INTENT_MISSING）",
          rr_mi.returncode == 1 and "QILING_INTENT_MISSING" in rr_mi.stderr,
          f"rc={rr_mi.returncode} err={rr_mi.stderr.strip()[:120]}")
    ws_run = os.path.join(q25, "board-run-mismatch")
    run([BOARD, "init", "--workspace", ws_run, "--run-id", "RUN-OTHER",
         "--firmware-sha256", FW25])
    rr_rm = run([BOARD, "import", "--workspace", ws_run,
                 "--qiling", qdoc_path])
    check("黑板：Qiling 产物 run_id 与黑板不一致 → RUN_MISMATCH（rc1）",
          rr_rm.returncode == 1 and "RUN_MISMATCH" in rr_rm.stderr,
          f"rc={rr_rm.returncode} err={rr_rm.stderr.strip()[:120]}")

    bad_host = json.loads(json.dumps(qdoc))
    bad_host["execution"]["host_fallback"] = True
    bad_host_path = _w25("import-host.json", bad_host)
    rr_bh = run([CONTRACTS, "--kind", "qiling-import", "--file", bad_host_path])
    check("contracts.py：qiling-import 禁止 host_fallback=true",
          rr_bh.returncode == 1 and "宿主机" in rr_bh.stdout,
          f"rc={rr_bh.returncode}")

    FUZZ_SELFTEST = os.path.join(HERE, "fuzz_selftest.py")
    rr_fuzz = run([FUZZ_SELFTEST])
    check("fuzz_selftest：fuzz runner、结果契约、降级路径与黑板回写",
          rr_fuzz.returncode == 0 and "[fuzz_selftest]" in rr_fuzz.stdout,
          f"rc={rr_fuzz.returncode} out={rr_fuzz.stdout[-180:]}")
    print("\n[26/40] board_scheduler.py — Fact→Intent、准入、重试、回写与阶段回退")
    SCHED = os.path.join(HERE, "board_scheduler.py")
    MA_SELFTEST = os.path.join(HERE, "multiagent_selftest.py")
    s26 = os.path.join(base, "scheduler26")
    os.makedirs(s26, exist_ok=True)
    RUN26 = "RUN-M7-26"
    FW26 = "e" * 64
    TGT26 = "f" * 64

    def _w26(name: str, obj) -> str:
        path = os.path.join(s26, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(obj, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        return path

    def _r26(path: str):
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def _s26(*extra):
        rr = run([SCHED] + list(extra))
        return rr, _pj(rr.stdout)

    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    from board_scheduler import readiness as _readiness26
    check("scheduler：依赖 Intent 被取消 → BLOCKED，不永久 WAITING",
          _readiness26({"depends_on": ["I-DEP"]},
                       {"I-DEP": {"status": "cancelled"}})
          == ("BLOCKED", "DEPENDENCY_CANCELLED:I-DEP"))

    rules26 = _w26("rules.json", {
        "schema": "scheduler-rules/1.0", "version": "selftest",
        "rules": [{
            "id": "R-TEST-SERVICE", "version": "1",
            "when": {"fact_type": "service", "value_present": ["port"]},
            "intent": {"type": "dynamic-validation",
                       "description": "验证 {value.name}:{value.port}",
                       "target": "{target}", "priority": 50,
                       "params": {"port": "{value.port}"},
                       "timeout_seconds": 120, "max_retries": 1},
        }],
    })
    check("contracts.py：scheduler-rules 合法样本通过",
          run([CONTRACTS, "--kind", "scheduler-rules", "--file", rules26]).returncode == 0)
    bad_rules = _w26("rules-bad.json", {
        "schema": "scheduler-rules/1.0",
        "rules": [{"id": "R-BAD", "version": "1",
                   "when": {"fact_type": "service", "bogus": True},
                   "intent": {"type": "dynamic-validation",
                              "description": "x", "target": "{target}"}}],
    })
    rr_br = run([CONTRACTS, "--kind", "scheduler-rules", "--file", bad_rules])
    check("contracts.py：规则 when 含未知键 → 拒绝",
          rr_br.returncode == 1 and "UNKNOWN_FIELD" in rr_br.stdout,
          f"rc={rr_br.returncode}")

    result26 = {
        "schema": "scheduler-result/1.1", "intent_id": "I-26",
        "run_id": RUN26, "firmware_sha256": FW26, "status": "SUCCESS",
        "worker": "contracts-worker", "attempt": 1,
        "lease_id": "L-1-" + "a" * 32,
        "finished_at": "2026-11-05T00:01:00Z",
        "evidence": [{"schema": "evidence/1.1", "evidence_id": "E-26",
                      "run_id": RUN26, "firmware_sha256": FW26,
                      "type": "dynamic", "observed_at": "2026-11-05T00:00:30Z",
                      "status": "parsed",
                      "source": {"type": "dynamic", "tool": "sandbox"},
                      "event": {"type": "execve", "trigger": True}}],
        "facts": [{"schema": "fact/1.0", "fact_id": "F-26", "run_id": RUN26,
                   "firmware_sha256": FW26, "type": "syscall",
                   "value": {"name": "execve"}, "evidence_refs": ["E-26"],
                   "source": {"type": "dynamic", "tool": "sandbox"},
                   "observed_at": "2026-11-05T00:00:30Z"}],
    }
    result26_path = _w26("result.json", result26)
    check("contracts.py：scheduler-result/1.1 合法样本（含 worker/attempt/lease_id）通过",
          run([CONTRACTS, "--kind", "scheduler-result",
               "--file", result26_path]).returncode == 0)
    legacy_result = json.loads(json.dumps(result26))
    legacy_result["schema"] = "scheduler-result/1.0"
    for _key in ("worker", "attempt", "lease_id"):
        legacy_result.pop(_key)
    legacy_path = _w26("result-legacy.json", legacy_result)
    check("contracts.py：旧 scheduler-result/1.0 仍可被校验器识别（回写由 complete 拒绝）",
          run([CONTRACTS, "--kind", "scheduler-result",
               "--file", legacy_path]).returncode == 0)
    for _label, _mutate in (
            ("缺 worker", lambda doc: doc.pop("worker")),
            ("缺 attempt", lambda doc: doc.pop("attempt")),
            ("缺 lease_id", lambda doc: doc.pop("lease_id")),
            ("attempt=0", lambda doc: doc.__setitem__("attempt", 0)),
    ):
        _broken = json.loads(json.dumps(result26))
        _mutate(_broken)
        _broken_path = _w26("result-broken.json", _broken)
        _rr_broken = run([CONTRACTS, "--kind", "scheduler-result",
                          "--file", _broken_path])
        check(f"contracts.py：scheduler-result/1.1 {_label} → 拒绝",
              _rr_broken.returncode == 1, f"rc={_rr_broken.returncode}")
    empty_result = json.loads(json.dumps(result26))
    empty_result["evidence"] = []
    empty_result["facts"] = []
    empty_result_path = _w26("result-empty.json", empty_result)
    rr_er = run([CONTRACTS, "--kind", "scheduler-result",
                 "--file", empty_result_path])
    check("contracts.py：SUCCESS 无 Evidence/Fact → RESULT_NO_OUTPUT",
          rr_er.returncode == 1 and "RESULT_NO_OUTPUT" in rr_er.stdout,
          f"rc={rr_er.returncode}")

    ws26 = os.path.join(s26, "board")
    run([BOARD, "init", "--workspace", ws26, "--run-id", RUN26,
         "--firmware-sha256", FW26])
    ev_svc = _w26("svc-evidence.json", {
        "schema": "evidence/1.1", "evidence_id": "E-SVC-26", "run_id": RUN26,
        "firmware_sha256": FW26, "type": "static",
        "observed_at": "2026-11-05T00:00:00Z", "status": "parsed",
        "source": {"type": "static", "tool": "selftest", "path": "etc/init.d/httpd"},
    })
    fact_svc_doc = {
        "schema": "fact/1.0", "fact_id": "F-SVC-26", "run_id": RUN26,
        "firmware_sha256": FW26, "type": "service",
        "value": {"name": "httpd", "port": 8080}, "evidence_refs": ["E-SVC-26"],
        "source": {"type": "static", "tool": "selftest"},
        "observed_at": "2026-11-05T00:00:00Z",
    }
    fact_svc = _w26("svc-fact.json", fact_svc_doc)
    run([BOARD, "add", "--workspace", ws26, "--kind", "evidence", "--file", ev_svc])
    run([BOARD, "add", "--workspace", ws26, "--kind", "fact", "--file", fact_svc])

    rr_p26, plan26 = _s26("plan", "--workspace", ws26, "--rules", rules26, "--write")
    created26 = plan26.get("created") or []
    check("scheduler：一个 Fact 生成可追溯 Intent（from/creator/provenance）",
          rr_p26.returncode == 0 and len(created26) == 1
          and created26[0].get("from") == ["F-SVC-26"]
          and str(created26[0].get("creator")) == "rule:R-TEST-SERVICE@1"
          and (created26[0].get("provenance") or {}).get("fact_ids") == ["F-SVC-26"],
          f"rc={rr_p26.returncode} created={len(created26)}")
    iid26 = created26[0].get("intent_id")
    st26 = _r26(os.path.join(ws26, "audit-board.json"))
    check("scheduler：Intent 经事件写入黑板且通过 intent 契约",
          any(i.get("intent_id") == iid26 for i in st26.get("intents") or [])
          and run([CONTRACTS, "--kind", "intent",
                   "--file", _w26("intent-board.json",
                                  next(i for i in st26["intents"]
                                       if i.get("intent_id") == iid26))]).returncode == 0)

    rev_before = st26.get("revision")
    rr_p26b, plan26b = _s26("plan", "--workspace", ws26, "--rules", rules26, "--write")
    st26b = _r26(os.path.join(ws26, "audit-board.json"))
    check("scheduler：重复评估只去重，不重复建任务、不增长 revision",
          rr_p26b.returncode == 0
          and (plan26b.get("counts") or {}).get("created") == 0
          and (plan26b.get("counts") or {}).get("deduped") == 1
          and st26b.get("revision") == rev_before,
          f"counts={plan26b.get('counts')} rev={rev_before}->{st26b.get('revision')}")

    rr_n26, next26 = _s26("next", "--workspace", ws26)
    check("scheduler：next 只列 READY，且带上依赖/优先级字段",
          rr_n26.returncode == 0 and next26.get("ready") == 1
          and (next26.get("intents") or [{}])[0].get("state") == "READY"
          and (next26.get("intents") or [{}])[0].get("intent_id") == iid26,
          f"rc={rr_n26.returncode} next={next26}")

    policy_tight = _w26("policy-tight.json", {
        "schema": "sandbox-policy/1.0", "max_timeout_s": 10})
    rr_deny, deny26 = _s26("claim", "--workspace", ws26, "--intent", iid26,
                           "--worker", "agent-26", "--policy", policy_tight)
    st_deny = _r26(os.path.join(ws26, "audit-board.json"))
    denied_state = next(i for i in st_deny["intents"] if i.get("intent_id") == iid26)
    check("scheduler：资源准入拒绝 → exit 5，Intent 仍为 open（不绕过限制）",
          rr_deny.returncode == 5 and deny26.get("code") == "RESOURCE_DENIED"
          and denied_state.get("status") == "open",
          f"rc={rr_deny.returncode} code={deny26.get('code')}")

    rr_c26, claim26 = _s26("claim", "--workspace", ws26, "--intent", iid26,
                           "--worker", "agent-26")
    lease26 = (claim26.get("lease") or {}).get("lease_id")
    check("scheduler：准入通过后领取，attempts=1、lease_id/fence 绑定第 1 次尝试",
          rr_c26.returncode == 0 and claim26.get("attempts") == 1
          and (claim26.get("lease") or {}).get("fence") == 1
          and re.fullmatch(r"L-1-[0-9a-f]{32}", lease26 or "") is not None,
          f"rc={rr_c26.returncode} lease={claim26.get('lease')}")

    fail26 = {"schema": "scheduler-result/1.1", "intent_id": iid26,
              "run_id": RUN26, "firmware_sha256": FW26, "status": "TIMED_OUT",
              "worker": "agent-26", "attempt": 1, "lease_id": lease26,
              "finished_at": "2026-11-05T00:02:00Z",
              "failure": {"code": "TIMEOUT", "message": "超时",
                          "category": "timeout", "retryable": True},
              "evidence": [{"schema": "evidence/1.1", "evidence_id": "E-FAIL-26",
                            "run_id": RUN26, "firmware_sha256": FW26,
                            "type": "dynamic", "observed_at": "2026-11-05T00:01:30Z",
                            "status": "failed", "limitations": ["执行超时"],
                            "source": {"type": "dynamic", "tool": "sandbox"},
                            "event": {"type": "execve", "trigger": False}}],
              "facts": [{"schema": "fact/1.0", "fact_id": "F-FAIL-26",
                         "run_id": RUN26, "firmware_sha256": FW26,
                         "type": "syscall", "value": {"name": "execve"},
                         "evidence_refs": ["E-FAIL-26"],
                         "source": {"type": "dynamic", "tool": "sandbox"},
                         "observed_at": "2026-11-05T00:01:30Z"}]}
    fail26_path = _w26("fail1.json", fail26)

    # 负向：绑定字段缺失、旧代际/错名都在写 Evidence/Fact 之前拒绝，黑板无副作用。
    st_before_neg = _r26(os.path.join(ws26, "audit-board.json"))
    ev_before_neg = len(st_before_neg.get("evidence") or [])
    fact_before_neg = len(st_before_neg.get("facts") or [])

    def _broken26(name, mutate):
        doc = json.loads(json.dumps(fail26))
        mutate(doc)
        return _w26(name, doc)

    def _late_ev26():
        doc = json.loads(json.dumps(fail26))
        doc["lease_id"] = "L-1-" + "b" * 32
        doc["evidence"][0]["evidence_id"] = "E-LATE-26"
        doc["facts"][0]["fact_id"] = "F-LATE-26"
        doc["facts"][0]["evidence_refs"] = ["E-LATE-26"]
        return _w26("late-ev.json", doc)

    _neg_cases = [
        ("缺 worker", _broken26("no-worker.json", lambda d: d.pop("worker")),
         "WORKER_REQUIRED", 2),
        ("缺 attempt", _broken26("no-attempt.json", lambda d: d.pop("attempt")),
         "ATTEMPT_REQUIRED", 2),
        ("缺 lease_id", _broken26("no-lease.json", lambda d: d.pop("lease_id")),
         "LEASE_ID_MISSING", 2),
        ("worker 不匹配", _broken26("wrong-worker.json",
                                 lambda d: d.__setitem__("worker", "agent-26x")),
         "WORKER_MISMATCH", 1),
        ("旧 attempt", _broken26("old-attempt.json",
                               lambda d: d.__setitem__("attempt", 2)),
         "ATTEMPT_MISMATCH", 1),
        ("旧 lease_id", _broken26("old-lease.json", lambda d: d.__setitem__(
            "lease_id", "L-1-" + "b" * 32)),
         "STALE_LEASE", 1),
        ("旧 schema 1.0", _broken26("result-v10.json", lambda d: (
            d.__setitem__("schema", "scheduler-result/1.0"),
            d.pop("worker"), d.pop("attempt"), d.pop("lease_id"))),
         "RESULT_VERSION_UNSUPPORTED", 1),
        ("迟到旧代际结果", _late_ev26(), "STALE_LEASE", 1),
    ]
    for _label, _path, _code, _rc in _neg_cases:
        _rr_neg, _obj_neg = _s26("complete", "--workspace", ws26,
                                 "--intent", iid26, "--result", _path)
        check(f"scheduler：complete 拒绝{_label}（{_code}）",
              _rr_neg.returncode == _rc and _obj_neg.get("code") == _code,
              f"rc={_rr_neg.returncode} code={_obj_neg.get('code')}")
    st_after_neg = _r26(os.path.join(ws26, "audit-board.json"))
    neg_row = next(i for i in st_after_neg["intents"] if i.get("intent_id") == iid26)
    check("scheduler：被拒结果不写 Evidence/Fact、不增长 revision，Intent 仍 claimed",
          st_after_neg.get("revision") == st_before_neg.get("revision")
          and len(st_after_neg.get("evidence") or []) == ev_before_neg
          and len(st_after_neg.get("facts") or []) == fact_before_neg
          and "E-LATE-26" not in {e.get("evidence_id")
                                  for e in st_after_neg.get("evidence") or []}
          and neg_row.get("status") == "claimed",
          f"rev={st_before_neg.get('revision')}->{st_after_neg.get('revision')} "
          f"ev={ev_before_neg}->{len(st_after_neg.get('evidence') or [])}")

    rr_hb_noid = run([SCHED, "heartbeat", "--workspace", ws26,
                      "--intent", iid26, "--worker", "agent-26"])
    check("scheduler：heartbeat 缺 --lease-id → 参数错误（rc2）",
          rr_hb_noid.returncode == 2, f"rc={rr_hb_noid.returncode}")
    rr_hb_stale, hb_stale = _s26(
        "heartbeat", "--workspace", ws26, "--intent", iid26,
        "--worker", "agent-26", "--lease-id", "L-1-" + "c" * 32)
    check("scheduler：heartbeat 使用旧 lease_id → STALE_LEASE",
          rr_hb_stale.returncode == 1 and hb_stale.get("code") == "STALE_LEASE",
          f"rc={rr_hb_stale.returncode} code={hb_stale.get('code')}")
    rr_hb26, hb26 = _s26("heartbeat", "--workspace", ws26, "--intent", iid26,
                         "--worker", "agent-26", "--lease-id", lease26,
                         "--lease-seconds", "60")
    check("scheduler：heartbeat 用当前 lease_id 续租且 lease_id/fence 不变",
          rr_hb26.returncode == 0
          and (hb26.get("lease") or {}).get("lease_id") == lease26
          and (hb26.get("lease") or {}).get("fence") == 1
          and hb26.get("attempts") == 1,
          f"rc={rr_hb26.returncode} lease={hb26.get('lease')}")

    rr_f26, retry26 = _s26("complete", "--workspace", ws26, "--intent", iid26,
                           "--result", fail26_path)
    st_retry = _r26(os.path.join(ws26, "audit-board.json"))
    retry_row = next(i for i in st_retry["intents"] if i.get("intent_id") == iid26)
    check("scheduler：可重试失败 → 回到 open，保留 last_failure 并累积本轮 result_refs",
          rr_f26.returncode == 0 and retry26.get("retry") is True
          and retry26.get("status") == "open"
          and set(retry_row.get("result_refs") or []) == {"E-FAIL-26", "F-FAIL-26"},
          f"rc={rr_f26.returncode} {retry26} refs={retry_row.get('result_refs')}")
    rr_c26b, claim26b = _s26("claim", "--workspace", ws26, "--intent", iid26,
                             "--worker", "agent-26b")
    lease26b = (claim26b.get("lease") or {}).get("lease_id")
    check("scheduler：重试领取 attempts=2 且生成新一代 lease_id/fence",
          rr_c26b.returncode == 0 and claim26b.get("attempts") == 2
          and (claim26b.get("lease") or {}).get("fence") == 2
          and lease26b != lease26
          and re.fullmatch(r"L-2-[0-9a-f]{32}", lease26b or "") is not None,
          f"rc={rr_c26b.returncode} lease={claim26b.get('lease')}")

    _stale2_path = _broken26("fail2-stale.json", lambda d: (
        d.__setitem__("attempt", 2),
        d.__setitem__("worker", "agent-26b"),
        d.__setitem__("lease_id", lease26)))
    _rr_stale2, _obj_stale2 = _s26("complete", "--workspace", ws26,
                                   "--intent", iid26, "--result", _stale2_path)
    check("scheduler：新 attempt + 旧 lease_id → STALE_LEASE（旧租约永久失效）",
          _rr_stale2.returncode == 1
          and _obj_stale2.get("code") == "STALE_LEASE",
          f"rc={_rr_stale2.returncode} code={_obj_stale2.get('code')}")
    _old_attempt_path = _broken26("fail2-old-attempt.json", lambda d: (
        d.__setitem__("worker", "agent-26b"),
        d.__setitem__("lease_id", lease26b)))
    _rr_oa, _obj_oa = _s26("complete", "--workspace", ws26,
                           "--intent", iid26, "--result", _old_attempt_path)
    check("scheduler：当前 lease + 旧 attempt=1 → ATTEMPT_MISMATCH",
          _rr_oa.returncode == 1 and _obj_oa.get("code") == "ATTEMPT_MISMATCH",
          f"rc={_rr_oa.returncode} code={_obj_oa.get('code')}")

    fail26["attempt"] = 2
    fail26["worker"] = "agent-26b"
    fail26["lease_id"] = lease26b
    # 每次尝试的证据/事实必须有自己的 ID；复用上一轮 ID 会被原子回写拒绝。
    fail26["evidence"][0]["evidence_id"] = "E-FAIL2-26"
    fail26["facts"][0]["fact_id"] = "F-FAIL2-26"
    fail26["facts"][0]["evidence_refs"] = ["E-FAIL2-26"]
    fail26_path2 = _w26("fail2.json", fail26)
    rr_f26b, failed26 = _s26("complete", "--workspace", ws26, "--intent", iid26,
                             "--result", fail26_path2)
    st_fail = _r26(os.path.join(ws26, "audit-board.json"))
    failed_row = next(i for i in st_fail["intents"] if i.get("intent_id") == iid26)
    check("scheduler：超过 max_retries → failed + outcome=timed_out，不能折叠为无发现",
          rr_f26b.returncode == 0 and failed26.get("status") == "failed"
          and failed_row.get("outcome") == "timed_out"
          and isinstance(failed_row.get("last_failure"), dict)
          and set(failed_row.get("result_refs") or []) == {
              "E-FAIL-26", "F-FAIL-26", "E-FAIL2-26", "F-FAIL2-26"},
          f"rc={rr_f26b.returncode} row={failed_row.get('status')}/{failed_row.get('outcome')}")
    rev_failed = st_fail.get("revision")
    rr_dup2, dup2 = _s26("complete", "--workspace", ws26, "--intent", iid26,
                         "--result", fail26_path2)
    st_dup2 = _r26(os.path.join(ws26, "audit-board.json"))
    check("scheduler：终态重复 complete → duplicate，revision/证据不增长",
          rr_dup2.returncode == 0 and dup2.get("duplicate") is True
          and st_dup2.get("revision") == rev_failed
          and len(st_dup2.get("evidence") or []) == len(st_fail.get("evidence") or []),
          f"rc={rr_dup2.returncode} dup={dup2.get('duplicate')}")
    _late_terminal = _broken26("terminal-old-lease.json", lambda d: (
        d.__setitem__("attempt", 2),
        d.__setitem__("worker", "agent-26b"),
        d.__setitem__("lease_id", lease26)))
    _rr_lt, _obj_lt = _s26("complete", "--workspace", ws26,
                           "--intent", iid26, "--result", _late_terminal)
    check("scheduler：终态后旧 lease_id 迟到结果 → STALE_LEASE",
          _rr_lt.returncode == 1 and _obj_lt.get("code") == "STALE_LEASE",
          f"rc={_rr_lt.returncode} code={_obj_lt.get('code')}")

    fact_svc2 = json.loads(json.dumps(fact_svc_doc))
    fact_svc2["fact_id"] = "F-SVC-27"
    fact_svc2["value"] = {"name": "upnpd", "port": 1900}
    fact_svc2_path = _w26("svc2-fact.json", fact_svc2)
    run([BOARD, "add", "--workspace", ws26, "--kind", "fact", "--file", fact_svc2_path])
    rr_p27, plan27 = _s26("plan", "--workspace", ws26, "--rules", rules26, "--write")
    created27 = plan27.get("created") or []
    check("scheduler：新 Fact 生成新 Intent，旧 Intent 不被重复创建",
          rr_p27.returncode == 0 and len(created27) == 1
          and created27[0].get("from") == ["F-SVC-27"],
          f"rc={rr_p27.returncode} created={len(created27)}")
    iid27 = created27[0]["intent_id"]
    rr_c27, claim27 = _s26("claim", "--workspace", ws26, "--intent", iid27,
                           "--worker", "agent-27")
    lease27 = (claim27.get("lease") or {}).get("lease_id")
    ok26 = {"schema": "scheduler-result/1.1", "intent_id": iid27,
            "run_id": RUN26, "firmware_sha256": FW26, "status": "SUCCESS",
            "worker": "agent-27", "attempt": 1, "lease_id": lease27,
            "finished_at": "2026-11-05T00:03:00Z",
            "evidence": [{"schema": "evidence/1.1", "evidence_id": "E-OK-26",
                          "run_id": RUN26, "firmware_sha256": FW26,
                          "type": "dynamic", "observed_at": "2026-11-05T00:02:30Z",
                          "status": "parsed",
                          "source": {"type": "dynamic", "tool": "sandbox"},
                          "event": {"type": "execve", "trigger": True}}],
            "facts": [{"schema": "fact/1.0", "fact_id": "F-OK-26",
                       "run_id": RUN26, "firmware_sha256": FW26,
                       "type": "syscall", "value": {"name": "execve"},
                       "evidence_refs": ["E-OK-26"],
                       "source": {"type": "dynamic", "tool": "sandbox"},
                       "observed_at": "2026-11-05T00:02:30Z"}]}
    ok26_path = _w26("ok.json", ok26)
    rr_ok26, done26 = _s26("complete", "--workspace", ws26, "--intent", iid27,
                           "--result", ok26_path)
    st_ok = _r26(os.path.join(ws26, "audit-board.json"))
    done_row = next(i for i in st_ok["intents"] if i.get("intent_id") == iid27)
    check("scheduler：SUCCESS 回写 Evidence/Fact，Intent=done 且 result_refs 可追溯",
          rr_ok26.returncode == 0 and done26.get("status") == "done"
          and set(done_row.get("result_refs") or []) == {"E-OK-26", "F-OK-26"}
          and any(e.get("evidence_id") == "E-OK-26" for e in st_ok.get("evidence") or []),
          f"rc={rr_ok26.returncode} refs={done_row.get('result_refs')}")
    dup_ok = json.loads(json.dumps(ok26))
    dup_ok["evidence"][0]["evidence_id"] = "E-DUP-26"
    dup_ok["facts"][0]["fact_id"] = "F-DUP-26"
    dup_ok["facts"][0]["evidence_refs"] = ["E-DUP-26"]
    dup_ok_path = _w26("ok-dup.json", dup_ok)
    rev_done = st_ok.get("revision")
    rr_dup_ok, dup_ok_res = _s26("complete", "--workspace", ws26,
                                 "--intent", iid27, "--result", dup_ok_path)
    st_dup_ok = _r26(os.path.join(ws26, "audit-board.json"))
    check("scheduler：相同 worker/attempt/lease 的重复 complete 幂等，不写入新证据",
          rr_dup_ok.returncode == 0 and dup_ok_res.get("duplicate") is True
          and st_dup_ok.get("revision") == rev_done
          and "E-DUP-26" not in {e.get("evidence_id")
                                 for e in st_dup_ok.get("evidence") or []},
          f"rc={rr_dup_ok.returncode} dup={dup_ok_res.get('duplicate')}")

    rr_adv = run([BOARD, "advance", "--workspace", ws26, "--to-phase", "P1",
                  "--reason", "进入静态分析", "--evidence", "E-SVC-26"])
    st_adv = _r26(os.path.join(ws26, "audit-board.json"))
    check("黑板：PHASE_ADVANCED 记录阶段前进并携带触发证据",
          rr_adv.returncode == 0 and st_adv.get("phase") == "P1",
          f"rc={rr_adv.returncode} phase={st_adv.get('phase')}")
    rr_bt26 = run([BOARD, "backtrack", "--workspace", ws26,
                   "--from-phase", "P1", "--to-phase", "P0",
                   "--reason", "服务清单不完整", "--evidence", "E-SVC-26"])
    st_bt = _r26(os.path.join(ws26, "audit-board.json"))
    check("黑板：BACKTRACK 从当前阶段显式回退，不接受错误的 from_phase",
          rr_bt26.returncode == 0 and st_bt.get("phase") == "P0"
          and len(st_bt.get("backtracks") or []) == 1,
          f"rc={rr_bt26.returncode} phase={st_bt.get('phase')}")

    rr_skip26 = run([BOARD, "advance", "--workspace", ws26, "--to-phase", "P2",
                     "--reason", "试图跳过 P1"])
    st_skip26 = _r26(os.path.join(ws26, "audit-board.json"))
    check("黑板：PHASE_ADVANCED 不允许跳阶段（P0→P2 被拒，阶段停在 P0）",
          rr_skip26.returncode == 1 and "NOT_AN_ADVANCE" in rr_skip26.stderr
          and st_skip26.get("phase") == "P0",
          f"rc={rr_skip26.returncode} phase={st_skip26.get('phase')}")

    # P2-03：领取租约、 fencing token、心跳、过期拒绝与回收。
    # 租约代际 = Intent.attempts（fence 单调递增）；lease_id 每次 claim 重新生成，
    # reclaim 之后旧 lease_id 永久失效，旧 worker 的迟到心跳/结果都会被拒绝。
    ws_lease = os.path.join(s26, "lease")
    run([BOARD, "init", "--workspace", ws_lease, "--run-id", "RUN-LEASE26",
         "--firmware-sha256", FW26])
    ev_lease = _w26("lease-ev.json", {
        "schema": "evidence/1.1", "evidence_id": "E-LEASE", "run_id": "RUN-LEASE26",
        "firmware_sha256": FW26, "type": "static",
        "observed_at": "2026-11-05T00:00:00Z", "status": "parsed",
        "source": {"type": "static", "tool": "selftest", "path": "etc/httpd.conf"}})
    fact_lease = _w26("lease-fact.json", {
        "schema": "fact/1.0", "fact_id": "F-LEASE", "run_id": "RUN-LEASE26",
        "firmware_sha256": FW26, "type": "service",
        "value": {"name": "httpd", "port": 8080}, "evidence_refs": ["E-LEASE"],
        "source": {"type": "static", "tool": "selftest"},
        "observed_at": "2026-11-05T00:00:00Z"})
    run([BOARD, "add", "--workspace", ws_lease, "--kind", "evidence",
         "--file", ev_lease])
    run([BOARD, "add", "--workspace", ws_lease, "--kind", "fact",
         "--file", fact_lease])
    rr_plan_lease, plan_lease = _s26("plan", "--workspace", ws_lease,
                                     "--rules", rules26, "--write")
    iid_lease = (plan_lease.get("created") or [{}])[0].get("intent_id")
    rr_claim_lease, claim_lease = _s26("claim", "--workspace", ws_lease,
                                       "--intent", iid_lease, "--worker", "lease-w1",
                                       "--lease-seconds", "60")
    lease_id1 = (claim_lease.get("lease") or {}).get("lease_id")
    check("scheduler：claim 写入租约（expires_at/ttl、lease_id、fence=1）且 attempts=1",
          rr_claim_lease.returncode == 0
          and (claim_lease.get("lease") or {}).get("ttl_seconds") == 60
          and (claim_lease.get("lease") or {}).get("worker") == "lease-w1"
          and (claim_lease.get("lease") or {}).get("fence") == 1
          and re.fullmatch(r"L-1-[0-9a-f]{32}", lease_id1 or "") is not None
          and claim_lease.get("attempts") == 1,
          f"rc={rr_claim_lease.returncode} lease={claim_lease.get('lease')}")

    rr_hb_noid = run([SCHED, "heartbeat", "--workspace", ws_lease,
                      "--intent", iid_lease, "--worker", "lease-w1"])
    check("scheduler：heartbeat 缺 --lease-id → 参数错误（rc2）",
          rr_hb_noid.returncode == 2, f"rc={rr_hb_noid.returncode}")
    rr_hb_wrong, hb_wrong = _s26("heartbeat", "--workspace", ws_lease,
                                 "--intent", iid_lease, "--worker", "lease-w2",
                                 "--lease-id", lease_id1)
    check("scheduler：非持有者不能续租（WORKER_MISMATCH）",
          rr_hb_wrong.returncode == 1 and hb_wrong.get("code") == "WORKER_MISMATCH",
          f"rc={rr_hb_wrong.returncode} code={hb_wrong.get('code')}")
    rr_hb_stale, hb_stale = _s26("heartbeat", "--workspace", ws_lease,
                                 "--intent", iid_lease, "--worker", "lease-w1",
                                 "--lease-id", "L-1-" + "c" * 32)
    check("scheduler：heartbeat 用旧 lease_id → STALE_LEASE",
          rr_hb_stale.returncode == 1 and hb_stale.get("code") == "STALE_LEASE",
          f"rc={rr_hb_stale.returncode} code={hb_stale.get('code')}")
    rr_hb, hb = _s26("heartbeat", "--workspace", ws_lease, "--intent", iid_lease,
                     "--worker", "lease-w1", "--lease-id", lease_id1,
                     "--lease-seconds", "60")
    check("scheduler：heartbeat 续租只刷新时间，lease_id/fence 保持不变",
          rr_hb.returncode == 0
          and (hb.get("lease") or {}).get("ttl_seconds") == 60
          and (hb.get("lease") or {}).get("lease_id") == lease_id1
          and (hb.get("lease") or {}).get("fence") == 1
          and hb.get("attempts") == 1,
          f"rc={rr_hb.returncode} lease={hb.get('lease')}")
    _s26("heartbeat", "--workspace", ws_lease, "--intent", iid_lease,
         "--worker", "lease-w1", "--lease-id", lease_id1, "--lease-seconds", "1")
    time.sleep(2.2)

    expired_result = _w26("lease-result.json", {
        "schema": "scheduler-result/1.1", "intent_id": iid_lease,
        "run_id": "RUN-LEASE26", "firmware_sha256": FW26, "status": "FAILED",
        "finished_at": "2026-11-05T00:10:00Z", "worker": "lease-w1",
        "attempt": 1, "lease_id": lease_id1,
        "failure": {"code": "timeout", "message": "租约过期",
                    "category": "timeout", "retryable": False}})
    rr_exp, exp = _s26("complete", "--workspace", ws_lease, "--intent", iid_lease,
                       "--result", expired_result)
    st_exp = _r26(os.path.join(ws_lease, "audit-board.json"))
    exp_row = next(i for i in st_exp["intents"] if i.get("intent_id") == iid_lease)
    check("scheduler：租约过期后回写被拒（LEASE_EXPIRED，Intent 仍 claimed）",
          rr_exp.returncode == 1 and exp.get("code") == "LEASE_EXPIRED"
          and exp_row.get("status") == "claimed",
          f"rc={rr_exp.returncode} code={exp.get('code')}")

    rr_rec_dry, rec_dry = _s26("reclaim", "--workspace", ws_lease, "--dry-run")
    st_dry = _r26(os.path.join(ws_lease, "audit-board.json"))
    dry_row = next(i for i in st_dry["intents"] if i.get("intent_id") == iid_lease)
    check("scheduler：reclaim --dry-run 只报告、不改状态",
          rr_rec_dry.returncode == 0 and rec_dry.get("count") == 1
          and dry_row.get("status") == "claimed",
          f"rc={rr_rec_dry.returncode} count={rec_dry.get('count')}")
    rr_rec, rec = _s26("reclaim", "--workspace", ws_lease)
    st_rec = _r26(os.path.join(ws_lease, "audit-board.json"))
    rec_row = next(i for i in st_rec["intents"] if i.get("intent_id") == iid_lease)
    check("scheduler：reclaim 把过期 claimed 回收为 open，清空租约但保留 last_lease_id",
          rr_rec.returncode == 0 and rec.get("count") == 1
          and rec_row.get("status") == "open" and "lease" not in rec_row
          and rec_row.get("worker") in (None, "")
          and rec_row.get("last_lease_id") == lease_id1,
          f"rc={rr_rec.returncode} status={rec_row.get('status')} "
          f"last={rec_row.get('last_lease_id')}")

    rr_hb_after, hb_after = _s26("heartbeat", "--workspace", ws_lease,
                                 "--intent", iid_lease, "--worker", "lease-w1",
                                 "--lease-id", lease_id1)
    check("scheduler：reclaim 后旧 lease_id 心跳 → INTENT_NOT_CLAIMED",
          rr_hb_after.returncode == 1
          and hb_after.get("code") == "INTENT_NOT_CLAIMED",
          f"rc={rr_hb_after.returncode} code={hb_after.get('code')}")
    rr_exp2, exp2 = _s26("complete", "--workspace", ws_lease,
                         "--intent", iid_lease, "--result", expired_result)
    check("scheduler：reclaim 后旧租约结果 → INTENT_NOT_CLAIMED",
          rr_exp2.returncode == 1 and exp2.get("code") == "INTENT_NOT_CLAIMED",
          f"rc={rr_exp2.returncode} code={exp2.get('code')}")

    # worker 名可以复用（lease-w1 再次领取），但代际必须前进且 lease_id 必须是新的。
    rr_reclaim_claim, reclaim_claim = _s26(
        "claim", "--workspace", ws_lease, "--intent", iid_lease,
        "--worker", "lease-w1", "--lease-seconds", "60")
    lease_id2 = (reclaim_claim.get("lease") or {}).get("lease_id")
    check("scheduler：回收后同名 worker 再领取，attempts/fence 递增且 lease_id 不复用",
          rr_reclaim_claim.returncode == 0 and reclaim_claim.get("attempts") == 2
          and (reclaim_claim.get("lease") or {}).get("worker") == "lease-w1"
          and (reclaim_claim.get("lease") or {}).get("fence") == 2
          and lease_id2 != lease_id1
          and re.fullmatch(r"L-2-[0-9a-f]{32}", lease_id2 or "") is not None,
          f"rc={rr_reclaim_claim.returncode} lease={reclaim_claim.get('lease')}")

    with open(expired_result, encoding="utf-8") as _fh:
        _late2 = json.load(_fh)
    _late2["attempt"] = 2
    _late2["lease_id"] = lease_id1
    _late2_path = _w26("lease-late2.json", _late2)
    st_late2_before = _r26(os.path.join(ws_lease, "audit-board.json"))
    rr_late2, late2 = _s26("complete", "--workspace", ws_lease,
                           "--intent", iid_lease, "--result", _late2_path)
    st_late2 = _r26(os.path.join(ws_lease, "audit-board.json"))
    late2_row = next(i for i in st_late2["intents"]
                     if i.get("intent_id") == iid_lease)
    check("scheduler：新代际下旧 lease_id 结果 → STALE_LEASE，且不得写黑板",
          rr_late2.returncode == 1 and late2.get("code") == "STALE_LEASE"
          and st_late2.get("revision") == st_late2_before.get("revision")
          and late2_row.get("status") == "claimed",
          f"rc={rr_late2.returncode} code={late2.get('code')}")

    retry_result = _w26("lease-retry.json", {
        "schema": "scheduler-result/1.1", "intent_id": iid_lease,
        "run_id": "RUN-LEASE26", "firmware_sha256": FW26, "status": "FAILED",
        "finished_at": "2026-11-05T00:20:00Z", "worker": "lease-w1",
        "attempt": 2, "lease_id": lease_id2,
        "failure": {"code": "timeout", "message": "第二次尝试仍超时",
                    "category": "timeout", "retryable": False},
        "evidence": [{"schema": "evidence/1.1", "evidence_id": "E-RETRY-26",
                      "run_id": "RUN-LEASE26", "firmware_sha256": FW26,
                      "type": "dynamic", "observed_at": "2026-11-05T00:19:30Z",
                      "status": "failed", "limitations": ["执行超时"],
                      "source": {"type": "dynamic", "tool": "sandbox"},
                      "event": {"type": "execve", "trigger": False}}],
        "facts": [{"schema": "fact/1.0", "fact_id": "F-RETRY-26",
                   "run_id": "RUN-LEASE26", "firmware_sha256": FW26,
                   "type": "syscall", "value": {"name": "execve"},
                   "evidence_refs": ["E-RETRY-26"],
                   "source": {"type": "dynamic", "tool": "sandbox"},
                   "observed_at": "2026-11-05T00:19:30Z"}]})
    rr_retry, retry_lease = _s26("complete", "--workspace", ws_lease,
                                 "--intent", iid_lease, "--result", retry_result)
    st_retry_lease = _r26(os.path.join(ws_lease, "audit-board.json"))
    retry_lease_row = next(i for i in st_retry_lease["intents"]
                           if i.get("intent_id") == iid_lease)
    check("scheduler：新代际结果正常回写，旧代际证据不污染终态",
          rr_retry.returncode == 0 and retry_lease.get("status") == "failed"
          and retry_lease_row.get("outcome") == "failed"
          and set(retry_lease_row.get("result_refs") or [])
          >= {"E-RETRY-26", "F-RETRY-26"}
          and retry_lease_row.get("completed_lease_id") == lease_id2,
          f"rc={rr_retry.returncode} outcome={retry_lease_row.get('outcome')}")
    rr_v_lease = run([BOARD, "verify", "--workspace", ws_lease])
    check("黑板：租约回收/重试工作区 verify 通过（事件链与快照一致）",
          rr_v_lease.returncode == 0, rr_v_lease.stdout.strip()[:200])

    rr_v26 = run([BOARD, "verify", "--workspace", ws26])
    check("黑板：M7 全流程后 verify 通过（事件链与快照一致）",
          rr_v26.returncode == 0, rr_v26.stdout.strip()[:200])
    rr_ma = run([MA_SELFTEST])
    check("multiagent_selftest：并发领取、迟到拒绝、分片合并与覆盖汇总",
          rr_ma.returncode == 0 and "[multiagent_selftest]" in rr_ma.stdout,
          f"rc={rr_ma.returncode} out={rr_ma.stdout[-180:]}")

    print("\n[27/40] tool_index.py — Phase 0 工具盘点、缺口路径与安装策略")
    TOOL_INDEX = os.path.join(HERE, "tool_index.py")
    t27 = os.path.join(base, "toolindex27")
    os.makedirs(t27, exist_ok=True)
    bare27 = dict(os.environ)
    bare27["PATH"] = ""
    bare27["PYTHONIOENCODING"] = "utf-8"

    rr_p0 = run([TOOL_INDEX, "--profile", "phase0", "--json"], env=bare27)
    doc_p0 = _pj(rr_p0.stdout)
    by_id27 = {t.get("id"): t for t in doc_p0.get("tools") or []}
    phase_p0 = next((p for p in doc_p0.get("phases") or [] if p.get("id") == "P0"), {})
    check("tool_index：空 PATH 下 phase0 仍输出结构化清单（python 可用、file 缺失）",
          rr_p0.returncode == 0 and doc_p0.get("schema") == "tool-index/1.0"
          and by_id27.get("python", {}).get("status") == "available"
          and by_id27.get("file", {}).get("status") == "missing"
          and phase_p0.get("status") == "partial",
          f"rc={rr_p0.returncode} p0={phase_p0.get('status')}")

    rr_req = run([TOOL_INDEX, "--profile", "phase0", "--require", "file", "--quiet"],
                 env=bare27)
    check("tool_index：--require 的必需工具缺失 → 退出 3，且点名 file",
          rr_req.returncode == 3 and "file" in rr_req.stderr,
          f"rc={rr_req.returncode} err={rr_req.stderr.strip()[:120]}")

    rr_py = run([TOOL_INDEX, "--only", "python", "--json"])
    doc_py = _pj(rr_py.stdout)
    check("tool_index：--only 只探测指定工具，python 版本可解析",
          rr_py.returncode == 0 and doc_py.get("summary", {}).get("total") == 1
          and (doc_py.get("tools") or [{}])[0].get("id") == "python"
          and (doc_py.get("tools") or [{}])[0].get("status") == "available",
          f"rc={rr_py.returncode} total={doc_py.get('summary', {}).get('total')}")

    reg27 = doc_py.get("registry") or {}
    check("tool_index：默认注册表来源、版本与 sha256 写入索引，不写死脚本路径",
          reg27.get("schema") == "tool-registry/1.0"
          and str(reg27.get("source", "")).replace("\\", "/").endswith("assets/tool-registry.json")
          and re.fullmatch(r"[0-9a-f]{64}", str(reg27.get("sha256", ""))) is not None
          and reg27.get("tools") == 41,
          f"source={reg27.get('source')} tools={reg27.get('tools')}")

    custom27 = {
        "schema": "tool-registry/1.0",
        "version": "2026-11-06",
        "p0_tools": ["python"],
        "capabilities": [{"id": "R4", "name": "运行环境", "phases": ["P0"],
                          "tools": ["python"], "manual": "系统 Python"}],
        "tools": [{"id": "python", "kind": "python-runtime"}],
    }
    custom_path = os.path.join(t27, "custom-registry.json")
    with open(custom_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(custom27, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    rr_custom = run([TOOL_INDEX, "--registry", custom_path, "--only", "python", "--json"])
    doc_custom = _pj(rr_custom.stdout)
    check("tool_index：--registry 切换到自定义注册表，只出现自定义工具",
          rr_custom.returncode == 0
          and doc_custom.get("summary", {}).get("total") == 1
          and (doc_custom.get("registry") or {}).get("tools") == 1
          and str((doc_custom.get("registry") or {}).get("source", "")).replace("\\", "/").endswith("custom-registry.json"),
          f"rc={rr_custom.returncode} source={(doc_custom.get('registry') or {}).get('source')}")

    broken_path = os.path.join(t27, "broken-registry.json")
    with open(broken_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write('{"schema": "tool-registry/1.0",\n')
    unknown_path = os.path.join(t27, "unknown-field-registry.json")
    with open(unknown_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(dict(custom27, unexpected_field=True), fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    dangling_path = os.path.join(t27, "dangling-registry.json")
    dangling27 = json.loads(json.dumps(custom27))
    dangling27["capabilities"][0]["tools"] = ["no-such-tool"]
    with open(dangling_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(dangling27, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    bad_regs = [broken_path, unknown_path, dangling_path,
                os.path.join(t27, "missing-registry.json")]
    bad_results = [run([TOOL_INDEX, "--registry", p, "--quiet"]) for p in bad_regs]
    check("tool_index：注册表损坏/未知字段/悬空能力/缺文件 → 退出 2 且不 traceback",
          all(r.returncode == 2 and "工具注册表不可用" in r.stderr
              and "Traceback" not in (r.stdout + r.stderr) for r in bad_results),
          "rc=" + ",".join(str(r.returncode) for r in bad_results))

    reg_doc27 = json.loads(open(os.path.join(HERE, "..", "assets", "tool-registry.json"),
                                encoding="utf-8").read())
    ida27 = next((t for t in reg_doc27.get("tools") or [] if t.get("id") == "ida-mcp"), {})
    check("tool_index：IDA Pro MCP 指向官方 HexRaysSA/ida-mcp，不再引用社区版",
          ida27.get("kind") == "mcp-plugin"
          and ida27.get("docs") == "https://docs.hex-rays.com/add-ons/mcp"
          and (ida27.get("install") or {}).get("argv") == ["uvx", "ida-hcli", "mcp", "install"]
          and any("HexRaysSA/ida-mcp" in p for p in ida27.get("extra_paths") or [])
          and "mrexodia" not in (str(ida27.get("docs", ""))
                                 + str((ida27.get("install") or {}).get("docs", ""))),
          f"docs={ida27.get('docs')}")

    fake_home27 = os.path.join(t27, "fake-home")
    fake_manifest27 = os.path.join(
        fake_home27, ".codex", "plugins", "cache", "HexRaysSA", "ida-mcp",
        "1.2.3", ".codex-plugin", "plugin.json")
    os.makedirs(os.path.dirname(fake_manifest27), exist_ok=True)
    with open(fake_manifest27, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"name": "ida-mcp", "version": "1.2.3"}, fh)
    ida_env27 = dict(bare27)
    ida_env27["HOME"] = fake_home27
    ida_env27["USERPROFILE"] = fake_home27
    rr_ida27 = run([TOOL_INDEX, "--only", "ida-mcp", "--json"], env=ida_env27)
    doc_ida27 = _pj(rr_ida27.stdout)
    ida_probe27 = (doc_ida27.get("tools") or [{}])[0]
    check("tool_index：IDA MCP 从官方插件清单静态识别，不把插件误报为 PATH 命令",
          rr_ida27.returncode == 0
          and ida_probe27.get("status") == "available"
          and ida_probe27.get("version") == "1.2.3"
          and ida_probe27.get("probe", {}).get("method") == "plugin-manifest"
          and ida_probe27.get("probe", {}).get("argv") == [],
          f"status={ida_probe27.get('status')} version={ida_probe27.get('version')}")

    bw27 = next((t for t in reg_doc27.get("tools") or [] if t.get("id") == "binwalk-ng"), {})
    bw_inst27 = bw27.get("install") or {}
    bw_caps27 = [c for c in reg_doc27.get("capabilities") or []
                 if "binwalk-ng" in (c.get("tools") or [])]
    bw_old_caps27 = [c.get("id") for c in reg_doc27.get("capabilities") or []
                     if "binwalk" in (c.get("tools") or [])]
    bw_old_fb27 = [t.get("id") for t in reg_doc27.get("tools") or []
                   if "binwalk" in ((t.get("fallback") or {}).get("tools") or [])]
    check("tool_index：binwalk 工具已替换为活跃维护的 binwalk-ng（官方安装与引用）",
          bw27.get("aliases") == ["binwalk"]
          and bw27.get("version_must_contain") == "4."
          and bw27.get("docs") == "https://github.com/binwalk-ng/binwalk-ng"
          and bw27.get("argv") == ["binwalk", "--version"]
          and bw_inst27.get("kind") == "manual"
          and bw_inst27.get("auto") is False
          and bw_inst27.get("argv") == []
          and bw_inst27.get("requires") == []
          and "docker pull ghcr.io/binwalk-ng/binwalk-ng:main" in str(bw_inst27.get("shell", ""))
          and bw_inst27.get("docs") == "https://github.com/binwalk-ng/binwalk-ng"
          and "ghcr.io/binwalk-ng/binwalk-ng:main" in str(bw_inst27.get("notes", ""))
          and "dependencies/ubuntu.sh" in str(bw_inst27.get("notes", ""))
          and not any(t.get("id") == "binwalk" for t in reg_doc27.get("tools") or [])
          and not bw_old_caps27 and not bw_old_fb27
          and {c.get("id") for c in bw_caps27} == {"R1", "R2", "R3", "E1", "E6"}
          and all(c.get("primary") != "binwalk" for c in reg_doc27.get("capabilities") or []),
          f"argv={bw_inst27.get('argv')} old_caps={bw_old_caps27} old_fb={bw_old_fb27} "
          f"caps={sorted(str(c.get('id')) for c in bw_caps27)}")

    rr_alias27 = run([TOOL_INDEX, "--only", "binwalk", "--json"], env=bare27)
    doc_alias27 = _pj(rr_alias27.stdout)
    check("tool_index：旧 ID binwalk 仍作为别名解析到 binwalk-ng（稳定 ID 兼容）",
          rr_alias27.returncode == 0
          and [t.get("id") for t in doc_alias27.get("tools") or []] == ["binwalk-ng"],
          f"rc={rr_alias27.returncode} ids={[t.get('id') for t in doc_alias27.get('tools') or []]}")

    rr_bw_inst27 = run([TOOL_INDEX, "--install", "binwalk-ng", "--yes"], env=bare27)
    check("tool_index：binwalk-ng 的安装只给官方 Docker 指引，不自动跑 cargo 安装",
          rr_bw_inst27.returncode == 1 and "[manual]" in rr_bw_inst27.stdout
          and "docker pull ghcr.io/binwalk-ng/binwalk-ng:main" in rr_bw_inst27.stdout,
          f"rc={rr_bw_inst27.returncode} out={rr_bw_inst27.stdout.strip()[:160]}")

    fakebin27 = os.path.join(t27, "fakebin")
    os.makedirs(fakebin27, exist_ok=True)
    if os.name == "nt":
        with open(os.path.join(fakebin27, "binwalk.cmd"), "w", encoding="ascii",
                  newline="\r\n") as fh:
            fh.write("@echo off\necho binwalk 3.1.0\n")
    else:
        fake_binwalk27 = os.path.join(fakebin27, "binwalk")
        with open(fake_binwalk27, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("#!/bin/sh\necho binwalk 3.1.0\n")
        os.chmod(fake_binwalk27, 0o755)
    env_old27 = dict(bare27)
    env_old27["PATH"] = fakebin27
    rr_old27 = run([TOOL_INDEX, "--only", "binwalk-ng", "--json"], env=env_old27)
    doc_old27 = _pj(rr_old27.stdout)
    old27 = (doc_old27.get("tools") or [{}])[0]
    check("tool_index：旧 binwalk 3.1.0 不满足 4.x 版本约束，不被误报 available",
          rr_old27.returncode == 0 and old27.get("id") == "binwalk-ng"
          and old27.get("found") is False and old27.get("status") == "missing",
          f"rc={rr_old27.returncode} found={old27.get('found')} status={old27.get('status')}")

    out27 = os.path.join(t27, "tool-index.json")
    rr_out = run([TOOL_INDEX, "--out", out27, "--quiet"])
    doc_out = _pj(open(out27, encoding="utf-8").read()) if os.path.exists(out27) else {}
    check("tool_index：--out 生成 tool-index/1.0 且可被 contracts.py 校验",
          rr_out.returncode == 0 and doc_out.get("schema") == "tool-index/1.0"
          and run([CONTRACTS, "--kind", "tool-index", "--file", out27]).returncode == 0,
          f"rc={rr_out.returncode}")

    bad27 = json.loads(json.dumps(doc_out))
    bad27.setdefault("summary", {})["total"] = int(bad27.get("summary", {}).get("total", 0)) + 1
    bad27_path = os.path.join(t27, "tool-index-bad.json")
    with open(bad27_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(bad27, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    rr_bad27 = run([CONTRACTS, "--kind", "tool-index", "--file", bad27_path])
    check("contracts.py：tool-index 的 summary.total 与 tools 数量不一致 → 拒绝",
          rr_bad27.returncode == 1 and "MISMATCH" in rr_bad27.stdout,
          f"rc={rr_bad27.returncode}")

    rr_manual = run([TOOL_INDEX, "--install", "moria", "--yes"], env=bare27)
    check("tool_index：无固定配方的工具即使加 --yes 也只给文档，不自动安装",
          rr_manual.returncode == 1 and "[manual]" in rr_manual.stdout
          and "github.com/nmatt0/moria" in rr_manual.stdout,
          f"rc={rr_manual.returncode}")

    rr_docs = run([TOOL_INDEX, "--docs", "--only", "moria"])
    check("tool_index：--docs 输出官方安装文档而不是猜测命令",
          rr_docs.returncode == 0 and "github.com/nmatt0/moria" in rr_docs.stdout)

    rr_unknown = run([TOOL_INDEX, "--only", "no-such-tool"])
    check("tool_index：未知工具 ID → 退出 2，不静默忽略",
          rr_unknown.returncode == 2, f"rc={rr_unknown.returncode}")

    rr_strict = run([TOOL_INDEX, "--only", "python", "--require", "python", "--strict", "--quiet"])
    check("tool_index：--strict 下版本已知的必需工具通过",
          rr_strict.returncode == 0, f"rc={rr_strict.returncode}")


    print("\n[28/40] 故障注入 — 并发写、CAS、原子回写、崩溃恢复与隔离默认值")
    t28 = os.path.join(base, "fault28")
    SINK28 = os.path.join(HERE, "sink_scan.py")
    os.makedirs(t28, exist_ok=True)
    RUN28 = "RUN-FAULT-28"
    FW28 = "a" * 64
    ws28 = os.path.join(t28, "board")
    rr = run([BOARD, "init", "--workspace", ws28, "--run-id", RUN28,
              "--firmware-sha256", FW28])
    check("故障注入：初始化黑板", rr.returncode == 0, f"rc={rr.returncode}")

    worker28 = os.path.join(t28, "append_worker.py")
    with open(worker28, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("import os, sys\n"
                 f"sys.path.insert(0, {HERE!r})\n"
                 "from board_store import BoardStore\n"
                 "ws, run_id, fw, prefix, n = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])\n"
                 "store = BoardStore.load(ws)\n"
                 "for i in range(n):\n"
                 "    doc = {'schema': 'evidence/1.1', 'evidence_id': prefix + str(i),\n"
                 "           'run_id': run_id, 'firmware_sha256': fw, 'type': 'static',\n"
                 "           'observed_at': '2026-11-10T00:00:00Z', 'status': 'parsed',\n"
                 "           'source': {'type': 'static', 'tool': 'fault28', 'path': '/tmp/fault28'}}\n"
                 "    store.record_evidence(doc)\n")
    procs = []
    for tag in ("A", "B"):
        procs.append(subprocess.Popen(
            [PY, worker28, ws28, RUN28, FW28, "E-RACE-%s-" % tag, "8"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            encoding="utf-8", errors="replace"))
    outs = [proc.communicate(timeout=120) for proc in procs]
    check("故障注入：两个进程并发追加 16 条证据，无异常",
          all(proc.returncode == 0 for proc in procs),
          str([(proc.returncode, out[1][-200:]) for proc, out in zip(procs, outs)]))

    def _state28():
        try:
            with open(os.path.join(ws28, "audit-board.json"), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    st28 = _state28()
    ids28 = {row.get("evidence_id") for row in st28.get("evidence") or []
             if isinstance(row, dict)}
    check("并发 append：事件序号无重复/丢失，证据计数一致",
          st28.get("event_count") == 17 and len(ids28) == 16
          and st28.get("counters", {}).get("evidence") == 16,
          f"event_count={st28.get('event_count')} evidence={len(ids28)}")
    rr_verify = run([BOARD, "verify", "--workspace", ws28])
    check("并发 append：事件链 verify 通过",
          rr_verify.returncode == 0, f"rc={rr_verify.returncode}")

    intent28 = os.path.join(t28, "intent.json")
    with open(intent28, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"schema": "intent/1.0", "intent_id": "I-RACE-28",
                   "run_id": RUN28, "firmware_sha256": FW28,
                   "type": "dynamic-validation", "status": "open",
                   "from": ["E-RACE-A-0"], "description": "抢占测试",
                   "dedupe_key": "race-28", "creator": "selftest",
                   "created_at": "2026-11-10T00:00:00Z", "target": "httpd"},
                  fh, ensure_ascii=False)
    rr = run([BOARD, "intent", "--workspace", ws28, "--file", intent28])
    check("CAS：创建 open Intent", rr.returncode == 0, f"rc={rr.returncode}")

    claim_args = [SCHED, "claim", "--workspace", ws28, "--intent", "I-RACE-28"]
    racers = [subprocess.Popen([PY] + claim_args + ["--worker", name],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, encoding="utf-8", errors="replace")
              for name in ("w-a", "w-b")]
    claim_out = [(proc.wait(timeout=120), proc.communicate()[1]) for proc in racers]
    winners = [rc for rc, _ in claim_out if rc == 0]
    st_claim = _state28()
    intent_row = next((r for r in st_claim.get("intents") or []
                       if r.get("intent_id") == "I-RACE-28"), {})
    check("CAS：两个 worker 同时 claim，只有一个成功且 attempts=1",
          len(winners) == 1 and intent_row.get("status") == "claimed"
          and intent_row.get("attempts") == 1,
          f"rcs={[rc for rc, _ in claim_out]} attempts={intent_row.get('attempts')}")

    result28 = os.path.join(t28, "result.json")
    with open(result28, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"schema": "scheduler-result/1.0", "intent_id": "I-RACE-28",
                   "run_id": RUN28, "firmware_sha256": FW28, "status": "SUCCESS",
                   "finished_at": "2026-11-10T00:01:00Z",
                   "evidence": [
                       {"schema": "evidence/1.1", "evidence_id": "E-ATOM-28",
                        "run_id": RUN28, "firmware_sha256": FW28, "type": "dynamic",
                        "observed_at": "2026-11-10T00:00:30Z", "status": "parsed",
                        "source": {"type": "dynamic", "tool": "sandbox"},
                        "event": {"type": "execve", "trigger": True}},
                       {"schema": "evidence/1.1", "evidence_id": "E-RACE-A-0",
                        "run_id": RUN28, "firmware_sha256": FW28, "type": "dynamic",
                        "observed_at": "2026-11-10T00:00:30Z", "status": "parsed",
                        "source": {"type": "dynamic", "tool": "sandbox"},
                        "event": {"type": "execve", "trigger": True}}],
                   "facts": [{"schema": "fact/1.0", "fact_id": "F-ATOM-28",
                              "run_id": RUN28, "firmware_sha256": FW28,
                              "type": "syscall", "value": {"name": "execve"},
                              "evidence_refs": ["E-ATOM-28"],
                              "source": {"type": "dynamic", "tool": "sandbox"},
                              "observed_at": "2026-11-10T00:00:30Z"}]},
                  fh, ensure_ascii=False)
    before28 = _state28()
    rr_atom = run([SCHED, "complete", "--workspace", ws28,
                   "--intent", "I-RACE-28", "--result", result28])
    after28 = _state28()
    after_ids = {r.get("evidence_id") for r in after28.get("evidence") or []
                 if isinstance(r, dict)}
    check("原子回写：结果含已存在 Evidence → 拒绝且不留下半份新证据",
          rr_atom.returncode != 0 and "E-ATOM-28" not in after_ids
          and after28.get("counters") == before28.get("counters"),
          f"rc={rr_atom.returncode} new={'E-ATOM-28' in after_ids}")
    st_after = next((r for r in after28.get("intents") or []
                     if r.get("intent_id") == "I-RACE-28"), {})
    check("原子回写失败后 Intent 仍为 claimed，可安全重试",
          st_after.get("status") == "claimed", str(st_after.get("status")))

    import board_events as _be28
    real_dir = _be28.fsync_dir(t28)
    check("目录 fsync：本平台结果明确，文件描述符已关闭",
          real_dir.get("status") in ("synced", "unsupported")
          and real_dir.get("fd_closed") is True,
          f"status={real_dir.get('status')} fd_closed={real_dir.get('fd_closed')}")

    def _fsync_case28(*, open_exc=None, fsync_exc=None, close_exc=None):
        orig = (_be28.os.name, _be28.os.open, _be28.os.fsync, _be28.os.close)
        seen = {"closed": [], "opened": 0}

        def fake_open(path, flags):
            seen["opened"] += 1
            if open_exc is not None:
                raise open_exc
            return 99

        def fake_fsync(fd):
            if fsync_exc is not None:
                raise fsync_exc
            return None

        def fake_close(fd):
            seen["closed"].append(fd)
            if close_exc is not None:
                raise close_exc
            return None

        try:
            _be28.os.name = "posix"
            _be28.os.open = fake_open
            _be28.os.fsync = fake_fsync
            _be28.os.close = fake_close
            try:
                res = _be28.fsync_dir(t28)
                err = None
            except _be28.BoardEventError as exc:
                res, err = None, exc
        finally:
            (_be28.os.name, _be28.os.open,
             _be28.os.fsync, _be28.os.close) = orig
        return res, err, seen

    res_unsup, err_unsup, seen_unsup = _fsync_case28(
        fsync_exc=OSError(errno.ENOTSUP, "not supported"))
    check("目录 fsync：明确不支持时降级且关闭 fd",
          res_unsup is not None and res_unsup.get("status") == "unsupported"
          and seen_unsup.get("closed") == [99],
          f"status={(res_unsup or {}).get('status')} closed={seen_unsup.get('closed')}")

    res_eio, err_eio, seen_eio = _fsync_case28(
        fsync_exc=OSError(errno.EIO, "disk error"))
    check("目录 fsync：真实 I/O 错误不静默成功，且仍关闭 fd",
          err_eio is not None and err_eio.code == "DIR_FSYNC_FAILED"
          and seen_eio.get("closed") == [99],
          f"code={getattr(err_eio, 'code', None)} closed={seen_eio.get('closed')}")

    res_open, err_open, seen_open = _fsync_case28(
        open_exc=OSError(errno.EACCES, "denied"))
    check("目录 fsync：os.open 失败给出明确错误",
          err_open is not None and err_open.code == "DIR_FSYNC_FAILED"
          and seen_open.get("opened") == 1,
          f"code={getattr(err_open, 'code', None)}")

    res_close, err_close, seen_close = _fsync_case28(
        close_exc=OSError(errno.EIO, "close failed"))
    check("目录 fsync：关闭 fd 失败不静默",
          err_close is not None and err_close.code == "DIR_FSYNC_CLOSE_FAILED"
          and seen_close.get("closed") == [99],
          f"code={getattr(err_close, 'code', None)}")

    ev28_path = os.path.join(ws28, "audit-events.jsonl")
    with open(ev28_path, encoding="utf-8") as fh:
        event28 = json.loads(fh.readline())
    perr_path = os.path.join(t28, "fsync-file.jsonl")
    orig_fsync = _be28.os.fsync
    try:
        _be28.os.fsync = lambda fd: (_ for _ in ()).throw(
            OSError(errno.EIO, "file fsync failed"))
        try:
            _be28.append_event(perr_path, dict(event28))
            file_err = None
        except _be28.BoardEventError as exc:
            file_err = exc
    finally:
        _be28.os.fsync = orig_fsync
    check("事件写入：文件 fsync 失败不返回成功",
          file_err is not None and file_err.code == "FILE_FSYNC_FAILED",
          f"code={getattr(file_err, 'code', None)}")

    direrr_path = os.path.join(t28, "fsync-dir.jsonl")
    orig = (_be28.os.name, _be28.os.open, _be28.os.fsync, _be28.os.close)
    calls28 = {"n": 0, "closed": []}
    try:
        _be28.os.name = "posix"
        _be28.os.open = lambda path, flags: 99
        _be28.os.close = lambda fd: calls28["closed"].append(fd)

        def _fsync_then_fail(fd):
            calls28["n"] += 1
            if calls28["n"] >= 2:
                raise OSError(errno.EIO, "dir fsync failed")
            return None

        _be28.os.fsync = _fsync_then_fail
        try:
            _be28.append_event(direrr_path, dict(event28))
            dir_err = None
        except _be28.BoardEventError as exc:
            dir_err = exc
    finally:
        (_be28.os.name, _be28.os.open,
         _be28.os.fsync, _be28.os.close) = orig
    check("事件写入：目录 fsync 失败报 EVENT_NOT_DURABLE",
          dir_err is not None and dir_err.code == "EVENT_NOT_DURABLE"
          and calls28.get("closed") == [99],
          f"code={getattr(dir_err, 'code', None)} closed={calls28.get('closed')}")

    board_file = os.path.join(ws28, "audit-board.json")
    with open(board_file, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("{broken snapshot")
    rr_rec = run([BOARD, "show", "--workspace", ws28])
    rec_doc = _pj(rr_rec.stdout)
    check("崩溃恢复：快照损坏时从事件日志重建，recovered=true",
          rr_rec.returncode == 0 and rec_doc.get("recovered") is True
          and rec_doc.get("counts", {}).get("evidence") == 16,
          f"rc={rr_rec.returncode} recovered={rec_doc.get('recovered')}")
    try:
        repaired = json.load(open(board_file, encoding="utf-8"))
    except (OSError, ValueError):
        repaired = {}
    check("崩溃恢复：重建后快照重新可解析", bool(repaired.get("run_id") == RUN28))

    scan28 = os.path.join(t28, "scan")
    os.makedirs(scan28, exist_ok=True)
    with open(os.path.join(scan28, "a.sh"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("#!/bin/sh\neval \"$x\"\n")
    scan_out = os.path.join(t28, "scan.json")
    rr_scan = run([SINK28, scan28, "--json", scan_out, "--no-structural"])
    sd28 = _pj(open(scan_out, encoding="utf-8").read()) if os.path.exists(scan_out) else {}
    iso28 = (sd28.get("engine_status") or {}).get("isolation") or {}
    check("隔离默认值：未显式选择时结构分析器不在宿主机运行（mode=none）",
          rr_scan.returncode == 0 and iso28.get("mode") == "none"
          and iso28.get("host_execution") == "forbidden",
          f"rc={rr_scan.returncode} mode={iso28.get('mode')}")
    rr_host = run([SINK28, scan28, "--analyzer-mode", "host",
                   "--json", os.path.join(t28, "host.json")])
    check("隔离边界：host 模式缺显式授权 → 退出 2",
          rr_host.returncode == 2, f"rc={rr_host.returncode}")
    rr_sbx = run([SINK28, scan28, "--analyzer-mode", "sandbox",
                  "--json", os.path.join(t28, "sbx.json")])
    check("隔离边界：sandbox 模式缺镜像 → 退出 2",
          rr_sbx.returncode == 2, f"rc={rr_sbx.returncode}")
    p_unavail = _ss.parse_structural_stdout("STRUCT_UNAVAILABLE\n")
    p_hit = _ss.parse_structural_stdout("STRUCT_HIT\n")
    p_miss = _ss.parse_structural_stdout("STRUCT_MISS\n")
    check("A06 sandbox 引擎缺失 → None（不能伪装成未命中而丢弃命中）",
          p_unavail[0] is None and p_unavail[2] is False,
          f"result={p_unavail[0]} available={p_unavail[2]}")
    check("A06 sandbox 命中/未命中仍可区分",
          p_hit[0] is True and p_miss[0] is False,
          f"hit={p_hit[0]} miss={p_miss[0]}")

    walk_out = os.path.join(t28, "walk.json")
    orig_walk = _ss.os.walk
    old_argv = sys.argv
    def _walk_fail(top, topdown=True, onerror=None, followlinks=False):
        if onerror:
            onerror(PermissionError("walk denied"))
        return iter(())
    try:
        _ss.os.walk = _walk_fail
        sys.argv = ["sink_scan.py", scan28, "--json", walk_out, "--no-structural"]
        rc_walk = _ss.main()
    finally:
        _ss.os.walk = orig_walk
        sys.argv = old_argv
    wd28 = _pj(open(walk_out, encoding="utf-8").read()) if os.path.exists(walk_out) else {}
    wint28 = (wd28.get("scan_integrity") or {})
    check("遍历错误：onerror 被记录为 walk-error，verdict=failed",
          rc_walk == 0 and wint28.get("verdict") == "failed"
          and any(e.get("reason") == "walk-error" for e in wint28.get("walk_errors") or []),
          f"rc={rc_walk} verdict={wint28.get('verdict')}")

    l1_host = os.path.join(t28, "layer1-host.json")
    with open(l1_host, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"schema": "layer1-sinks/1.3", "findings": [],
                   "scan_integrity": {"complete": True, "files_scanned": 1,
                                      "files_skipped": 0, "files_partial": 0,
                                      "partial_files": [], "skipped_files": []},
                   "engine_status": {"enabled": True,
                                     "engines": {"semgrep": "host"},
                                     "rules_with_structural": 1,
                                     "regex_fallback": 0,
                                     "isolation": {"mode": "host",
                                                   "host_execution": "explicit-opt-in",
                                                   "image": None}}},
                  fh, ensure_ascii=False)
    import coverage_gate as cg28  # noqa: E402
    gate28 = cg28.check_scan_integrity(l1_host)
    check("门禁：结构分析器 host 模式记为覆盖缺口并阻断",
          gate28.get("verdict") == "failed"
          and any(b.get("code") == "LAYER1_ANALYZER_HOST"
                  for b in gate28.get("blocking") or []),
          f"verdict={gate28.get('verdict')}")

    rr_br = run([BENCH, "validate", "--manifest", os.path.join(HERE, "..", "assets", "bench", "manifest.json"),
                 "--require-real"])
    check("真实基准门禁：合成集 + real_firmware=pending → 拒绝",
          rr_br.returncode == 1 and "真实固件基准尚未建立" in rr_br.stderr,
          f"rc={rr_br.returncode}")


    print("\n[29/40] report_lint.py — 审计简报结构、状态词与证据定位")
    t29 = os.path.join(base, "reportlint29")
    os.makedirs(t29, exist_ok=True)
    report_lint = os.path.join(HERE, "report_lint.py")
    sample_report = os.path.join(HERE, "..", "assets", "report-lint-sample.md")
    rr_s29 = run([report_lint, "--report", sample_report, "--format", "json"])
    d_s29 = _pj(rr_s29.stdout) if rr_s29.stdout.strip() else {}
    sec_s29 = (d_s29.get("summary") or {}).get("sections") or {}
    check("report_lint：内置样例 --strict 通过且 JSON 契约完整",
          rr_s29.returncode == 0 and d_s29.get("passed") is True
          and d_s29.get("schema_version") == "report-lint/1.0"
          and sec_s29 and all(v == "ok" for v in sec_s29.values()),
          f"rc={rr_s29.returncode} sections={sec_s29}")
    check("report_lint：样例无问题、未执行项单独计数",
          d_s29.get("issues") == []
          and (d_s29.get("summary") or {}).get("not_run") == 2,
          f"issues={len(d_s29.get('issues') or [])} not_run={(d_s29.get('summary') or {}).get('not_run')}")

    bad_lines = [
        "# 审计工作简报",
        "",
        "## 0. 审计工作简报",
        "",
        "**状态**：已完成",
        "",
        "**关键发现**",
        "",
        "| ID | 位置 | 类型 | 优先级 | 置信度 | 验证状态 |",
        "|---|---|---|---|---|---|",
        "| F-001 | usr/sbin/httpd:0x2A30 | command-injection | P0 | CONFIRMED | Verified |",
        "",
        "## 1. 执行摘要",
        "",
        "此问题已全部完成整改。",
        "",
    ]
    bad29 = os.path.join(t29, "bad.md")
    with open(bad29, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(bad_lines))
    rr_b29 = run([report_lint, "--report", bad29, "--format", "json"])
    d_b29 = _pj(rr_b29.stdout) if rr_b29.stdout.strip() else {}
    codes_b29 = {i.get("code") for i in d_b29.get("issues") or [] if isinstance(i, dict)}
    check("report_lint：缺失区块、已完成冒充已验证、绝对化表述都被拒绝",
          rr_b29.returncode == 1 and d_b29.get("passed") is False
          and "SECTION_MISSING" in codes_b29
          and "STATUS_COMPLETED_NOT_VERIFIED" in codes_b29
          and "LANG_ABSOLUTE" in codes_b29,
          f"rc={rr_b29.returncode} codes={sorted(codes_b29)}")

    row29 = "| F-001 | usr/sbin/httpd:0x2A30 | command-injection | P0 | HYPOTHESIS | Implemented, Not Verified |"
    warn_lines = [
        "# 审计工作简报",
        "",
        "## 0. 审计工作简报",
        "",
        "**状态**：Implemented, Not Verified：范围=示例；结论=尚无结论。",
        "",
        "**关键发现**",
        "",
        "| ID | 位置 | 类型 | 优先级 | 置信度 | 验证状态 |",
        "|---|---|---|---|---|---|",
    ] + [row29.replace("F-001", f"F-00{i}").replace("0x2A30", f"0x2A3{i}")
         for i in range(1, 7)] + [
        "",
        "**验证**",
        "",
        "| 检查 | 方法 | 结果 | 范围与证据 |",
        "|---|---|---|---|",
        "| 示例检查 | 已测试 | Implemented, Not Verified | usr/sbin/httpd:0x2A30 |",
        "",
        "**未做**",
        "",
        "- not_run：真实设备复现。",
        "",
        "**待确认**",
        "",
        "1. 是否继续？",
        "",
    ]
    warn29 = os.path.join(t29, "warn.md")
    with open(warn29, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(warn_lines))
    rr_w29 = run([report_lint, "--report", warn29, "--format", "json"])
    d_w29 = _pj(rr_w29.stdout) if rr_w29.stdout.strip() else {}
    wcodes29 = {i.get("code") for i in d_w29.get("issues") or [] if isinstance(i, dict)}
    check("report_lint：warning 默认放行但显式披露",
          rr_w29.returncode == 0 and d_w29.get("passed") is True
          and "FINDINGS_TOO_MANY" in wcodes29,
          f"rc={rr_w29.returncode} codes={sorted(wcodes29)}")
    rr_ws29 = run([report_lint, "--report", warn29, "--format", "json", "--strict"])
    d_ws29 = _pj(rr_ws29.stdout) if rr_ws29.stdout.strip() else {}
    check("report_lint：--strict 把 warning 升级为失败",
          rr_ws29.returncode == 1 and d_ws29.get("passed") is False
          and (d_ws29.get("summary") or {}).get("strict") is True,
          f"rc={rr_ws29.returncode}")

    rr_m29 = run([report_lint, "--report", os.path.join(t29, "missing.md"),
                  "--format", "json"])
    d_m29 = _pj(rr_m29.stdout) if rr_m29.stdout.strip() else {}
    mcodes29 = {i.get("code") for i in d_m29.get("issues") or [] if isinstance(i, dict)}
    check("report_lint：输入文件不存在退出 2 且 JSON 可解析",
          rr_m29.returncode == 2 and "REPORT_NOT_FOUND" in mcodes29,
          f"rc={rr_m29.returncode} codes={sorted(mcodes29)}")

    with open(sample_report, encoding="utf-8") as fh:
        sample_text = fh.read().rstrip()
    cred_suffix = [
        "## 2. 凭据与脱敏探针",
        "",
        "- password=admin123",
        "- `token = \"ghp_1234567890abcdefghijklmnopqrstuvwxyz\"`",
        "```text",
        "token = \"abc123\"",
        "-----BEGIN RSA PRIVATE KEY-----",
        "```",
        "- AKIAIOSFODNN7EXAMPLE",
        "- github_pat_1234567890abcdefghijklmnopqrstuvwxyz",
        "- eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "- Authorization: Bearer abcdef123456",
        "- <!-- 默认口令 root/root -->",
        "- 密码：hunter2",
        "",
        "| 字段 | 值 |",
        "|---|---|",
        "| F-002 | password=table123 |",
        "",
    ]
    cred29 = os.path.join(t29, "credentials.md")
    with open(cred29, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(sample_text + "\n\n" + "\n".join(cred_suffix))
    rr_c29 = run([report_lint, "--report", cred29, "--format", "json"])
    d_c29 = _pj(rr_c29.stdout) if rr_c29.stdout.strip() else {}
    cred_issues29 = [
        i for i in d_c29.get("issues") or []
        if isinstance(i, dict) and i.get("code") == "CREDENTIAL_PLAINTEXT"
    ]
    check("report_lint：整篇扫描明文凭据并统一报 error，输出不回显值",
          rr_c29.returncode == 1 and d_c29.get("passed") is False
          and len(cred_issues29) == 11
          and (d_c29.get("summary") or {}).get("issues_by_code", {}).get(
              "CREDENTIAL_PLAINTEXT") == 11
          and all(
              i.get("severity") == "error"
              and (i.get("location") or {}).get("excerpt") in ("", "[已省略凭据]")
              for i in cred_issues29
          ),
          f"rc={rr_c29.returncode} cred={len(cred_issues29)}")
    secret_values29 = (
        "admin123", "abc123", "root/root", "hunter2", "table123",
        "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
        "AKIAIOSFODNN7EXAMPLE",
        "github_pat_1234567890abcdefghijklmnopqrstuvwxyz",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "Bearer abcdef123456",
    )
    leaked29 = [v for v in secret_values29 if v in rr_c29.stdout]
    check("report_lint：凭据命中的 JSON 不泄露原始值",
          not leaked29, f"leaked={leaked29}")

    rr_cps29 = run([report_lint, "--report", cred29, "--format", "json",
                    "--status-profile", "reporting-style"])
    d_cps29 = _pj(rr_cps29.stdout) if rr_cps29.stdout.strip() else {}
    cps_codes29 = {
        i.get("code") for i in d_cps29.get("issues") or [] if isinstance(i, dict)
    }
    check("report_lint：reporting-style 档同样拒绝明文凭据",
          rr_cps29.returncode == 1
          and "CREDENTIAL_PLAINTEXT" in cps_codes29,
          f"rc={rr_cps29.returncode} codes={sorted(cps_codes29)}")

    safe_suffix = [
        "## 2. 脱敏白名单探针",
        "",
        "- password = request.args.get(\"password\")",
        "- token = os.environ[\"API_TOKEN\"]",
        "- password = nvram_get(\"password\")",
        "- password = config.password",
        "- password = <例：admin123>",
        "- token = ***",
        "- password = ...",
        "- password = …",
        "- password = REDACTED",
        "- password = 已脱敏",
        "- password = 指纹",
        "- password = SHA256:ab12cd34…",
        "- password = SHA256:<hash>",
        "- password = MD5-crypt",
        "- 密码：SHA512-crypt",
        "- token: 无",
        "- password: 未设置",
        "- token = AKIA…（20 字符）",
        "- token = <前 4 位>…（20 字符）",
        "- token = $API_TOKEN",
        "- token = ${API_TOKEN}",
        "- token = {{token}}",
        "- token = {{ token }}",
        "- Authorization: Bearer <token>",
        "- Authorization: Bearer ***",
        "- Authorization: Bearer $TOKEN",
        "- Authorization: Bearer REDACTED",
        "- 默认口令 <admin123>",
        "- 密码为 <root/root>",
        "- 密码为空",
        "- <例：telnetd 默认开启，口令 root/root>",
        "",
    ]
    safe29 = os.path.join(t29, "safe.md")
    with open(safe29, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(sample_text + "\n\n" + "\n".join(safe_suffix))
    rr_safe29 = run([report_lint, "--report", safe29, "--format", "json"])
    d_safe29 = _pj(rr_safe29.stdout) if rr_safe29.stdout.strip() else {}
    safe_codes29 = {
        i.get("code") for i in d_safe29.get("issues") or [] if isinstance(i, dict)
    }
    check("report_lint：占位符、指纹和非字面量表达式不误报",
          rr_safe29.returncode == 0 and d_safe29.get("passed") is True
          and "CREDENTIAL_PLAINTEXT" not in safe_codes29,
          f"rc={rr_safe29.returncode} codes={sorted(safe_codes29)}")

    tpl_report29 = os.path.join(HERE, "..", "assets", "report-template.md")
    rr_tpl29 = run([report_lint, "--report", tpl_report29, "--format", "json"])
    d_tpl29 = _pj(rr_tpl29.stdout) if rr_tpl29.stdout.strip() else {}
    tpl_codes29 = {
        i.get("code") for i in d_tpl29.get("issues") or [] if isinstance(i, dict)
    }
    check("report_lint：模板中的脱敏占位与指纹不误报凭据",
          "CREDENTIAL_PLAINTEXT" not in tpl_codes29,
          f"codes={sorted(tpl_codes29)}")

    print("\n[30/40] evidence_verify.py — Schema / Semantic / Artifact 三层验证")
    evidence_test = os.path.join(HERE, "evidence_verify_selftest.py")
    rr_e29 = run([evidence_test])
    check("evidence_verify：三层验证独立测试全通过",
          rr_e29.returncode == 0 and "通过: 179   失败: 0" in rr_e29.stdout
          and "全部通过" in rr_e29.stdout,
          f"rc={rr_e29.returncode}")
    check("evidence_verify：独立测试不依赖宿主机真实固件",
          "Traceback" not in (rr_e29.stdout + rr_e29.stderr)
          and "R-02 evidence 三层验证独立测试" in rr_e29.stdout,
          f"stdout={len(rr_e29.stdout)} bytes")


    print("\n[31/40] bench_real_manifest.py — 真实基准 manifest 组装（准入/哈希/分区）")
    manifest_test = os.path.join(HERE, "bench_real_manifest_selftest.py")
    rr_m31 = run([manifest_test])
    check("bench_real_manifest：准入样本组装独立测试全通过",
          rr_m31.returncode == 0 and "通过: 8   失败: 0" in rr_m31.stdout,
          f"rc={rr_m31.returncode}")
    check("bench_real_manifest：测试不依赖真实固件下载",
          "Traceback" not in (rr_m31.stdout + rr_m31.stderr)
          and "[bench_real_manifest_selftest]" in rr_m31.stdout,
          f"stdout={len(rr_m31.stdout)} bytes")

    print("\n[32/40] bench_firmware_ingest.py / bench_admission.py — 采集、哈希与 A–F 门禁")
    ingest_test = os.path.join(HERE, "bench_ingest_selftest.py")
    rr_m32 = run([ingest_test])
    m32 = re.search(r"通过:\s*(\d+)\s+失败:\s*(\d+)\s+总断言:\s*(\d+)\s+跳过:\s*(\d+)",
                    rr_m32.stdout)
    m32_pass = int(m32.group(1)) if m32 else -1
    m32_fail = int(m32.group(2)) if m32 else -1
    m32_total = int(m32.group(3)) if m32 else -1
    m32_skip = int(m32.group(4)) if m32 else -1
    m32_ok = bool(m32) and m32_fail == 0 and m32_total == m32_pass + m32_fail and (
        (m32_skip == 0 and m32_pass == 158)
        or (m32_skip == 1 and m32_pass == 156
            and "SKIP junction 逃逸拒绝" in rr_m32.stdout))
    check("bench_ingest：ingest/admission 独立测试全通过",
          rr_m32.returncode == 0 and m32_ok,
          f"rc={rr_m32.returncode} pass={m32_pass} fail={m32_fail} skip={m32_skip} "
          f"tail={rr_m32.stdout.strip()[-120:]}")
    check("bench_ingest：测试只读本地夹具、无 Traceback",
          "Traceback" not in (rr_m32.stdout + rr_m32.stderr) and m32_ok,
          f"stdout={len(rr_m32.stdout)} bytes skip={m32_skip}")

    print("\n[33/40] bench_label_review.py / bench_split_guard.py — 复核独立性与 Holdout 隔离")
    review_test = os.path.join(HERE, "bench_review_selftest.py")
    rr_m33 = run([review_test])
    check("bench_review：标签复核与 split 审计独立测试全通过",
          rr_m33.returncode == 0 and "通过: 49 失败: 0 总断言: 49" in rr_m33.stdout,
          f"rc={rr_m33.returncode} tail={rr_m33.stdout.strip()[-120:]}")
    check("bench_review：测试不依赖真实固件与网络",
          "Traceback" not in (rr_m33.stdout + rr_m33.stderr)
          and "PASS  audit 输出 split-audit/1.0" in rr_m33.stdout,
          f"stdout={len(rr_m33.stdout)} bytes")

    print("\n[34/40] bench_real_pipeline.py — ingest → 复核 → 准入 → manifest → split → 评测")
    pipeline_test = os.path.join(HERE, "bench_real_pipeline_selftest.py")
    rr_m34 = run([pipeline_test])
    check("bench_pipeline：真实基准端到端夹具全通过",
          rr_m34.returncode == 0 and "通过: 25 失败: 0" in rr_m34.stdout,
          f"rc={rr_m34.returncode} tail={rr_m34.stdout.strip()[-160:]}")
    check("bench_pipeline：不使用真实固件下载且无 Traceback",
          "Traceback" not in (rr_m34.stdout + rr_m34.stderr)
          and "[bench_real_pipeline_selftest]" in rr_m34.stdout,
          f"stdout={len(rr_m34.stdout)} bytes")

    print("\n[35/40] bench_source_common.py / adapter_iotvulbench.py / adapter_iot_vulhub.py — 来源适配器")
    source_test = os.path.join(HERE, "bench_source_selftest.py")
    rr_m35 = run([source_test])
    check("bench_source：两个来源适配器独立测试全通过",
          rr_m35.returncode == 0 and "通过: 18 失败: 0" in rr_m35.stdout
          and "结果: PASS" in rr_m35.stdout,
          f"rc={rr_m35.returncode} tail={rr_m35.stdout.strip()[-160:]}")
    check("bench_source：只读本地仓库、无网络且无 Traceback",
          "Traceback" not in (rr_m35.stdout + rr_m35.stderr)
          and "不联网" in rr_m35.stdout,
          f"stdout={len(rr_m35.stdout)} bytes")

    print("\n[36/40] delivery_gate.py / delivery_package_check.py — 最终交付边界")
    delivery_test = os.path.join(HERE, "delivery_gate_selftest.py")
    rr_m36 = run([delivery_test])
    check("delivery_gate：Lint/Coverage/Evidence 组合门禁独立测试全通过",
          rr_m36.returncode == 0 and "通过: 75   失败: 0" in rr_m36.stdout
          and "总断言: 75" in rr_m36.stdout,
          f"rc={rr_m36.returncode} tail={rr_m36.stdout.strip()[-160:]}")
    check("delivery_gate：失败记录为 BLOCKED、无 Traceback",
          "Traceback" not in (rr_m36.stdout + rr_m36.stderr)
          and "[delivery_gate_selftest]" in rr_m36.stdout,
          f"stdout={len(rr_m36.stdout)} bytes")

    package_test = os.path.join(HERE, "delivery_package_check_selftest.py")
    rr_pkg36 = run([package_test])
    check("delivery_package_check：目录/ZIP/tar 与名称变体回归全通过",
          rr_pkg36.returncode == 0
          and "通过: 12 失败: 0 总断言: 12" in rr_pkg36.stdout,
          f"rc={rr_pkg36.returncode} tail={rr_pkg36.stdout.strip()[-160:]}")
    check("delivery_package_check：结构化结果通过契约且不回显秘密内容",
          "delivery-package-check 契约校验" in rr_pkg36.stdout
          and "结果不回显秘密文件内容" in rr_pkg36.stdout
          and "Traceback" not in (rr_pkg36.stdout + rr_pkg36.stderr),
          f"stdout={len(rr_pkg36.stdout)} bytes")

    print("\n[37/40] phase5_gate.py — Phase 5 正式入口（报告生成后自动 strict Lint）")
    phase5_test = os.path.join(HERE, "phase5_gate_selftest.py")
    rr_m37 = run([phase5_test])
    check("phase5_gate：自动 Lint + Coverage + Delivery 编排独立测试全通过",
          rr_m37.returncode == 0 and "通过: 41 失败: 0 总断言: 41" in rr_m37.stdout
          and "全部通过" in rr_m37.stdout,
          f"rc={rr_m37.returncode} tail={rr_m37.stdout.strip()[-160:]}")
    check("phase5_gate：失败路径生成 BLOCKED 记录、无 Traceback",
          "Traceback" not in (rr_m37.stdout + rr_m37.stderr)
          and "[phase5_gate_selftest]" in rr_m37.stdout,
          f"stdout={len(rr_m37.stdout)} bytes")

    print("\n[38/40] check_docs.py — 文档链接、路由与围栏检查")
    doc_json = os.path.join(base, "doc-check.json")
    rr_m38 = run([os.path.join(HERE, "check_docs.py"),
                  "--root", os.path.dirname(HERE), "--json", doc_json])
    doc = {}
    if os.path.isfile(doc_json):
        with open(doc_json, encoding="utf-8") as f:
            doc = json.load(f)
    check("check_docs：仓库文档链接、路由引用与代码围栏全部通过",
          rr_m38.returncode == 0 and doc.get("ok") is True
          and int((doc.get("counts") or {}).get("files") or 0) >= 48
          and not (doc.get("issues") or []),
          f"rc={rr_m38.returncode} files={(doc.get('counts') or {}).get('files')} "
          f"issues={len(doc.get('issues') or [])}")

    scope_files = set(doc.get("files_checked") or [])
    check("check_docs：扫描范围覆盖 AGENTS.md、docs/agents 与 assets",
          {"AGENTS.md", "docs/agents/issue-tracker.md", "docs/agents/triage-labels.md",
           "docs/agents/domain.md"} <= scope_files
          and any(p.startswith("assets/") for p in scope_files),
          f"files={len(scope_files)}")

    root_dir = os.path.dirname(HERE)
    glossary_path = os.path.join(root_dir, "GLOSSARY.md")
    glossary_text = ""
    if os.path.isfile(glossary_path):
        with open(glossary_path, encoding="utf-8") as f:
            glossary_text = f.read()
    core_terms = (
        "FirmwareManifest", "AuditTask", "Fact", "Candidate", "Hint", "Intent",
        "Evidence", "Coverage Gate", "strict 档位", "Delivery Gate", "Benchmark",
        "EmulationResult", "EALB", "G1–G3", "G4–G7", "cve-hit", "cve-reachable",
        "cve-exploitable", "cve-nonreachable",
    )
    glossary_entries = [
        block.strip() for block in re.split(r"\n\s*\n", glossary_text)
        if re.match(r"^\*\*[^*]+\*\*:", block.strip())
    ]
    glossary_has_authority = all(
        "权威来源：" in block
        and re.search(r"\]\((?:references/|scripts/|SKILL\.md)", block)
        for block in glossary_entries
    )
    check("GLOSSARY.md 收录核心领域术语，且每条都有权威来源链接",
          "GLOSSARY.md" in scope_files
          and all(f"**{term}**:" in glossary_text for term in core_terms)
          and len(glossary_entries) >= 25 and glossary_has_authority,
          f"entries={len(glossary_entries)} core={len(core_terms)}")

    adr_dir = os.path.join(root_dir, "docs", "adr")
    adr_files = []
    if os.path.isdir(adr_dir):
        adr_files = sorted(
            n for n in os.listdir(adr_dir)
            if re.match(r"^\d{4}-[a-z0-9-]+\.md$", n)
        )
    adr_texts = []
    for name in adr_files:
        with open(os.path.join(adr_dir, name), encoding="utf-8") as f:
            adr_texts.append(f.read())
    adr_shapes = all(
        len(re.findall(r"(?m)^# .+$", body)) == 1 and len(body.strip()) >= 120
        for body in adr_texts
    )
    adr_all = "\n".join(adr_texts)
    check("docs/adr 至少 3 篇顺序编号 ADR，且每篇有单一标题与决策正文",
          len(adr_files) >= 3 and adr_shapes
          and any(p.startswith("docs/adr/") for p in scope_files),
          f"adrs={len(adr_files)}")
    check("ADR 记录证据绑定、strict fail-closed 与真实基准取舍",
          all(token in adr_all
              for token in ("run_id", "strict", "REAL_DATASET_MISSING")),
          "run_id/strict/REAL_DATASET_MISSING")

    bad_docs = os.path.join(base, "bad-docs")
    os.makedirs(os.path.join(bad_docs, "references"), exist_ok=True)
    with open(os.path.join(bad_docs, "README.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("# bad\n\n[missing](missing.md)\n")
    with open(os.path.join(bad_docs, "SKILL.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("# bad\n\nCONFIRMED HYPOTHESIS Coverage Evidence Scheduler Hint Phase 0 Phase 5\n")
    for rel, missing in (("AGENTS.md", "missing-agents.md"),
                         ("docs/agents/note.md", "missing-agent-doc.md"),
                         ("assets/note.md", "missing-asset.md"),
                         (".hidden/note.md", "missing-hidden.md")):
        p = os.path.join(bad_docs, rel.replace("/", os.sep))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write("# bad\n\n[missing](%s)\n" % missing)
    fence_doc = os.path.join(bad_docs, "docs", "agents", "fence.md")
    with open(fence_doc, "w", encoding="utf-8", newline="\n") as f:
        f.write("# bad\n\n```text\nunclosed fence\n")
    bad_json = os.path.join(base, "bad-doc-check.json")
    rr_bad = run([os.path.join(HERE, "check_docs.py"),
                  "--root", bad_docs, "--json", bad_json, "--quiet"])
    codes = []
    bad_issues = []
    if os.path.isfile(bad_json):
        with open(bad_json, encoding="utf-8") as f:
            bad_issues = json.load(f).get("issues") or []
        codes = [i.get("code") for i in bad_issues]
    check("check_docs：缺链接与缺参考文件时失败并给出 LINK_MISSING / REF_MISSING",
          rr_bad.returncode == 1 and "LINK_MISSING" in codes and "REF_MISSING" in codes,
          f"rc={rr_bad.returncode} codes={sorted(set(codes))}")
    bad_link_paths = {i.get("path") for i in bad_issues if i.get("code") == "LINK_MISSING"}
    check("check_docs：AGENTS.md、docs/agents、assets 的新增文档也做链接检查（跳过以 . 开头的目录和文件）",
          {"AGENTS.md", "docs/agents/note.md", "assets/note.md"} <= bad_link_paths
          and ".hidden/note.md" not in bad_link_paths,
          f"paths={sorted(bad_link_paths)[:8]}")
    fence_paths = {i.get("path") for i in bad_issues if i.get("code") == "FENCE_UNBALANCED"}
    check("check_docs：docs/agents 的未闭合代码围栏报 FENCE_UNBALANCED",
          "docs/agents/fence.md" in fence_paths,
          f"fence_paths={sorted(fence_paths)}")

    link_docs = os.path.join(base, "link-docs")
    os.makedirs(os.path.join(link_docs, "references"), exist_ok=True)
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import check_docs as _cd
    for ref in _cd.REQUIRED:
        with open(os.path.join(link_docs, "references", ref), "w", encoding="utf-8", newline="\n") as f:
            f.write("# ref\n")
    with open(os.path.join(link_docs, "SKILL.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("# ok\n\nCONFIRMED HYPOTHESIS Coverage Evidence Scheduler Hint Phase 0 Phase 5\n")
    outside_docs = os.path.join(base, "outside-docs")
    os.makedirs(outside_docs, exist_ok=True)
    with open(os.path.join(outside_docs, "secret.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("# secret\n")
    with open(os.path.join(link_docs, "secret.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("# decoy inside link_docs for the Windows lexical .. target\n")
    with open(os.path.join(base, "secret.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("# actual POSIX target of linked-out/../secret.md (outside link_docs)\n")

    link_dir = os.path.join(link_docs, "linked-out")
    dir_linked = _make_dir_link(link_dir, outside_docs)
    orphan_out = os.path.join(link_docs, "orphan-out")
    orphan_linked = _make_dir_link(orphan_out, outside_docs)

    link_file = os.path.join(link_docs, "linked-secret.md")
    file_linked = False
    file_link_err = ""
    try:
        os.symlink(os.path.join(outside_docs, "secret.md"), link_file)
        file_linked = True
    except (OSError, NotImplementedError) as exc:
        file_link_err = str(exc) or type(exc).__name__

    dangling = os.path.join(link_docs, "dangling")
    dangling_target = os.path.join(base, "dangling-target")
    dangling_linked = False
    if os.name == "nt":
        try:
            os.makedirs(dangling_target, exist_ok=True)
        except OSError:
            pass
    if _make_dir_link(dangling, dangling_target):
        if os.name == "nt":
            try:
                os.rmdir(dangling_target)
            except OSError:
                pass
        dangling_linked = not os.path.exists(dangling)

    links = ["[file](linked-out/secret.md)", "[dir](linked-out)", "[gone](docs/gone.md)",
             "[dangling](dangling)", "[dotdot](linked-out/../secret.md)"]
    if file_linked:
        links.append("[filelink](linked-secret.md)")
    with open(os.path.join(link_docs, "README.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("# ok\n\n" + "\n".join(links) + "\n")

    link_json = os.path.join(base, "link-doc-check.json")
    rr_link = run([os.path.join(HERE, "check_docs.py"),
                   "--root", link_docs, "--json", link_json, "--quiet"])
    link_issues = []
    if os.path.isfile(link_json):
        with open(link_json, encoding="utf-8") as f:
            link_issues = json.load(f).get("issues") or []
    escape_msgs = [i.get("message", "") for i in link_issues if i.get("code") == "LINK_ESCAPE"]
    missing_msgs = [i.get("message", "") for i in link_issues if i.get("code") == "LINK_MISSING"]
    escape_ok = (dir_linked and rr_link.returncode == 1
                 and any("linked-out/secret.md" in m for m in escape_msgs)
                 and any(m.endswith("linked-out") for m in escape_msgs))
    detail = (f"rc={rr_link.returncode} linked={dir_linked}/{file_linked} "
              f"codes={sorted({i.get('code') for i in link_issues})}")
    if file_linked or os.name != "nt":
        check("check_docs：指向仓库外的 symlink/junction 报 LINK_ESCAPE",
              escape_ok and any("linked-secret.md" in m for m in escape_msgs),
              detail)
    else:
        check("check_docs：指向仓库外的目录 symlink/junction 报 LINK_ESCAPE",
              escape_ok, detail)
        skip("check_docs：指向仓库外的文件 symlink 报 LINK_ESCAPE",
             "Windows 无法创建文件 symlink: " + (file_link_err or "原因未知"))
    check("check_docs：不存在的链接目标仍报 LINK_MISSING",
          rr_link.returncode == 1 and any("docs/gone.md" in m for m in missing_msgs),
          f"missing={len(missing_msgs)}")
    check("check_docs：dangling symlink/junction 报 LINK_MISSING",
          dangling_linked and os.path.lexists(dangling) and not os.path.exists(dangling)
          and any(m.endswith("dangling") for m in missing_msgs),
          f"dangling_linked={dangling_linked} missing={len(missing_msgs)}")
    orphan_escape = any(i.get("code") == "LINK_ESCAPE" and i.get("path") == "orphan-out"
                        for i in link_issues)
    check("check_docs：未在 Markdown 中引用的仓库外目录 symlink/junction 也报 LINK_ESCAPE",
          orphan_linked and orphan_escape,
          f"orphan_linked={orphan_linked} orphan_escape={orphan_escape}")

    dotdot_escaped = any("linked-out/../secret.md" in m for m in escape_msgs)
    if os.name == "nt" and not dotdot_escaped:
        from unittest import mock
        joined_dotdot = os.path.join(os.path.abspath(link_docs), "linked-out", "..", "secret.md")
        orig_realpath = os.path.realpath

        def _posix_realpath(path):
            if os.path.normcase(path) == os.path.normcase(joined_dotdot):
                return os.path.join(base, "secret.md")
            return orig_realpath(path)

        with mock.patch("os.path.realpath", _posix_realpath):
            sim_doc = _cd.check(link_docs)
        dotdot_escaped = any(
            i.get("code") == "LINK_ESCAPE" and "linked-out/../secret.md" in i.get("message", "")
            for i in sim_doc.get("issues", []))
    check("check_docs：symlink 后接 .. 时按真实路径判边界（POSIX 语义）",
          dotdot_escaped,
          f"escaped={dotdot_escaped}")

    # ── 39. issue tracker 离线契约（M13-03）──────────────────────────────────
    print(f"\n[39/{NGROUPS}] issue_contract.py — issue tracker 离线契约与 fake gh 预检")
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import issue_contract as ic

    man = ic.load_manifest()
    man_errs = ic.validate_manifest(man)
    check("issue_contract：manifest schema、权限与操作清单有效",
          not man_errs, "；".join(man_errs[:3]))
    ops = man.get("operations") or []
    wops = [o for o in ops if o.get("kind") == "write"]
    check("issue_contract：10 个操作（3 读 7 写）且写操作都声明确认与回读",
          len(ops) == 10 and len(wops) == 7
          and all(o.get("requires_repo_confirmation") is True
                  and o.get("requires_intent_confirmation") is True
                  and o.get("readback") for o in wops),
          f"ops={len(ops)} write={len(wops)}")
    doc_text = ic.load_doc()
    sync_errs = ic.doc_sync_errors(man, doc_text)
    check("issue_contract：issue-tracker.md 与 manifest 关键命令双向同步",
          not sync_errs, "；".join(sync_errs[:3]))
    bad_doc = doc_text.replace("gh issue close <number>", "gh issue close-typo <number>")
    bad_fence = doc_text + "\n```bash\ngh issue close-typo 1\n```\n"
    bad_readback = doc_text.replace("gh issue view <number> --json state", "")
    check("issue_contract：文档改动命令后同步检查会报错",
          bool(ic.doc_sync_errors(man, bad_doc))
          and any("gh issue close-typo" in e
                  for e in ic.doc_sync_errors(man, bad_fence))
          and any("--json state" in e
                  for e in ic.doc_sync_errors(man, bad_readback)))

    fake_gh = os.path.join(base, "fake_gh.py")
    fake_src = "\n".join([
        "import json, os, sys",
        "state = json.load(open(os.environ['FAKE_GH_STATE'], encoding='utf-8'))",
        "args = sys.argv[1:]",
        "with open(state['log'], 'a', encoding='utf-8') as fh:",
        "    fh.write(' '.join(args) + '\\n')",
        "if args == ['--version']:",
        "    print('gh version ' + state['version'] + ' (2026-11-25)')",
        "    sys.exit(0)",
        "if args[:2] == ['auth', 'status']:",
        "    sys.exit(0 if state.get('auth_ok') else 1)",
        "if args[:2] == ['repo', 'view']:",
        "    fields = args[3].split(',') if len(args) > 3 else []",
        "    out = {}",
        "    for field in fields:",
        "        if field == 'nameWithOwner':",
        "            out['nameWithOwner'] = state['repo']",
        "        elif field == 'viewerPermission':",
        "            out['viewerPermission'] = state['permission']",
        "    print(json.dumps(out))",
        "    sys.exit(0)",
        "print('unexpected fake gh args: ' + repr(args), file=sys.stderr)",
        "sys.exit(2)",
    ]) + "\n"
    with open(fake_gh, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(fake_src)
    state_file = os.path.join(base, "fake_gh_state.json")
    log_file = os.path.join(base, "fake_gh.log")

    def _fake_state(**kw):
        st = {"version": "2.106.0", "auth_ok": True, "repo": man["repository"],
              "permission": "ADMIN", "log": log_file}
        st.update(kw)
        with open(state_file, "w", encoding="utf-8") as fh:
            json.dump(st, fh)

    def _pf(oid, **kw):
        return ic.preflight(oid, gh_cmd=[PY, fake_gh],
                            env={"FAKE_GH_STATE": state_file}, **kw)

    _fake_state()
    r_ok = _pf("issue.view")
    check("issue_contract：预检成功路径允许只读操作",
          r_ok.get("decision") == "allow" and r_ok.get("mode") == "cli"
          and r_ok.get("repository") == man["repository"],
          f"decision={r_ok.get('decision')} reasons={r_ok.get('reasons')}")

    r_missing = ic.preflight("issue.view", gh_cmd=[os.path.join(base, "missing-gh.exe")],
                             env={"FAKE_GH_STATE": state_file})
    check("issue_contract：gh CLI 不存在时拒绝",
          r_missing.get("decision") == "deny"
          and "cli_missing" in (r_missing.get("reasons") or []),
          str(r_missing.get("reasons")))

    _fake_state(auth_ok=False)
    r_auth = _pf("issue.view")
    check("issue_contract：未认证时拒绝",
          r_auth.get("decision") == "deny"
          and "not_authenticated" in (r_auth.get("reasons") or []),
          str(r_auth.get("reasons")))

    _fake_state(repo="someone/other")
    r_repo = _pf("issue.view")
    check("issue_contract：错误仓库时拒绝",
          r_repo.get("decision") == "deny"
          and "wrong_repo" in (r_repo.get("reasons") or []),
          str(r_repo.get("reasons")))

    _fake_state(permission="OWNER")
    r_perm = _pf("issue.view")
    check("issue_contract：未知 viewerPermission 时拒绝",
          r_perm.get("decision") == "deny"
          and "unknown_permission" in (r_perm.get("reasons") or []),
          str(r_perm.get("reasons")))

    perm_bad = []
    for perm in ("READ", "TRIAGE", "WRITE", "MAINTAIN", "ADMIN"):
        _fake_state(permission=perm)
        rr = _pf("issue.view")
        ww = _pf("issue.create", intent_confirmed=True, repo_confirmed=True)
        if rr.get("decision") != "allow":
            perm_bad.append(f"{perm}:read={rr.get('decision')}")
        want = "deny" if perm == "READ" else "allow"
        if ww.get("decision") != want:
            perm_bad.append(f"{perm}:write={ww.get('decision')}")
    check("issue_contract：权限矩阵 READ 只读，TRIAGE+ 可写",
          not perm_bad, "；".join(perm_bad[:4]))

    _fake_state()
    r_no_intent = _pf("issue.create", intent_confirmed=False, repo_confirmed=True)
    r_no_repo = _pf("issue.create", intent_confirmed=True, repo_confirmed=False)
    check("issue_contract：写操作未确认意图或目标仓库时拒绝",
          r_no_intent.get("decision") == "deny"
          and "intent_not_confirmed" in (r_no_intent.get("reasons") or [])
          and r_no_repo.get("decision") == "deny"
          and "repo_not_confirmed" in (r_no_repo.get("reasons") or []),
          f"intent={r_no_intent.get('reasons')} repo={r_no_repo.get('reasons')}")

    _fake_state(version="2.93.0")
    r_sub_old = _pf("issue.add_sub_issue", intent_confirmed=True, repo_confirmed=True)
    r_blk_old = _pf("issue.add_blocked_by", intent_confirmed=True, repo_confirmed=True)
    r_create_old = _pf("issue.create", intent_confirmed=True, repo_confirmed=True)
    _fake_state(version="2.94.0")
    r_sub_294 = _pf("issue.add_sub_issue", intent_confirmed=True, repo_confirmed=True)
    check("issue_contract：gh<2.94 时子 issue / 阻塞关系走 API fallback",
          r_sub_old.get("decision") == "fallback" and r_sub_old.get("mode") == "api"
          and r_blk_old.get("decision") == "fallback" and r_blk_old.get("mode") == "api"
          and r_create_old.get("decision") == "allow"
          and r_sub_294.get("decision") == "allow",
          f"sub={r_sub_old.get('decision')} blk={r_blk_old.get('decision')} "
          f"create={r_create_old.get('decision')} 2.94={r_sub_294.get('decision')}")

    check("issue_contract：回读比较只接受预期字段一致",
          ic.readback_matches({"state": "CLOSED"}, {"state": "CLOSED", "number": 1})
          and not ic.readback_matches({"state": "CLOSED"}, {"state": "OPEN"})
          and not ic.readback_matches({"state": "CLOSED"}, {"number": 1})
          and not ic.readback_matches([], [])
          and not ic.readback_matches("", "")
          and not ic.readback_matches({}, {}),
          "readback subset compare")

    _fake_state()
    write_bad = []
    for op in wops:
        oid = op["id"]
        good = ic.evaluate_write(oid, gh_cmd=[PY, fake_gh],
                                 env={"FAKE_GH_STATE": state_file},
                                 intent_confirmed=True, repo_confirmed=True,
                                 expected={"state": "CLOSED"},
                                 actual={"state": "CLOSED", "number": 1})
        bad = ic.evaluate_write(oid, gh_cmd=[PY, fake_gh],
                                env={"FAKE_GH_STATE": state_file},
                                intent_confirmed=True, repo_confirmed=True,
                                expected={"state": "CLOSED"},
                                actual={"state": "OPEN"})
        if not good.get("ok") or good.get("decision") != "allow":
            write_bad.append(oid + ":good=" + str(good.get("decision")))
        if bad.get("ok") or "readback_mismatch" not in (bad.get("reasons") or []):
            write_bad.append(oid + ":bad=" + str(bad.get("decision")))
    check("issue_contract：每个写操作在预检通过且回读一致时才成功，回读不一致拒绝",
          not write_bad, "；".join(write_bad[:4]))

    calls = []
    if os.path.isfile(log_file):
        with open(log_file, encoding="utf-8") as fh:
            calls = [line.strip() for line in fh if line.strip()]
    non_read = [c for c in calls
                if not (c == "--version" or c.startswith("auth status")
                        or c.startswith("repo view"))]
    check("issue_contract：预检只调用 gh 只读命令",
          bool(calls) and not non_read,
          f"calls={len(calls)} non_read={non_read[:2]}")

    # ── 40. e2e dry-run 成功标准 ───────────────────────────────────────────────
    print(f"\n[40/{NGROUPS}] e2e_dryrun_check.py — 真实固件 dry-run 产物与成功标准")
    e2e_base = os.path.join(base, "e2e")
    e2e_work = os.path.join(e2e_base, "fw-audit", "demo")
    e2e_rootfs = os.path.join(e2e_work, "01-extract", "rootfs")
    os.makedirs(e2e_rootfs, exist_ok=True)
    fixture_files = {
        "bin/busybox": b"\x7fELF" + b"\x00" * 60,
        "etc/init.d/rcS": b"#!/bin/sh\n",
        "etc/config/network": b"config interface 'lan'\n",
        "www/index.html": b"<html></html>\n",
    }
    for rel, data in fixture_files.items():
        full = os.path.join(e2e_rootfs, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(data)
    firmware = os.path.join(e2e_work, "firmware.bin")
    with open(firmware, "wb") as fh:
        fh.write(b"e2e-fixture-firmware\n")
    fw_sha = hashlib.sha256(open(firmware, "rb").read()).hexdigest()
    fw_size = os.path.getsize(firmware)

    def _e2e_write_json(name, obj):
        path = os.path.join(e2e_work, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, ensure_ascii=False, indent=2)

    manifest_ok = {
        "schema": "firmware-manifest/1.0",
        "id": "FW-E2E-DEMO",
        "vendor": "Fixture",
        "product": "Demo",
        "version": "1",
        "arch": "x86_64",
        "image": {"path": "firmware.bin", "sha256": fw_sha, "size": fw_size},
        "unpack": {"rootfs": "01-extract/rootfs", "tool": "fixture"},
    }
    tool_index = {
        "schema": "tool-index/1.0",
        "tool": "tool_index.py",
        "tool_version": "1.0",
        "generated_at": "2026-01-01T00:00:00Z",
        "profile": "all",
        "notes": "fixture",
        "host": {"os": "test", "release": "1", "machine": "x86_64",
                 "python": "3", "is_windows": False},
        "registry": {"version": "1.0", "tools": 0, "source": "fixture"},
        "tools": [],
        "phases": [],
        "summary": {"total": 0, "available": 0, "degraded": 0, "missing": 0},
    }
    t1 = ["bin/busybox", "etc/init.d/rcS", "etc/config/network"]
    t3 = ["www/index.html"]
    _e2e_write_json("00-manifest.json", manifest_ok)
    _e2e_write_json("00-metrics.json", {
        "image": {"path": "firmware.bin", "sha256": fw_sha, "size": fw_size}
    })
    _e2e_write_json("00-tool-index.json", tool_index)
    with open(os.path.join(e2e_work, "00-scope.md"), "w", encoding="utf-8") as fh:
        fh.write("# scope\n\nSHA256: `" + fw_sha + "`\n")
    _e2e_write_json("01-manifest.json", {
        "rootfs_ok": True,
        "attempts": [{"tool": "fixture", "verdict": "success"}],
        "final": {"rootfs_dir": "01-extract/rootfs"},
    })
    _e2e_write_json("02-tiering.json", {
        "rootfs_analysis": {
            "file_count": 4,
            "tiering": {
                "t1_list": t1,
                "t2_list": [],
                "t3_list": t3,
                "skip_list": [],
                "ealoc_total": 10,
                "agents": 1,
            },
        }
    })
    plan_rows = "\n".join(
        f"| [ ] | `{name}` | {tier} | 1 |"
        for name, tier in [(x, "T1") for x in t1] + [(x, "T3") for x in t3]
    )
    with open(os.path.join(e2e_work, "03-audit-plan.md"), "w", encoding="utf-8") as fh:
        fh.write("# plan\n\n| 完成 | 文件 | Tier | text_kb |\n|---|---|---|---|\n"
                 + plan_rows + "\n")
    _e2e_write_json("20-tasks.json", {
        "schema": "audit-task/1.0",
        "task_id": "AT-E2E-DEMO",
        "manifest_id": "FW-E2E-DEMO",
        "profile": "strict",
        "scope": {"t1_count": 3, "t2_count": 0, "skip_count": 0,
                  "ealb_total": 10},
        "agents": 1,
        "created_at": "2026-01-01T00:00:00Z",
    })
    _e2e_write_json("10-layer1-sinks.json", {
        "findings": [],
        "scan_integrity": {
            "complete": True,
            "verdict": "complete",
            "files_scanned": 4,
            "files_partial": 0,
            "walk_errors": [],
        },
        "engine_status": {"verdict": "skipped"},
    })

    e2e_out = os.path.join(e2e_base, "e2e.json")
    e2e_cmd = [os.path.join(HERE, "e2e_dryrun_check.py"),
               "--workspace", e2e_work, "--firmware", firmware, "--json", e2e_out]
    e2e_run = run(e2e_cmd)
    e2e_doc = json.load(open(e2e_out, encoding="utf-8")) if os.path.isfile(e2e_out) else {}
    check("e2e_dryrun_check：合法 Phase 0–2/Layer 1 产物通过",
          e2e_run.returncode == 0 and e2e_doc.get("ok") is True
          and e2e_doc.get("verdict") == "pass"
          and (e2e_doc.get("summary") or {}).get("failed") == 0,
          f"rc={e2e_run.returncode} verdict={e2e_doc.get('verdict')} "
          f"failed={(e2e_doc.get('summary') or {}).get('failed')}")

    bad_manifest = dict(manifest_ok)
    bad_manifest["image"] = dict(manifest_ok["image"])
    bad_manifest["image"]["sha256"] = "0" * 64
    _e2e_write_json("00-manifest.json", bad_manifest)
    e2e_bad_out = os.path.join(e2e_base, "e2e-bad.json")
    e2e_bad = run([
        os.path.join(HERE, "e2e_dryrun_check.py"),
        "--workspace", e2e_work, "--firmware", firmware, "--json", e2e_bad_out,
    ])
    bad_doc = json.load(open(e2e_bad_out, encoding="utf-8")) if os.path.isfile(e2e_bad_out) else {}
    bad_hash = next(
        (c for c in bad_doc.get("checks", []) if c.get("id") == "firmware-hash-size"),
        {},
    )
    check("e2e_dryrun_check：固件哈希不符时拒绝",
          e2e_bad.returncode == 1 and bad_doc.get("ok") is False
          and bad_hash.get("ok") is False,
          f"rc={e2e_bad.returncode} hash_check={bad_hash.get('ok')}")
    _e2e_write_json("00-manifest.json", manifest_ok)

    os.makedirs(os.path.join(e2e_rootfs, "usr/lib/pkg_extract"), exist_ok=True)
    e2e_nested_out = os.path.join(e2e_base, "e2e-nested.json")
    e2e_nested = run([
        os.path.join(HERE, "e2e_dryrun_check.py"),
        "--workspace", e2e_work, "--firmware", firmware, "--json", e2e_nested_out,
    ])
    nested_doc = json.load(open(e2e_nested_out, encoding="utf-8")) if os.path.isfile(e2e_nested_out) else {}
    clean_check = next(
        (c for c in nested_doc.get("checks", []) if c.get("id") == "rootfs-clean"),
        {},
    )
    check("e2e_dryrun_check：递归展开的 *_extract 目录被拒绝",
          e2e_nested.returncode == 1 and clean_check.get("ok") is False,
          f"rc={e2e_nested.returncode} rootfs_clean={clean_check.get('ok')}")

    print()
    if FAILS:
        print(f"[selftest] 失败 {len(FAILS)}/{TOTAL} 项: {FAILS}")
    elif SKIPS:
        print(f"[selftest] 全部通过（{TOTAL} 条断言 / {NGROUPS} 组，跳过 {len(SKIPS)} 条）")
    else:
        print(f"[selftest] 全部通过（{TOTAL} 条断言 / {NGROUPS} 组）")
    if not args.keep and not args.workdir:
        shutil.rmtree(base, ignore_errors=True)
    else:
        print(f"[selftest] 样本保留在 {base}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
