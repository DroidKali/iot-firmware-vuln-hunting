#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sandbox_extract.py — 经统一沙箱入口执行不可信固件提取。

本脚本只接受单个固件文件，并固定调用 sandbox_run.py；不会构造容器参数，
不会回退宿主机。默认使用带有完整外部解包器的官方 unblob 镜像。
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from typing import List, Optional

TOOL = "sandbox_extract.py"
VERSION = "1.0"
DEFAULT_IMAGE = "ghcr.io/onekey-sec/unblob:latest"
DEFAULT_TIMEOUT = 300
SANDBOX_RUN = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "sandbox_run.py")


def unblob_command() -> str:
    return (
        "unblob --extract-dir {out}/unblob-extracted "
        "--report {out}/unblob-report.json "
        "--log {out}/unblob.log "
        "{firmware}"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="在 fail-closed 沙箱内用 unblob 提取单个不可信固件文件")
    parser.add_argument("--input", required=True,
                        help="待提取的单个固件文件")
    parser.add_argument("--out", required=True,
                        help="输出目录；提取树、报告与日志写在这里")
    parser.add_argument("--image", default=DEFAULT_IMAGE,
                        help="unblob 容器镜像（默认 %s）" % DEFAULT_IMAGE)
    parser.add_argument("--runtime", choices=("auto", "docker", "podman"),
                        default="auto", help="容器运行时")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                        help="提取超时秒数（默认 %d）" % DEFAULT_TIMEOUT)
    parser.add_argument("--policy",
                        help="资源准入策略 JSON")
    parser.add_argument("--state-dir",
                        help="跨进程并发槽位目录")
    parser.add_argument("--json", dest="json_out",
                        help="sandbox_run.py 的 JSON 输出路径")
    return parser


def build_sandbox_argv(args: argparse.Namespace) -> List[str]:
    argv = [
        sys.executable,
        SANDBOX_RUN,
        "--firmware", args.input,
        "--out", args.out,
        "--mode", "sandbox",
        "--runtime", args.runtime,
        "--image", args.image,
        "--timeout", str(args.timeout),
        "--cmd", unblob_command(),
    ]
    if args.policy:
        argv += ["--policy", args.policy]
    if args.state_dir:
        argv += ["--state-dir", args.state_dir]
    if args.json_out:
        argv += ["--json", args.json_out]
    return argv


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if not os.path.isfile(args.input):
        print("[error] --input 必须是普通固件文件：%s" % args.input,
              file=sys.stderr)
        return 2
    try:
        return subprocess.run(build_sandbox_argv(args), check=False).returncode
    except OSError as exc:
        print("[error] 无法启动 sandbox_run.py：%s" % exc, file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
