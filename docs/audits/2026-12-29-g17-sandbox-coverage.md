# G-17 沙箱执行路径覆盖审计（2026-12-29）

对应 issue：`DroidKali/iot-firmware-vuln-hunting#10`。

## 范围与结论

本次审计覆盖仓库内会处理不可信固件或不可信字节的脚本：

- 解包、QEMU、Qiling 与统一执行边界必须经过 `sandbox_run.py`；
- `tool_index.py` 只探测可信本机工具，不读取固件；
- `sink_scan.py` 的宿主机结构分析器仍是显式 opt-in，默认关闭，且
  `coverage_gate.py` 会把宿主机执行记为 `LAYER1_ANALYZER_HOST` 硬缺口；
- `sandbox_run.py --mode host` 没有 fallback 路径，必须显式同时给出
  `--mode host --i-understand-host-risk`，只允许用于可完全信任的自建 rootfs
  或人工确认的只读命令。

结论：仓库中的默认不可信输入执行路径已进入沙箱；遗留宿主机路径均有显式
授权与可审计结果，不再以“不可用就宿主机继续跑”的方式存在。

## 执行路径复核

审计命令：

```bash
python scripts/exec_paths.py --root scripts \
    --json /tmp/exec-paths.json --quiet
```

结果（该提交时）：`ok=true`，47 个脚本、30 条子进程调用、0 条未分类路径。

| 分类 | 数量 | 说明 |
|---|---:|---|
| `sandbox-boundary` | 3 | `sandbox_run.py` 的运行时探测、进程执行与残留容器清理 |
| `sandbox-client` | 4 | `sandbox_extract.py`、`emu_run.py`、`adapter_qiling.py` 与 `sink_scan.py` 沙箱分支 |
| `host-static-analyzer` | 2 | `sink_scan.py` 的 ast-grep / semgrep 显式 opt-in 分支 |
| `host-tool-probe` | 1 | `tool_index.py` 的工具版本 / 镜像 inspect |
| `trusted-metadata` | 4 | 本地元数据、本仓 CLI 编排或只读 GitHub 查询 |
| `test-harness` | 16 | 测试夹具 |

## 本次补齐

1. `sandbox_run.py` 接受单个固件文件，以只读 bind mount 挂到
   `/firmware/input.bin`，记录文件 SHA256；输出目录仍与输入严格分离。
2. 容器显式设置 `--entrypoint /bin/sh`，不再受镜像自带 ENTRYPOINT 影响；
   官方 unblob 镜像的入口点是 `unblob`，不覆盖就无法使用统一 shell 命令。
3. 新增 `sandbox_extract.py`，固定以 `--mode sandbox` 调用官方 unblob 镜像，
   不暴露 host 模式或回退开关。
4. Phase 1 默认文档改为沙箱解包；其他提取器统一调用
   `sandbox_run.py --firmware <file> --mode sandbox`。

## 真实环境复核

环境：Linux x86_64、Docker 29.10.2、官方镜像
`ghcr.io/onekey-sec/unblob:latest`（本地内容摘要
`sha256:8994f6f06b2052e16a99838aefa2d2a3f2c85ee9e86194c4a7d9ca91cb4dcbdd`），
镜像内 unblob 26.11.26。

使用一个含 gzip 负载的合成单文件固件执行：

```bash
python scripts/sandbox_extract.py \
    --input <tmp>/fw.bin.gz \
    --out <tmp>/out \
    --json <tmp>/result.json
```

实测结果：

- `sandbox_run.py` 退出 0，`mode=sandbox`、`host_fallback=false`；
- Docker 命令含 `--network none`、`--read-only`、`--cap-drop=ALL`、
  `--security-opt=no-new-privileges`、`--entrypoint /bin/sh`；
- 输入只读挂载到 `/firmware/input.bin`，报告记录与输入一致的 SHA256；
- `/out` 生成 `unblob-extracted/`、`unblob-report.json` 与 `unblob.log`。

Podman 客户端探测通过，但这台机器未完成独立镜像存储中的真实执行验证；
本结论不把 Podman 记为已实跑通过。

## 剩余边界

- `sink_scan.py` 默认 `--analyzer-mode none`；选择 `host` 必须同时给出
  `--i-understand-analyzer-host-risk`，Coverage 结果记录
  `isolation.host_execution=explicit-opt-in` 与 `LAYER1_ANALYZER_HOST` 硬缺口。
- `sandbox_run.py --mode host` 是显式人工选择，不是运行时不可用时的 fallback；
  适用对象只限可完全信任的自建 rootfs。审计报告必须保留 `host-opt-in` 标记。
- 解包器是否规则完整仍取决于镜像内容。宿主 unblob 缺少
  `fsck.erofs`、`jefferson`、`ubioreader_*` 等外部工具，完整提取应使用官方
  容器，而不是把宿主机缺依赖解释成固件无文件系统。

## 验证

- `python scripts/exec_paths.py --root scripts --json ... --quiet`：退出 0，
  0 条未分类；
- `python scripts/contracts.py --kind tool-index --file ...`：退出 0；
- `PYTHONIOENCODING=utf-8 python scripts/selftest.py`：该提交时 40 组 / 511 条断言全部通过。
