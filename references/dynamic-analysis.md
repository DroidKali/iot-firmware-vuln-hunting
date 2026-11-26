# 动态分析与仿真（Phase 4）

动态验证的目标是回答「候选能否被触发、触发后发生什么」，不是「跑起来就算验证」。所有不可信执行必须经过 sandbox_run.py；没有隔离环境就停止，不回退到宿主机。

## 1. 执行边界

| 对象 | 允许 | 禁止 |
|---|---|---|
| 解包/提取 | 只解析文件格式 | 执行固件内脚本 |
| CGI/维护脚本 | 静态读 + 隔离内运行 | 宿主机直接执行 |
| 整机仿真 | sandbox_run + QEMU | 宿主机直接 qemu-system |
| 单二进制 | sandbox_run + Qiling | 宿主机直接运行 |
| 模糊测试 | sandbox_run + AFL++ | 无隔离 fuzz |

五条硬规则：

1. 运行时不可用 → 退出 3，fail-closed；
2. host 执行必须 --mode host --i-understand-host-risk；
3. 隔离参数固定：--network none、--read-only、--cap-drop=ALL、--security-opt=no-new-privileges、--user 65534:65534；
4. 每次执行留 JSON 记录（镜像、命令、固件 SHA256、退出码、策略）；
5. 先过资源准入，再启动。

## 2. 沙箱

```bash
python scripts/sandbox_run.py --check

python scripts/sandbox_run.py --firmware fw-audit/$TARGET/rootfs \
    --out fw-audit/$TARGET/run-001 \
    --cmd "/bin/sh -c 'ls -l /firmware'" \
    --timeout 120 --memory 512m --cpus 1 --pids 128
```

--check 只探测运行时，不执行固件。auto 与 sandbox 都走同一段 fail-closed 代码；host 只用于明确授权的调试，默认禁止。

资源准入：

| 参数 | 默认 | 约束 |
|---|---|---|
| timeout | 120 秒 | 不超过策略 max_total_seconds |
| memory | 512m | 不超过策略上限 |
| cpus | 1 | 不超过策略上限 |
| pids | 128 | 不超过策略上限 |
| 并发槽位 | 策略 max_concurrency | --slots 只能收紧 |
| 排队 | 策略 queue_timeout_s | 只能收紧 |
| 预算 | 策略 max_total_seconds | 只能收紧 |

准入失败退出 5，不执行任何固件内容。

## 3. 结构分析器隔离

ast-grep/semgrep 默认不运行（analyzer-mode=none）。sandbox 模式需要固定镜像；host 模式需要显式授权，且命中 LAYER1_ANALYZER_HOST 时阻断。分析器输出只是二次过滤，不改变 Layer 1 的 scan_integrity 结论。

## 4. EMBA 离线导入

adapter_emba.py 只读解析已有 EMBA 产物，不启动 EMBA/Qiling/QEMU。三类观察严格分型，不能互相升级：

| 观察 | type | source |
|---|---|---|
| 服务识别 | service | static-discovery |
| 运行时进程 | runtime-process | emulation |
| 端口响应 | port-response | dynamic |

F50 是必需产物；--require 指定的产物缺失记为 failed + MISSING_REQUIRED_ARTIFACT。emba_error.log 非空记 partial。L10 无端口只记 limitation，不推断漏洞。

## 5. QEMU 整机仿真

分两步：先生成计划，再由 emu_run 经 sandbox 执行。

```bash
python scripts/emu_plan.py --rootfs fw-audit/$TARGET/rootfs \
    --firmware-root fw-audit/$TARGET --json fw-audit/$TARGET/emu-plan.json

python scripts/emu_run.py --plan fw-audit/$TARGET/emu-plan.json \
    --out fw-audit/$TARGET/emu-run --timeout 120
```

计划记录架构、machine、kernel、init、console、网络、内存、超时。执行只通过 sandbox_run，结果写 EmulationResult。

边界：能到 shell 不等于服务可用；端口监听不等于请求可达；HTTP 响应不等于输入进入 sink。达到 L3 才能说「服务启动」，达到 L4 才能说「请求触达」。

## 6. Qiling 单二进制

```bash
python scripts/adapter_qiling.py plan --target fw-audit/$TARGET/rootfs/usr/sbin/httpd \
    --firmware-root fw-audit/$TARGET --rootfs fw-audit/$TARGET/rootfs \
    --trigger-marker "GET /" --sink-hook execve \
    --json fw-audit/$TARGET/qiling-plan.json

python scripts/adapter_qiling.py run --plan fw-audit/$TARGET/qiling-plan.json \
    --out fw-audit/$TARGET/qiling-run --timeout 180
```

Qiling 只用于单进程/单二进制；动态库、musl、信号、线程支持有限，失败要按 TRIGGER_MARKERS_MISSING、SINK_HOOKS_MISSING、UC_ERR_* 分类。静态 MIPS 目标与动态 musl busybox 已有真实成功记录；这不等于所有服务可接管。

事件要过滤：只保留与触发标记和 sink 相关的事件，避免把加载器噪声当行为。

## 7. 模糊测试

适用：解析器、协议处理、文件格式入口。

- QEMU 模式：-Q，整机或用户态；
- 单二进制：-U；
- 网络 harness：-O，按协议构造输入。

不为 fuzz 而 fuzz：先有候选与输入路径，再决定 fuzz；崩溃要能复现并归因到具体输入。

## 8. 能力等级 L1–L7

| 级别 | 能力 | 当前状态 |
|---|---|---|
| L1 | 单 ELF 函数/基本块 | Verified（Qiling 1.4.6 静态 MIPS） |
| L2 | 单进程依赖库/环境 | Verified（Qiling 1.4.11 动态 musl busybox） |
| L3 | BusyBox/服务进程 | Implemented, Not Verified（QEMU Malta 到 shell） |
| L4 | 网络监听/请求触发 | Designed Only |
| L5 | NVRAM/配置 | Designed Only |
| L6 | 多进程/IPC/权限/启动脚本 | Designed Only |
| L7 | 端到端 PoC | Designed Only |

晋级规则：上一级未验证，不得声称下一级；每级要有运行记录、请求/响应、Trace 与失败分类。

## 9. 失败分类

| 类别 | 含义 |
|---|---|
| 环境缺失 | 无运行时、镜像缺失、内核不匹配 |
| 目标不兼容 | 架构/ABI/动态加载器不支持 |
| 触发失败 | 标记未命中、输入未到达 |
| Sink 未命中 | 调用链存在但运行未触发 |
| 超时 | 预算耗尽，未得出结论 |
| 策略拒绝 | 资源或权限不允许 |

失败也要写进 EmulationResult，不能只留一句「仿真失败」。

## 10. 网络边界

--network none 是默认；需要 loopback 时也不能接外网。user-mode 端口转发只用于受控验证，记录 hostfwd 与访问来源。禁止把仿真服务暴露到公网或办公网。

## 相关文档

- 能力矩阵：emulation-capability.md。
- 方法与工具：emulation-methodology.md、emulation-fuzzing.md。
- 证据：evidence-contracts.md。
- 沙箱与资源：phase-workflow.md、data-contracts.md。
