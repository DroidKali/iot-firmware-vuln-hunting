# 动态分析与仿真（Phase 4）

动态验证的目标是回答「候选能否被触发、触发后发生什么」，不是「跑起来就算验证」。所有不可信执行必须经过 [sandbox_run.py](../scripts/sandbox_run.py)；没有隔离环境就停止，不回退到宿主机。

## 1. 执行边界

| 对象 | 允许 | 禁止 |
|---|---|---|
| 解包/提取 | `sandbox_extract.py` 或 `sandbox_run.py` 内解析格式 | 宿主机直接解析、执行固件内脚本 |
| 解析器本身 | 视为攻击面，放进沙箱或专用容器 | 在宿主机直接解析不可信镜像 |
| CGI/维护脚本 | 静态读 + 隔离内运行 | 宿主机直接执行 |
| 整机仿真 | sandbox_run + QEMU | 宿主机直接 qemu-system |
| 单二进制 | sandbox_run + Qiling | 宿主机直接运行 |
| 模糊测试 | sandbox_run + AFL++ | 无隔离 fuzz |
| 辅助工具 | 可信元数据/静态分析可在宿主 | 接外网、挂真实设备、解析不可信字节 |

硬规则（原五条，按可执行检查展开）：

1. 运行时不可用 → 退出 3，fail-closed；JSON 记录 mode=fail-closed、host_fallback=false。
2. host 执行必须显式 --mode host --i-understand-host-risk；记录标 host-opt-in，policy.host_execution=explicit-opt-in。
3. 隔离参数固定：--network none、--read-only、--cap-drop=ALL、--security-opt=no-new-privileges、--memory 512m、--cpus 1、--pids-limit 128、--entrypoint /bin/sh、--tmpfs /tmp:rw,noexec,nosuid,size=64m、--tmpfs /var/tmp:rw,noexec,nosuid,size=64m（QEMU 快照盘）；目录或单文件固件只读，输出不得与固件重叠。
4. POSIX 非 root 用宿主 uid:gid；POSIX root 才降到 65534:65534，并把输出目录 chown 给该 uid、执行后恢复属主与模式。Windows 用 65534:65534，由 Docker Desktop 做映射，不做 chown。输出默认 0700，host 模式不得修改原目录权限。
5. 超时由 Python kill 并清理容器；记录超时标志、stdout/stderr 头部与清理结果，不能只写「超时」。
6. 每次执行留 JSON：容器命令行、运行时版本、固件目录 SHA256、退出码、stdout/stderr 头部、策略哈希；宿主直接跑的结论不采信。
7. 先资源准入再启动：admission 记录策略哈希、申请资源、槽位等待、预算余量；--check 不占槽；退出 5 不得留部分产物，也不得改到宿主重跑。

## 2. 沙箱与资源准入

```bash
python scripts/sandbox_run.py --check

python scripts/sandbox_run.py --firmware fw-audit/$TARGET/rootfs \
    --out fw-audit/$TARGET/run-001 --policy sandbox-policy.json \
    --slots 1 --queue-timeout 60 --budget 300 \
    --cmd "/bin/sh -c 'ls -l /firmware'" \
    --timeout 120 --memory 512m --cpus 1 --pids 128
```

单文件输入可用 `sandbox_extract.py` 固定调用 unblob，或直接用
`sandbox_run.py --firmware firmware.bin --cmd "<tool> {firmware}"`；后者把文件
只读挂载到 `/firmware/input.bin`。

--check 只探测运行时，不执行固件，也不占槽。auto 与 sandbox 走同一段 fail-closed 代码；host 只用于明确授权的调试，默认禁止。

| 参数 | 默认 | 约束 |
|---|---|---|
| timeout | 120 秒 | 不超过策略 max_total_seconds |
| memory | 512m | 不超过策略上限 |
| cpus | 1 | 不超过策略上限 |
| pids | 128 | 不超过策略上限 |
| 并发槽位 | 策略 max_concurrency | --slots 只能收紧 |
| 排队 | 策略 queue_timeout_s | 只能收紧 |
| 预算 | 策略 max_total_seconds | 只能收紧 |

排队与执行共用同一墙钟预算，不能先启动再排队。准入拒绝退出 5，JSON 必须是 command=[]、exit_code=null，以区分「没启动」和「跑了但失败」；拒绝路径不得留部分产物。

真实复验（2026-10-28，Ubuntu 24.04.5 + Docker 29.9.0 + debian:bookworm-slim）：容器内 uid=65534、仅 lo、CapEff=0、NoNewPrivs=1、内存 512 MiB、固件与根文件系统只读、/out 可写；隐藏 docker 后 auto 退出 3 且不创建输出目录；sleep 30 + timeout 2 退出 124 并清理容器；持槽时第二个进程 queue-timeout 1 退出 5、queue-timeout 15 成功；budget 2 在排队中耗尽预算退出 5。

## 3. 结构分析器隔离

ast-grep/semgrep 把固件文件当不可信输入解析，解析器自身就是攻击面。默认 analyzer-mode=none，不运行外部分析器。

- sandbox 模式必须给 --analyzer-image；缺镜像直接退出 2。
- host 模式必须 --i-understand-analyzer-host-risk；isolation.host_execution=explicit-opt-in 时命中 LAYER1_ANALYZER_HOST，阻断 strict。
- isolation 记录 mode、image、runtime_requested、network、firmware_mount、host_execution、last_run（准入结果、退出码、超时、host_fallback、engine_available、error）。
- 引擎缺失或执行错误回退正则，并在 engine_status 记 engine-error，不能当成未命中。
- semgrep 在只读根与 --network none 下需要可写 HOME，并会因版本检查阻塞；容器命令固定 HOME=/tmp 与 --disable-version-check，不得移除。

2026-11-10 已在 Ubuntu 24.04 + Docker 29.9.3 用真实镜像验证 ast-grep 0.51.1 与 semgrep 1.184.0：真实 system 调用能命中，字符串误报能过滤；无引擎镜像时为 engine-unavailable/engine-error，verdict=failed，不静默丢命中。

## 4.0 选路判据

先回答「要证明什么」，再选执行方式。不要为了跑仿真而跑仿真。

| 结论类型 | 路径 |
|---|---|
| A 整机/服务可达 | D1 qemu-system；失败 D2 读串口按 no init / VFS / root device / CPU / 硬件 / 驱动分支修；D3 修 root、init、mtdparts、DTB、stub；D4 探测真实服务 |
| B sink 参数真值 | D5 Qiling + D6 打桩 + D7 hook；私有 syscall/加壳转 D8 strace/qemu-user；完全无法执行则静态闭环，保持 HYPOTHESIS |
| C 内存破坏 | 宿主原生 -O / 纯解析 -U / 依赖 libc socket -Q / 网络服务先 D5 harness / magic 校验和加 CmpLog 或 laf-intel / D11 triage 判 PC 可控 |
| D 组件 CVE | 静态三问闭环（代码在、可达、未修复），不强行仿真 |

D1–D12 沿用 Phase 4 决策树编号：D1 整机启动、D5 Qiling、D6 打桩、D7 hook、D8 strace/qemu-user、D10 AFL、D11 crash triage。

三条硬规则：反馈优先于重试（先读 dmesg/串口/strace，换实现是最后手段）；不要为 fuzzing 而 fuzzing（只有内存破坏且静态可达才上 AFL；命令注入、认证绕过、路径穿越、逻辑缺陷用 D7 hook 看参数）；每条 HYPOTHESIS 必须落明确结论或明确未验证原因。

### 4.1 手工 QEMU 与 FAT 对照

```bash
qemu-system-mips -M malta -kernel vmlinux -hda rootfs.img \
    -append "root=/dev/sda console=ttyS0" -nographic
```

FAT 只作对照：fat emulate 可能自行监听网络，必须放进隔离网络。手工命令只用于定位，不替代 emu_run 的留痕。

### 4.2 EMBA 离线导入

[adapter_emba.py](../scripts/adapter_emba.py) 只读解析已有 EMBA 产物，不启动 EMBA/Qiling/QEMU。三类观察严格分型，不能互相升级：

| 观察 | type | source |
|---|---|---|
| 服务识别 | service | static-discovery |
| 运行时进程 | runtime-process | emulation |
| 端口响应 | port-response | dynamic |

F50 是必需产物；--require 指定的产物缺失记 failed + MISSING_REQUIRED_ARTIFACT（退出 1），未知角色 BAD_REQUIRE（退出 2）。emba_error.log 非空记 partial。P99 的 PE32 落成 file（value.format=PE32），不能写成 Linux ELF；L10 无端口只记 limitation，不生成 trigger=false 的 port-response。F50 的 user_emulation_state 是成功用户态仿真计数，输出 user_emulation_count。重复解析同一日志必须字节一致。

```bash
python scripts/adapter_emba.py parse --logs fw-audit/$TARGET/emba-logs \
    --run-id RUN-001 --firmware-sha256 <64-hex> \
    --require p99,s09,s115 --out fw-audit/$TARGET/05-emba-import.json --strict
python scripts/board_store.py import --workspace fw-audit/$TARGET/board \
    --emba fw-audit/$TARGET/05-emba-import.json
```

### 4.3 QEMU 整机仿真

分两步：先只读生成计划，再由 emu_run 经 sandbox 执行。

```bash
python scripts/emu_plan.py --rootfs fw-audit/$TARGET/01-extract \
    --firmware-root fw-audit/$TARGET \
    --kernel fw-audit/$TARGET/01-extract/boot/vmlinux \
    --image-out fw-audit/$TARGET/45-emu/rootfs.img \
    --run-id RUN-001 --intent-id INTENT-001 --firmware-sha256 <64-hex> \
    --json fw-audit/$TARGET/45-emu/plan.json

docker build -t iot-fw/qemu:latest assets/qemu
python scripts/emu_run.py --plan fw-audit/$TARGET/45-emu/plan.json \
    --out fw-audit/$TARGET/45-emu/run --image iot-fw/qemu:latest \
    --json fw-audit/$TARGET/45-emu/run/result.json
```

计划记录架构、machine、kernel、init、console、网络、内存、超时；build.required=true 时按 plan.build.commands 在 Linux 上生成 ext2 镜像，工具不自动构建。退出码 0/1/2/3/4/5/124 分别对应 SUCCESS、FAILED/PARTIAL、用法、BLOCKED、策略拒绝、准入拒绝、超时。观察只写 type=emulation，不生成 finding。

真实记录：Hak5 Pineapple Nano / OpenWrt 19.07.2 rootfs 在 Ubuntu 24.04.5 + Docker 29.9.2 + QEMU 7.2.22 Malta 下启动到 BusyBox /bin/sh。使用通用 Malta 内核，不是厂商 ath79；厂商 raw 内核尝试 FAILED / kernel-format。不能据此判 rootfs 不可用。完整记录见 [assets/qemu/real-run-malta/README.md](../assets/qemu/real-run-malta/README.md)。

边界：能到 shell 不等于服务可用；端口监听不等于请求可达；HTTP 响应不等于输入进入 sink。达到 L3 才能说「服务启动」，达到 L4 才能说「请求触达」。

#### 4.3.1 服务级验证与黑板回写

`emu_service.py` 在 `emu_run.py` 的计划与沙箱边界之上启动真实服务、发送受控请求，
并输出 `emulation-run-record/1.0`。它要求 guest 内同时出现服务启动、预期监听、
客户端返回码、响应状态和服务处理 Trace，才声明 L4。

```bash
python scripts/emu_service.py \
    --plan fw-audit/$TARGET/45-emu/plan.json \
    --case assets/qemu/real-run-service/service-case.json \
    --out fw-audit/$TARGET/45-emu/service --check

python scripts/emu_service.py \
    --plan fw-audit/$TARGET/45-emu/plan.json \
    --case assets/qemu/real-run-service/service-case.json \
    --out fw-audit/$TARGET/45-emu/service \
    --image iot-fw/qemu:latest --timeout 28 --boot-wait 8

python scripts/board_store.py import --workspace fw-audit/$TARGET/board \
    --emulation-record fw-audit/$TARGET/45-emu/service/emulation-run-record.json
```

`--check` 只校验计划与 case，不启动 QEMU；非 `--check` 模式只经 `sandbox_run.py`
执行，没有宿主机回退。`service-case.json` 声明目标、受控请求、预期观察、镜像补丁
与限制；运行记录保留串口、监听、响应、Access Log、Trace 和沙箱报告的哈希。
`board_store.py import --emulation-record` 会重新核对固件、run、Intent 与产物哈希，
再物化 Evidence / Fact / EmulationResult。

真实记录见 [`assets/qemu/real-run-service/README.md`](../assets/qemu/real-run-service/README.md)：
真实 OpenWrt rootfs 经 `/sbin/init` 启动，原 `/etc/init.d/nginx` 拉起 nginx，
guest loopback 请求返回 HTTP 200，Access Log 证明服务处理入口被触发。该记录
达到 L3/L4，但不证明危险 sink、NVRAM、完整 IPC 权限矩阵或厂商 ath79 内核。

### 4.4 硬件接口

UART、JTAG、SPI、SWD 的探测与接线属于硬件阶段；发现接口后回到 Phase 1 补资产与启动参数，不在 Phase 4 直接改硬件状态。

### 4.5 Qiling 单二进制

```bash
python scripts/adapter_qiling.py plan \
    --target fw-audit/$TARGET/01-extract/usr/sbin/httpd \
    --firmware-root fw-audit/$TARGET --rootfs fw-audit/$TARGET/01-extract \
    --run-id RUN-001 --intent-id INTENT-001 --firmware-sha256 <64-hex> \
    --trigger-marker QLTEST --sink-hook execve \
    --json fw-audit/$TARGET/46-qiling/plan.json

python scripts/adapter_qiling.py run --plan fw-audit/$TARGET/46-qiling/plan.json \
    --out fw-audit/$TARGET/46-qiling/run --image iot-fw/qiling:1.4.11

python scripts/adapter_qiling.py parse --plan fw-audit/$TARGET/46-qiling/plan.json \
    --events fw-audit/$TARGET/46-qiling/run/qiling-events.jsonl \
    --runner fw-audit/$TARGET/46-qiling/run/qiling-runner.json \
    --json fw-audit/$TARGET/46-qiling/import.json

python scripts/board_store.py import --workspace fw-audit/$TARGET/board \
    --qiling fw-audit/$TARGET/46-qiling/import.json
```

plan 只读解析 ELF 架构、解释器与 DT_NEEDED；缺目标/rootfs/解释器/依赖、架构不支持、未声明 trigger marker 或 sink hook 都 blocked，不启动 Qiling。run 只经 sandbox_run，无宿主回退；沙箱不可用、host_fallback、准入拒绝都是 BLOCKED。parse 重新检查 trigger marker 与 sink hook，只有两者都命中的事件才是 sink-hit 并生成证据；普通 connect/open 只记 observed。缺 Intent 导入报 QILING_INTENT_MISSING。

SUCCESS 只表示 Qiling 跑完，不是漏洞结论；FAILED/BLOCKED/TIMED_OUT 分开，PARTIAL 必带 limitations。Qiling 只覆盖用户态，动态库、musl、信号、线程支持有限，失败按 TRIGGER_MARKERS_MISSING、SINK_HOOKS_MISSING、UC_ERR_* 分类。

真实记录：Qiling 1.4.6 静态 MIPS qltest-static 成功，openat 命中 trigger，生成 1 sink-hit、SUCCESS、3 evidence/3 fact；Qiling 1.4.11 动态 MIPS/musl busybox cat /etc/QLTEST 成功，open 命中 sink，同样 1 sink-hit、SUCCESS、3 evidence/3 fact。1.4.6 的动态失败只说明该版本/镜像，不能概括为「Qiling 不支持 musl」。镜像固定 Qiling 1.4.11 commit，见 assets/qiling/Dockerfile。

### 4.6 模糊测试

适用：解析器、协议处理、文件格式入口。

- QEMU 模式：-Q，整机或用户态；
- 单二进制：-U；
- 网络 harness：-O，按协议构造输入；
- 字典与 CmpLog/laf-intel 只在有明确 magic/校验和时加。

执行入口固定为 `sandbox_run.py`；需要保留计划、结果与黑板证据时使用
[`adapter_fuzz.py`](emulation-fuzzing.md#56-沙箱化-runner结果契约与黑板回写)：

```bash
python scripts/adapter_fuzz.py run --plan fuzz-plan.json --out 47-fuzz/run
python scripts/board_store.py import --workspace board --fuzz 47-fuzz/import.json
```

每条 crash 要 triage：先判 DoS、越界读还是可控制 PC/写；不得把 DoS 当 RCE。崩溃必须
能复现并归因到具体输入。工具缺失、镜像不可用、`host_fallback` 或预算不足必须保留为
`BLOCKED` / `TIMED_OUT` / `incomplete`，不能写成「未发现漏洞」。`no-crash-observed`
只表示本次语料、harness 和预算内没有可复核 crash。

### 4.7 组件 CVE 验证（⑥→④）

组件 CVE 的唯一晋升入口是 ⑥ 组件风险（未验证）。三问全部成立才移到 ④ 漏洞详情：

1. 受影响代码在固件里（版本/路径/编译选项对得上）；
2. 入口可达（有调用链或动态触发）；
3. 未修复（补丁、配置或 wrapper 没有阻断）。

三问齐 → cve-reachable，移入 ④；动态复现 → cve-exploitable；任一不成立 → cve-nonreachable，移入 NOT_FOUND。移动不是复制；同一 CVE-ID 不能同时出现在 ④ 与 ⑥。维护 CVE 台账并同步统计，cve-hit 不评分、不进漏洞分布。

## 5. 能力等级 L1–L7

| 级别 | 能力 | 当前状态 |
|---|---|---|
| L1 | 单 ELF 函数/基本块 | Verified（Qiling 1.4.6 静态 MIPS） |
| L2 | 单进程依赖库/环境 | Verified（Qiling 1.4.11 动态 musl busybox） |
| L3 | BusyBox/服务进程 | Verified（真实 OpenWrt init 拉起 nginx） |
| L4 | 网络监听/请求触发 | Verified（nginx 监听、HTTP 200、Access Log Trace） |
| L5 | NVRAM/配置 | Designed Only |
| L6 | 多进程/IPC/权限/启动脚本 | Designed Only |
| L7 | 端到端 PoC | Designed Only |

晋级规则：上一级未验证，不得声称下一级；每级要有运行记录、请求/响应、Trace 与失败分类。运行记录字段见 [emulation-capability.md](emulation-capability.md)。

## 6. 失败分类

| 类别 | 含义 |
|---|---|
| 环境缺失 | 无运行时、镜像缺失、内核不匹配 |
| 目标不兼容 | 架构/ABI/动态加载器不支持 |
| 触发失败 | 标记未命中、输入未到达 |
| Sink 未命中 | 调用链存在但运行未触发 |
| 超时 | 预算耗尽，未得出结论 |
| 策略拒绝 | 资源或权限不允许 |

失败也要写进 EmulationResult，不能只留一句「仿真失败」。

## 7. 网络边界

--network none 是默认；需要 loopback 时也不能接外网。user-mode 端口转发只用于受控验证，记录 hostfwd 与访问来源。禁止把仿真服务暴露到公网或办公网。

## 相关文档

- 能力矩阵：[emulation-capability.md](emulation-capability.md)。
- 方法与工具：[emulation-methodology.md](emulation-methodology.md)、[emulation-fuzzing.md](emulation-fuzzing.md)。
- 证据：[evidence-contracts.md](evidence-contracts.md)。
- 沙箱与资源：[phase-workflow.md](phase-workflow.md)、[data-contracts.md](data-contracts.md)。
