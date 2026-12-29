# 固件采集、解包与分层（Phase 0–2.5）

本文件是阶段操作细节。阶段骨架见 [phase-workflow.md](phase-workflow.md)；方法论见 [methodology.md](methodology.md)。

## 1. Phase 0：先确认能不能审

### 1.1 范围与授权

00-scope.md 至少写：镜像路径、SHA256、大小、来源、获取日期、授权依据、审计范围、明确排除项。没有书面授权不得开始；授权范围不清楚时先问，不靠推测扩大范围。

### 1.2 工具索引

```bash
python scripts/tool_index.py --profile all --out fw-audit/$TARGET/00-tool-index.json
```

[tool_index.py](../scripts/tool_index.py) 输出 tool-index/1.0：41 个工具、54 项能力，含 PATH 之外的 ~/.local/bin 等位置。registry 损坏、未知字段、重复 ID 或悬空能力引用时 fail-closed，退出 2，不返回空清单。--require 指定能力缺失时退出 3。

--install 默认只打印固定安装配方；实际安装必须加 --yes 显式确认。自动安装只覆盖固定配方；moria、Ghidra、radare2 等只给官方文档，不自动下载。IDA MCP 固定来源为 HexRaysSA/ida-mcp，安装命令是 uvx ida-hcli mcp install；ida-mcp 没有 --version，只能以 --help 探测。

工具缺失不是失败，但必须写成限制，并给出降级路径（[atomic-capabilities.md](atomic-capabilities.md) §11）。本机基线优先 fd、rg、sg、uv；只能用 GNU 工具时写清差异。进入目标 rootfs 后以固件自带 busybox 为准，不使用宿主 GNU 扩展。不得假设工具存在，也不要为了「工具齐全」安装 FAT、EMBA 的整条工具链；它们只能作交叉验证。

### 1.3 文件级度量

```bash
python scripts/fw_triage.py fw-audit/$TARGET/firmware.bin \
    --out fw-audit/$TARGET/00-metrics.json
```

fw_triage 做：文件类型、分块熵、ELF 加固（NX/PIE/RELRO/Canary/FORTIFY）、.text 大小、权限位、攻击面（监听/服务/Web/CGI）、敏感面（凭据/密钥/证书）、UPX 检测。

熵大于 7.9 先判加密或高压缩，不要直接宣称「无文件系统」。

## 2. Phase 1：侦察与解包

### 2.1 侦察顺序

1. file 与 magic：确认容器格式、架构、端序。
2. 熵与头部：分区表、文件系统超级块、内核 uImage/zImage、DTB。
3. 选择提取路径；未知格式用 unblob。
4. 执行提取：首选 [`sandbox_extract.py`](../scripts/sandbox_extract.py)；其他提取器统一经 [`sandbox_run.py`](../scripts/sandbox_run.py) 的单文件只读挂载，运行时不可用即停止。

### 2.2 分支与回退

| 编号 | 现象 | 首选 | 回退/注意 |
|---|---|---|---|
| E9 | 熵接近 8、无已知 magic | 判加密，记录算法线索 | 回 Phase 1 重新入链；不猜密钥、不硬解 |
| E2 | SquashFS | unsquashfs | moria；仍失败用 sasquatch，并记录 xattrs/符号链接差异 |
| E3 | UBI | ubireader 分离 volume | 再解 UBIFS；端序与页大小必须匹配 |
| E4 | JFFS2 | jefferson | 端序必须匹配 |
| E5 | ext/F2FS/EROFS/cramfs/romfs | 对应工具或 debugfs | 只读挂载优先；记录挂载参数 |
| E1 | cpio/tar/gzip/xz/zstd | 逐层解 | 递归识别，记录每层命令 |
| E6 | 内核 uImage/zImage | vmlinux-to-elf、binwalk-ng | 内核不是 rootfs，必须继续找 rootfs |
| E7 | DTB | dtc 反编译 | 只作硬件线索，不当作文件系统 |
| E8 | 带符号 vmlinux | vmlinux-to-elf | 保留符号用于后续静态分析 |
| 未知 | 没有匹配分支 | unblob | 失败也要留 attempts 与 carve 产物 |

每次换路都要保留上一级产物：carve 块、内核、DTB 合并进 01-extract，不得因为换工具删掉已有证据。

### 2.3 失败判定：两级门，产出决定成败

判定不看退出码，只看「有没有拿到可用文件系统」：

- 工具退出码非 0，但产出完整 rootfs 且 rootfs_ok 为真：算成功，只记 warning。
- 工具退出码 0，但只 carve 出裸块、manifest 为空或没有可识别文件系统：算失败，必须换路。

L1 进程级只看执行是否发生：命令不存在、崩溃、超时、权限拒绝、超过 15 分钟没有新产物。L1 失败不能证明格式不支持。

L2 产物级是决定性判据：manifest 为空、0 个 chunk、没有可识别文件系统、文件系统 chunk 标记 unhandled，或典型缺 sasquatch 导致的静默空目录。L2 失败必须换路或记录 BLOCKED。

每次尝试写进 extraction attempts，字段至少：capability、impl（工具与版本）、verdict（success/partial/failed/blocked）、reason、out（产物路径）、exit_code、elapsed_s、command。换路不丢上一级产物。

反向判据（例如「没看到 etc」「目录看起来不像 rootfs」）只能作 warning，不能单独作为换路径的理由；必须有 L2 正向证据。

### 2.4 rootfs_ok

三条同时满足：

1. bin、usr、etc、lib 至少两个存在；
2. 至少一个 ELF 或一个脚本；
3. bin/sh、bin/busybox、etc/init.d 至少一个存在。

不满足时不要进入 Phase 2；记录缺什么、为什么、下一步。满足 rootfs_ok 后，个别边角目录未解只记 warning，不因此换路。

### 2.5 提取后四件事

```bash
# 1) 类型清单
find fw-audit/$TARGET/01-extract -type f -print0 | xargs -0 file
# 2) SUID/SGID 与异常权限
find fw-audit/$TARGET/01-extract -perm /6000 -o -perm -0002
# 3) 启动链
ls fw-audit/$TARGET/01-extract/etc/init.d fw-audit/$TARGET/01-extract/etc/inittab \
   fw-audit/$TARGET/01-extract/etc/rcS fw-audit/$TARGET/01-extract/etc/config 2>/dev/null
# 4) action keyword 枚举（Web 前端与脚本）
rg -n --no-messages -e 'system|popen|execve|strcpy|sprintf|memcpy|ioctl|nvram_set' \
   fw-audit/$TARGET/01-extract/www fw-audit/$TARGET/01-extract/etc fw-audit/$TARGET/01-extract/usr
```

action keyword 是 Track C 的 ADG 种子：记录文件、行号、关键字与上下文，后续用于写面/读面对齐。进入目标 rootfs 后改用 busybox find 与 busybox grep，不能依赖宿主 GNU 扩展（-printf、-newermt 等）。

### 2.6 内容扫描（可选）

```bash
mithril --fetch-db  # 全流程唯一允许联网的一步，先获得明确同意
mithril --secrets --sbom --cve --boot --keys fw-audit/$TARGET/01-extract
```

--cve 的结果只记 cve-hit，track=component，confidence=candidate；可达性必须在 Phase 3/4 补证，不能直接写成漏洞。FAT、EMBA、FACT 只作交叉验证，不替代本流程的提取与证据。

## 3. Phase 2：Tier 与预算

### 3.1 Tier 规则

规则以 [assets/tier-rules.json](../assets/tier-rules.json) 为准；顺序匹配只有 R0、R2–R6，每个文件命中即停，R5 兜底永远最后。R1/R1b/R1c 是匹配后的动态提升，R7 是 P2/P3 的复核标记，都不参与顺序匹配。

| 规则 | 对象 | 结果 |
|---|---|---|
| R0 | doc/man/locale/zoneinfo/licenses/fonts/terminfo、包元数据、图片字体 | SKIP（仅关键字扫描） |
| R1 | Layer 1 命中 P0/P1 的文件（后置动态提升，不参与顺序匹配） | 提升为 T1 |
| R1b | 审计中发现 T2 封装危险操作（system/exec 包装） | 就地提升为 T1 |
| R1c | T3 中发现业务逻辑或脚本执行 | 提升为 T2 |
| R2 | Web/CGI/监听服务/协议解析器（httpd、upnpd、telnetd、sshd、dnsmasq、mosquitto 等） | T1 |
| R3 | 启动链与配置（init.d、rcS、inittab、hotplug、etc/config、nvram） | T1 |
| R4 | 共享库、内核模块、libexec | T2 |
| R5 | 未匹配任何规则的保守兜底 | T2 |
| R6 | 静态资源与纯数据（www、htdocs、html/css） | T3 |
| R7 | Layer 1 只命中 P2/P3 的 T3/SKIP 文件 | 保持 T3/SKIP，review_flag=true，进快速复核队列 |

所有提升写入 tiering.promotions；promotion 之后必须有对应深度的分析，不能只写「已提升」。规则可覆盖，但要在计划里写理由。

### 3.2 EALB

text_units：ELF 取 .text 段 KB（不是文件大小）；脚本按行数除以 40 折算。权重：T1 1.0、T2 0.5、T3 0.1、SKIP 0。agents = ceil(EALB / 800)。

校准状态：heuristic（默认）；20 个以上实验样本为 experimental；60 个以上且 MAPE ≤ 0.30 才是 calibrated。示例：9600 EALB → 12 Agent，不是 43。EALB 是预算，不是工期承诺。

### 3.3 生成计划

```bash
python scripts/fw_triage.py --rootfs fw-audit/$TARGET/rootfs \
    --tier --budget 800 \
    --out fw-audit/$TARGET/02-tiering.json \
    --plan fw-audit/$TARGET/03-audit-plan.md
```

计划必须覆盖全部文件；计划里每个 T1 文件要有审计深度（入口枚举、污点、动态验证选路）。

## 4. Phase 2.5：覆盖矩阵复核

25-review-list.md 是勾选清单，不是结论文件。逐文件比对：

| 缺口 | 含义 | 修复 |
|---|---|---|
| G1 | 声明审了但没勾 | 自动重派/重总结 |
| G2 | 计划有但声明没提 | 只能补充分片或书面 waiver，禁止自动 |
| G3 | 勾了但无结论 | 自动重总结，最多 1 轮 |

五条硬规则：不改变审计范围；不静默跳过（永久留痕）；最多两轮；不编造结论；G2 waiver 必须进报告。

超过两轮仍有 G1/G3，或 G2 没有 waiver，是硬门禁失败，不得进入 Phase 5。--auto-recover 只生成计划（40-coverage.auto-recover.json），不代替执行。

## 5. 产物清单

| 产物 | 阶段 | 必需 |
|---|---|---|
| 00-scope.md | 0 | 是 |
| 00-tool-index.json | 0 | 是 |
| 00-metrics.json | 0 | 是 |
| 01-extract/ | 1 | 是 |
| 01-manifest.json | 1 | 是 |
| 02-tiering.json | 2 | 是 |
| 03-audit-plan.md | 2 | 是 |
| 25-review-list.md | 2.5 | 是 |

## 相关文档

- 阶段骨架：[phase-workflow.md](phase-workflow.md)。
- 静态审计：[static-analysis.md](static-analysis.md)。
- 能力与工具：[atomic-capabilities.md](atomic-capabilities.md)、[resource-index.md](resource-index.md)。
- 方法论：[methodology.md](methodology.md)。
