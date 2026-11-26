# 固件采集、解包与分层（Phase 0–2.5）

本文件是阶段操作细节。阶段骨架见 phase-workflow.md；方法论见 methodology.md。

## 1. Phase 0：先确认能不能审

### 1.1 范围与授权

00-scope.md 至少写：镜像路径、SHA256、大小、来源、获取日期、授权依据、审计范围、明确排除项。没有书面授权不得开始；授权范围不清楚时先问，不靠推测扩大范围。

### 1.2 工具索引

```bash
python scripts/tool_index.py --profile all --out fw-audit/$TARGET/00-tool-index.json
```

tool_index.py 输出 tool-index/1.0：41 个工具、54 项能力，含 PATH 之外的 ~/.local/bin 等位置。registry 损坏时 fail-closed，不返回空清单。--require 指定能力缺失时退出 3；--install 只打印固定配方，实际安装要 --yes 显式确认。

工具缺失不是失败，但必须写成限制，并给出降级路径（atomic-capabilities.md §11）。不得假设工具存在。

### 1.3 文件级度量

```bash
python scripts/fw_triage.py fw-audit/$TARGET/firmware.bin \
    --out fw-audit/$TARGET/00-metrics.json
```

fw_triage 做：文件类型、分块熵、ELF 加固（NX/PIE/RELRO/Canary）、权限位、攻击面（监听/服务/Web/CGI）、敏感面（凭据/密钥/证书）、UPX 检测。

熵大于 7.9 先判加密或高压缩，不要直接宣称「无文件系统」。

## 2. Phase 1：侦察与解包

### 2.1 侦察顺序

1. file 与 magic：确认容器格式、架构、端序。
2. 熵与头部：分区表、文件系统超级块、内核 uImage/zImage。
3. 选择提取路径；未知格式用 unblob。

### 2.2 分支

| 现象 | 路径 | 注意 |
|---|---|---|
| SquashFS | unsquashfs | 注意 xattrs 与符号链接 |
| UBI | ubireader/ubi_reader | 先分离 volume，再解 UBIFS |
| JFFS2 | jefferson | 端序必须匹配 |
| ext/F2FS/EROFS/cramfs/romfs | 对应工具或 debugfs | 只读挂载优先 |
| cpio/tar/gzip/xz/zstd | 逐层解 | 记录每层命令 |
| 内核 | vmlinux-to-elf、binwalk | 内核不是 rootfs |
| 未知 | unblob | 失败也要留 attempts |

加密镜像：记录算法线索与阻塞原因，回 Phase 1，不得靠猜密钥或换工具硬解。

### 2.3 失败分级

- L1 进程级：工具不存在、崩溃、超时、权限拒绝。
- L2 产物级：解出空目录、缺关键路径、文件系统损坏。

两级都要写入 extraction attempts（工具、命令、退出码、耗时、产物、错误）。反向判据（例如「没看到 etc」）不能作为换路径的理由，必须有正向证据。

### 2.4 rootfs_ok

三条同时满足：

1. bin、usr、etc、lib 至少两个存在；
2. 至少一个 ELF 或一个脚本；
3. bin/sh、bin/busybox、etc/init.d 至少一个存在。

不满足时不要进入 Phase 2；记录缺什么、为什么、下一步。

### 2.5 提取后四件事

1. 文件清单：路径、大小、类型、SHA256。
2. SUID/SGID 与异常权限。
3. 启动链：init、rcS、inittab、systemd、procd。
4. action keyword：system、popen、execve、strcpy、sprintf、memcpy、ioctl、nvram_set。

可选：mithril 做 secrets/SBOM/CVE/boot 检查。CVE 只记 cve-hit，不得写成漏洞。

## 3. Phase 2：Tier 与预算

### 3.1 Tier 规则

| 规则 | 对象 | Tier |
|---|---|---|
| R1 | 动态入口（监听、CGI、RPC） | T1 |
| R2 | 外部可达入口 | T1 |
| R3 | 启动配置 | T1 |
| R4 | 共享库 | T2 |
| R5 | 兜底 | T2 |
| R6 | 纯静态资源 | T3 |
| R7 | P2/P3 低优先 | T3，review_flag |

兜底规则必须最后匹配；每个文件恰好一个 Tier。规则文件是 tier-rules.json，可覆盖但要有理由。

### 3.2 EALB

text_units：ELF 取 .text 段 KB；脚本按行数除以 40。权重：T1 1.0、T2 0.5、T3 0.1。agents = ceil(EALB / 800)。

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
| G3 | 勾了但无结论 | 自动重总结 |

五条硬规则：不改变审计范围；不静默跳过；最多两轮；不编造结论；G2 waiver 必须进报告。

--auto-recover 只生成计划（40-coverage.auto-recover.json），不代替执行。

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

- 阶段骨架：phase-workflow.md。
- 静态审计：static-analysis.md。
- 能力与工具：atomic-capabilities.md、resource-index.md。
- 方法论：methodology.md。
