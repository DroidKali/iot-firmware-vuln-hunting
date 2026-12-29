# 真实可合法获取的 IoT 固件样本与数据集调研

- 检索日期：**2026-12-20**（以下所有链接与 GitHub 元数据均于该日访问）
- 目标：为 `iot-firmware-vuln-hunting` 的 Phase 0–5 流程（可选 Phase 4 仿真）挑选真实、可合法获取的样本候选
- **声明：本次只做调研，不是审计报告；未下载、未解包、未执行任何固件，也未安装任何工具。**
- 说明：“可公开下载”只表示官方仓库/下载页可公开访问，**不等于**已取得再利用授权；仓库许可证与厂商固件许可必须分开核验。

> 后续状态（2026-12-29）：G-14 已基于本调研建立 v0.1.0 初始真实基准（3 个 curated rootfs 片段、R03 READY）；本文保留 2026-12-20 的调研快照，当前实现与限制见 [`docs/audits/2026-12-29-g14-real-benchmark.md`](../audits/2026-12-29-g14-real-benchmark.md)。

## 1. 执行摘要

仓库 [ROADMAP.md](../../ROADMAP.md)（状态基线 2026-11-26）写明：M5 的真实基准工具链已落地，但**真实样本数据仍为空**；`assets/bench/` 仅为合成基准，`assets/bench/real/manifest.json` 不存在，真实指标为 null。 [references/benchmark.md](../../references/benchmark.md) 规定：只有 `reviewed` 标签计入权威指标，CVE、PoC、危险函数、端口响应或 LLM 推断不能单独作为 Ground Truth，真实样本还要通过 A–F 准入（来源 URL、获取日期、授权、分发许可、SHA-256、标签复核等）。

**结论**：优先把 **IoTVulBench + FirmEmuHub** 作为“有 CVE 描述的真实厂商固件”候选；**OWASP IoTGoat** 作为故意易受攻击的 x86 训练固件；**IoT-vulhub** 作为小规模真实固件复现集；**OpenWrt 25.12.6 x86-64** 作为无标签真实基线。**IoTPwnBench 是 synthetic，不能计入真实指标**；DVRF 的许可未验证，暂不进短名单。

### 推荐短名单（按 suitability 排序）

| 排序 | 候选 | 真实 / 合成 | 对 Phase 0–5 的主要价值 | 主要门槛 |
|---|---|---|---|---|
| 1 | [IoTVulBench](https://github.com/a101e-lab/IoTVulBench) + [FirmEmuHub](https://github.com/a101e-lab/FirmEmuHub) | 真实厂商固件 + CVE 描述 | Phase 0–4，**Phase 3 最有价值** | 仓库 Apache-2.0；厂商固件再分发权未验证；95 个 CVE 只映射 15 个环境 |
| 2 | [OWASP IoTGoat](https://github.com/OWASP/IoTGoat) | 故意易受攻击的训练固件 | Phase 0–4 端到端，x86 镜像最省事 | MIT；挑战型标签，不是正式 GT |
| 3 | [IoT-vulhub](https://github.com/Vu1nT0tal/IoT-vulhub) | 真实固件 + 复现环境 | Phase 2–3，可选 Phase 4 | 只有 14 个固件；仓库 GPL-3.0；厂商固件权利未验证 |
| 4 | [OpenWrt 25.12.6](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/) | 真实官方固件，无漏洞标签 | Phase 0–2/4 的真实输入与流程烟测 | GPL-2.0-only 等；不能算漏洞正样本 |

### 与仓库适配器口径对齐

- [adapter_iotvulbench.py](../../scripts/adapter_iotvulbench.py) 与 [adapter_iot_vulhub.py](../../scripts/adapter_iot_vulhub.py) 是**只读、离线**的来源盘点器：不联网、不执行 git、不运行仓库脚本/PoC/EXP/固件；没有 firmware/rootfs/binary 材料时记 `firmware_present=false`、`reproduction_case_only=true`。共享逻辑在 [bench_source_common.py](../../scripts/bench_source_common.py)。
- [adapter_iotpwnbench.py](../../scripts/adapter_iotpwnbench.py) 明确把 IoTPwnBench 标为 `dataset.kind=synthetic`、`real_metrics_eligible=false`，每个候选 `candidate_type=synthetic`；它不得进入 `real-*` 分区，不得计入 Real Precision / Recall / F1 / FPR。
- 适配器只做来源盘点，不替代许可证审查与标签复核；A–F 准入和 reviewed 标签规则见 [references/benchmark.md](../../references/benchmark.md)。

## 2. 候选详解

### 2.1 IoTVulBench + FirmEmuHub（第 1 位）

- **身份与官方来源**：[IoTVulBench](https://github.com/a101e-lab/IoTVulBench) README 自述为 “open-source benchmark dataset for IoT security research”，包含固件相关漏洞以及构建仿真、验证漏洞的工具；[FirmEmuHub](https://github.com/a101e-lab/FirmEmuHub) 是配套的 “IoT Benchmark Emulator”，用 Docker 运行按 `BM-YYYY-XXXXX` 编号的固件基准。两者是公开 GitHub 仓库，无需注册或申请。
- **许可证与访问**：[IoTVulBench 的 LICENSE](https://github.com/a101e-lab/IoTVulBench/blob/main/LICENSE) 与 [FirmEmuHub 的 LICENSE](https://github.com/a101e-lab/FirmEmuHub/blob/main/LICENSE) 均为 **Apache-2.0**（GitHub license API 识别）。README 要求 clone 后执行 `git submodule update --init`。**未看到针对内置厂商固件的单独再分发授权声明**；仓库许可证不能自动覆盖第三方厂商固件，固件权利状态**未验证**。
- **包含什么**：IoTVulBench 有 95 个 `Vulnerabilities/*/detail.yml` 与 96 个 `*-payload.seed`（PoC payload）；`detail.yml` 包含 CVE 标识、描述、severity/tags、`environment name`、`payload`、`matcher` 等（例：CVE-2017-13772 → `BM-2024-00001`；CVE-2020-13390 → `BM-2024-00012`），清单见 [vulnerabilities_list.md](https://github.com/a101e-lab/IoTVulBench/blob/main/vulnerabilities_list.md)。FirmEmuHub 有 100 个 `Benchmark/BM-2024-*` 环境，每份含 `benchmark.yml`、`emulation/firmware/` 固件、Dockerfile、run.sh 等；100 份固件合计 722,942,010 B，设备列表见 [DEVICES.md](https://github.com/a101e-lab/FirmEmuHub/blob/main/DEVICES.md)。**本轮未核实到独立的人工复核标签**；CVE 描述和 payload 只是来源标签，按仓库 `benchmark.md` 不能直接当权威 Ground Truth。
- **架构与格式**：按 100 份 `benchmark.yml` 统计，架构为 **MIPSEB 78、MIPSEL 21、ARM 1**；厂商为 TP-Link 50、D-Link 49、Tenda 1。固件以厂商原始 blob 存放（例如 `wr940nv4_us_3_16_9_up_boot_160617.bin`）；FirmEmuHub 的目录结构含 `emulation/firmware/`、`Dockerfile`、`run.sh`，示例 Dockerfile 基于 `fitzbc/fat_ubuntu1604:v6`（旧基础镜像的当前可用性未验证）。
- **版本与最后更新**：两仓库无正式 release；GitHub API 的 `pushed_at` 分别为 **2024-12-30**（IoTVulBench）和 **2025-03-10**（FirmEmuHub）。IoTVulBench 的 submodule pin 为 `5f6d0ae97d5c55ca71aec0e836bf4531c639c366`，该 commit 在 FirmEmuHub 存在。
- **已知限制**：95 个 CVE 详情去重后只覆盖 **15 个** BM 环境（192 次引用）；FirmEmuHub 其余 85 个环境未出现在这些 detail 中；同一环境被多条 CVE 复用；环境依赖老 Ubuntu 16.04 基础镜像，实际仿真可运行性未验证；架构是 `benchmark.yml` 的来源元数据，未逐份反汇编确认。
- **最适用 Phase**：**Phase 3 最有价值**（用真实 CVE 描述检验候选定位与覆盖），也可支撑 Phase 0–2，并通过 FirmEmuHub 延伸到 Phase 4 的 Docker 仿真；未完成人工复核前不能作为 Phase 5 的权威真实指标。

### 2.2 OWASP IoTGoat（第 2 位）

- **身份与官方来源**：[OWASP/IoTGoat](https://github.com/OWASP/IoTGoat) 是 OWASP 维护的**故意易受攻击固件**，基于 OpenWrt，用于教育开发者与安全人员；挑战基于 OWASP IoT Top 10 2018 以及贡献者的 “easter eggs”，挑战列表见 [IoTGoat challenges wiki](https://github.com/OWASP/IoTGoat/wiki/IoTGoat-challenges)。它不是厂商真实固件。
- **许可证与访问**：公开 GitHub，无需注册；[LICENSE.md](https://github.com/OWASP/IoTGoat/blob/master/LICENSE.md) 为 **MIT**（Copyright (c) 2020 The Open Worldwide Application Security Project），README 末尾也写明 “The MIT License (MIT)”。
- **包含什么**：v1.0 release 有 `IoTGoat-x86.vmdk`（8,781,824 B）、`IoTGoat-x86.vdi`（10,487,808 B）、`IoTGoat-x86.img.gz`（8,737,887 B）及两份 Raspberry Pi 2 sysupgrade 镜像（各 33,306,530 B），见 [v1.0 release](https://github.com/OWASP/IoTGoat/releases/tag/v1.0)。README 支持静态解包、VMware/VirtualBox、Docker、Firmadyne/ARM-X/FAT 仿真以及 Raspberry Pi 2 刷写。README 指向 wiki 的挑战清单，**不是** IoTVulBench 式机器可读的逐 CVE 标签表。
- **架构与格式**：x86（VMware/VirtualBox 磁盘、gzip 镜像）与 ARM Raspberry Pi 2 sysupgrade；基于 OpenWrt 18.06.2（README 明确说明 Raspberry Pi 4 不支持）。
- **版本与最后更新**：最新 release 为 **v1.0（2020-03-30）**；GitHub API `pushed_at` 为 **2026-12-13**。
- **已知限制**：训练用途、故意易受攻击，不是厂商真实固件；wiki 挑战需人工整理为 reviewed 标签；基于旧的 OpenWrt 18.06.2，README 还记载 VirtualBox PAE/NX、控制台需按 Enter、Pi 4 黑屏等注意事项；预编译 x86 镜像未在本机验证。
- **最适用 Phase**：**Phase 0–4 端到端**；尤其适合 Phase 1/2 的解包、分层、预算演练和 Phase 3 的已知挑战验证，x86 镜像可避开跨架构仿真。

### 2.3 IoT-vulhub（第 3 位）

- **身份与官方来源**：[Vu1nT0tal/IoT-vulhub](https://github.com/Vu1nT0tal/IoT-vulhub) 是受 Vulhub 启发的“IoT 固件漏洞复现环境”，漏洞清单见 [vuln_list.md](https://github.com/Vu1nT0tal/IoT-vulhub/blob/master/vuln_list.md)。
- **许可证与访问**：公开 GitHub，无需注册；根 [LICENSE](https://github.com/Vu1nT0tal/IoT-vulhub/blob/master/LICENSE) 为 **GPL-3.0**。README 的安装步骤针对 Ubuntu 20.04 + Docker + docker-compose，并会构建 ubuntu1604 与 binwalk 基础镜像。**厂商固件本身的许可未验证**。
- **包含什么**：14 个顶层 challenge 目录与 14 个 `/firmware/` 文件（全部 >1 MB，合计 **183,694,238 B**）；包括 Cisco CVE-2020-3331、D-Link CVE-2019-17621、HUAWEI CVE-2017-17215、Netgear CVE-2019-20760、TP-Link CVE-2017-13772、Tenda CVE-2018-16333、Totolink CVE-2022-41518、VIVOTEK remote_stack_overflow 等。README 给出 `firmianay/binwalk -Mer` 解包、`init_env.sh` 初始化以及 QEMU user/system、firmadyne、firmae 四种仿真方式。
- **架构与格式**：README 的 `init_env.sh` 参数为 `arm`/`mips`/`mipsel`；固件为厂商原始镜像；本次未逐项核实每个固件的架构。
- **版本与最后更新**：无数据集版本号；GitHub API `pushed_at` 为 **2023-07-30**（latest release `gdb-v10.1` 是工具，不是数据集版本）。
- **已知限制**：只有 14 个固件；标签来自复现文档/PoC，并非独立复核的 Ground Truth；环境依赖旧的 Ubuntu 20.04/1604 基础镜像；部分 README 引用外部文章；厂商固件权利未验证。
- **最适用 Phase**：**Phase 3**（已知漏洞静态定位验证）；对 Phase 2 的解包/分层和 Phase 4 的复现仿真也有价值。

### 2.4 OpenWrt 25.12.6 x86-64（第 4 位）

- **身份与官方来源**：[OpenWrt 官方下载页](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/) 的 x86/64 generic 官方镜像。它不是漏洞数据集。
- **许可证与访问**：直接下载，无需注册；[COPYING](https://github.com/openwrt/openwrt/blob/main/COPYING) 写明 “SPDX-License-Identifier: GPL-2.0-only … In addition, other licenses may also apply.”；`LICENSES/` 另有 BSD-2-Clause、BSD-3-Clause、GPL-1.0、GPL-2.0、ISC、Linux-syscall-note、MIT。
- **包含什么**：`openwrt-25.12.6-x86-64-generic-squashfs-combined-efi.img.gz`（12,205.9 KB，SHA-256 `61a550501581023f5f27817a5ec36edeb574e549483c47720e41d366be0bbf05`）、非 EFI 的 squashfs combined 镜像（12,014.7 KB）以及 ext4 变体，并有 `sha256sums`。没有预解包 rootfs，也没有 CVE 标签。
- **架构与格式**：x86-64；SquashFS 组合 EFI 镜像（`.img.gz`），另有 ext4 变体。
- **版本与最后更新**：**25.12.6** 是访问时最新稳定目录；镜像时间戳为 2026-10-18 05:13:28 UTC；[openwrt/openwrt](https://github.com/openwrt/openwrt) 的 main `pushed_at` 为 2026-12-19。
- **已知限制**：无漏洞标签、无 ground truth；不能保证“无漏洞”，不能单独作为已复核负样本；只能做真实输入/流程烟测。
- **最适用 Phase**：Phase 0–2 的文件度量、解包、分层，以及 Phase 4 的仿真可运行性 smoke；要当 real-negative 候选必须先经人工复核。

## 3. 类别、可下载性与未入选来源

| 项目 | 类别 | 是否真的可公开下载 / 获取方式 | 判断 |
|---|---|---|---|
| [IoTVulBench](https://github.com/a101e-lab/IoTVulBench) + [FirmEmuHub](https://github.com/a101e-lab/FirmEmuHub) | 适配器指向的真实固件数据集 | 是；GitHub 公开，clone + submodule | 真实；短名单第 1；许可证有 caveat |
| [OWASP IoTGoat](https://github.com/OWASP/IoTGoat) | 故意易受攻击训练固件 | 是；GitHub release v1.0 | 真实训练目标，非厂商真实固件 |
| [IoT-vulhub](https://github.com/Vu1nT0tal/IoT-vulhub) | 真实固件复现环境 | 是；GitHub 公开 14 个固件 | 真实；短名单第 3 |
| [DVRF](https://github.com/praetorian-inc/DVRF) | 故意易受攻击训练固件 | 是；仓库 [Firmware/DVRF_v03.bin](https://github.com/praetorian-inc/DVRF/blob/master/Firmware/DVRF_v03.bin) | **许可未验证，不进短名单** |
| [IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench) | 论文 + 开源合成基准 | 代码/recipes 公开；**无预构建镜像，需自己构建** | **synthetic，不能算真实** |
| [FirmSecDataset](https://github.com/FirmSecDataset/FirmSecDataset) | 论文/部分数据仓库 | README 称只提供部分实验数据；完整数据下载未开放 | 未验证；无 license |
| [FirmAE](https://github.com/pr0v3rbs/FirmAE) dataset | 外部数据集链接 | README 只给 Google Drive 链接；规模/许可/访问条件未说明 | 未验证 |
| IoTFuzzBench / FirmBench | IoTPwnBench 论文相关工作中的线索 | 未找到可核实的公开下载 | 未验证 |

- **DVRF**：README 标题为 v0.3，面向 Linksys E1550，使用 MIPSEL/uClibc 工具链；固件 7,754,752 B。仓库没有根 LICENSE；`Firmware/FW_LICENSE_E1550_v1.0.03.002.html`（874,234 B）是 E1550 固件的**第三方开源软件许可证/通知汇编**，不是 DVRF 项目的整体再分发许可。GitHub license API 无 repo license，`pushed_at` 为 2021-04-07。因此虽然可下载，**不能认定可合法用于研究或再分发**。
- **IoTPwnBench**：论文为 arXiv:2611.15316v1（2026-11-11），标题 *IoTPwnBench: A Synthetic Benchmark for IoT Firmware Security Analysis*。论文自述 **716 个 vulnerable 镜像 + 716 个 corrected twins**，覆盖 86 个 weakness scenarios、28 个 CWE、11 个 device profiles、5 个 QEMU machines（qemuarm64/qemuarm/qemux86-64/qemux86/qemumips），Yocto 6.0.3 / Debian 12 构建。GitHub 代码为 MIT（[LICENSE](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/LICENSE)），arXiv 页面标注论文许可 CC BY-NC-ND 4.0；repo 里没有预构建固件二进制，需要 Docker/Compose 和 `scripts/build-all.sh` 构建。**它是合成基准，只能进 synthetic 分区，不能计入真实指标。**
- **FirmSecDataset**：README 称提供 “a part of experimental data”，提及 11,086 个公开固件与 23,050 个私有固件，计划在伦理/体积处理后再提供下载；本轮未见完整下载入口、也无 license（GitHub API license 为空）→ 未验证。
- **FirmAE dataset**：README 只有 Google Drive 链接，未说明规模、许可与访问条件；`download.sh` 只下载内核/busybox 等依赖，不含固件 → 未验证，不能作为准入来源。
- **其他**：本轮只核实了 OpenWrt 官方下载页；厂商官网固件的 EULA 未逐家核对。IoTPwnBench 论文相关工作中提到的 IoTFuzzBench（14 firmware、30 verified vulnerabilities）与 FirmBench（313 bug oracles）只是线索，未找到可核实公开来源 → 未验证。

## 4. 下载前必须过的合规 / 伦理门槛

依据 [README.md 的前置条件](../../README.md#L84-L92)、[references/phase-workflow.md](../../references/phase-workflow.md#L19-L41) 与 [references/benchmark.md](../../references/benchmark.md#L36-L51)：

1. **授权先于获取**：先在 `00-scope.md` 写明书面授权、范围与用途；Phase 0 的进入条件就是“已有合法授权、镜像可读、审计工作目录已创建”。没有授权就不下载。
2. **许可证分层**：逐项核验仓库 LICENSE 与**厂商固件 EULA/条款**；记录来源 URL、获取日期、授权、分发许可（A–F 的 B 门）。仓库开源许可证不等于厂商固件许可；不能确认就不要写入 real 分区。
3. **溯源与完整性**：记录 SHA-256、大小、原始文件，固定 commit/tag；只从官方仓库或官方下载页获取，保留 provenance。
4. **标签标准**：CVE、PoC、危险函数、端口响应、LLM 推断都不能单独作为 Ground Truth；要有代码/运行证据和人工独立复核（reviewer ≠ labeler，reviewed_at 只接受 YYYY-MM-DD）；只有 `reviewed` 标签计入权威指标。
5. **隔离**：仅在隔离的 lab 环境（VM/容器、无生产网络）操作；动态验证依赖 Docker 或 Podman，没有运行时 fail-closed，**不在宿主机执行**。
6. **数据保管**：不把内部固件、PoC seed 或扫描输出上传公开仓库/公网；最小权限，保留授权记录。

**明确不能做**：不用真实路由器/摄像头等设备刷机，不接入生产网络；不在宿主机直接运行或仿真固件；不运行来源不明的 PoC/EXP；不为“工具齐全”安装 FAT/EMBA 整条工具链（它们只作交叉验证）；不把 synthetic 样本写入真实指标；不因“公开仓库”就当作“已授权使用”；工具缺失时不假装通过、不绕过 fail-closed 门禁。

## 5. 实验室服务器的前提与工具（仅列有来源项）

**仓库文档的前置**（[README.md](../../README.md#L84-L92)）：Python 3.10+；固件工具链按需安装（binwalk-ng、unblob、squashfs-tools、QEMU、Qiling 等）；Linux、Docker 或 WSL 的体验最好；动态验证需要 Docker 或 Podman，没有运行时 fail-closed、不在宿主机执行；不得为了“工具齐全”安装 FAT、EMBA 的整条工具链，它们只作交叉验证；不假设工具存在。

| 能力 | 官方入口 | 用途 |
|---|---|---|
| 固件识别/解包 | [binwalk-ng](https://github.com/binwalk-ng/binwalk-ng) | 活跃维护分支；CLI 命令仍叫 `binwalk`，README 的 Phase 1 示例使用 `binwalk -e` |
| 未知格式/多格式提取 | [unblob](https://github.com/onekey-sec/unblob) | Phase 1 未知格式的换路工具 |
| SquashFS | [squashfs-tools](https://github.com/plougher/squashfs-tools) | `unsquashfs` 解包 |
| UBI / JFFS2 | [ubi_reader](https://github.com/jrspruitt/ubi_reader)、[jefferson](https://github.com/onekey-sec/jefferson) | 文件系统提取的可选工具 |
| 系统仿真 | [QEMU 系统模式文档](https://www.qemu.org/docs/master/system/index.html) | Phase 4 整机仿真 |
| 二进制/用户态仿真 | [Qiling](https://github.com/qilingframework/qiling) | Phase 4 仿真适配器 |
| 固件仿真框架 | [FirmAE](https://github.com/pr0v3rbs/FirmAE)、[Firmadyne](https://github.com/firmadyne/firmadyne) | 可选，参考候选仓库的仿真方式 |
| 固件静态分析 | [EMBA](https://github.com/e-m-b-a/emba) | 只作交叉验证 |
| 容器运行时 | [Docker Engine 安装文档](https://docs.docker.com/engine/install/ubuntu/) | 动态验证的隔离运行时 |

- **候选附加要求**：IoTVulBench/FirmEmuHub 的 README 要求 Python ≥3.8 与 Docker；FirmEmuHub 示例使用 `fitzbc/fat_ubuntu1604:v6` 旧镜像（当前可得性未验证）。IoT-vulhub README 以 Ubuntu 20.04 + Docker + docker-compose 为前提。IoTGoat 从源码构建时 README 要求 10–15 GB 磁盘、至少 4 GB 内存和受支持的 Linux 发行版（如 Ubuntu 18.04）。
- **Phase 0 先做工具索引**：`python scripts/tool_index.py --profile all --out fw-audit/$TARGET/00-tool-index.json`；README 说明缺能力时退出 3、不返回空清单，phase-workflow 也要求“工具缺失记为限制，不假装可用”。（[README.md](../../README.md#L102-L106)）
- **本机缺工具时不要做**：不要临时安装整条工具链；不要用“直接执行/宿主机回退”绕过沙箱；不要把缺失能力静默当作通过；不要伪造工具版本或结果。先记录 `00-tool-index.json`，等实验室服务器补齐运行时后再继续。

## 6. 仍不确定的问题与建议下一步

**仍不确定（未验证）**

1. IoTVulBench/FirmEmuHub 中内置厂商固件的**再分发与再利用权**：仓库 LICENSE 是 Apache-2.0，但未见独立授权声明，上游厂商 EULA 未核对。
2. IoTVulBench 的 95 个 `detail.yml` 标签是否准确、是否重复：它们只指向 15 个环境，且未经独立人工复核。
3. FirmEmuHub 的旧 Ubuntu 16.04 基础镜像、网络栈以及 MIPS/ARM 仿真在实验室服务器上是否真的可跑。
4. IoTPwnBench 的构建资源消耗与镜像可得性未测（而且它是 synthetic）。
5. DVRF 的 repo 级许可状态未明；现有文件只是第三方开源软件通知。
6. FirmSecDataset、FirmAE dataset、IoTFuzzBench/FirmBench 的完整下载、规模与许可均未验证。
7. 版本会漂移：`pushed_at` 与 release 只是 2026-12-20 的快照，实际入库应固定 commit 和 SHA-256。
8. OpenWrt 只能作为无标签真实输入；“没有已知漏洞”不是“已证明无漏洞”，用作负样本前必须复核。

**建议下一步（本次不执行）**

1. 先由人确认候选：建议以 **IoTVulBench + FirmEmuHub** 为主候选，走 `/grill-with-docs` 盘问授权链、标签口径、是否纳入 Phase 4 仿真、通过门槛与内部使用范围。
2. 等实验室服务器可用并取得书面授权后，固定 commit/tag 与 SHA-256，先跑 `tool_index.py --profile all`（缺能力退出 3），再用只读 `adapter_iotvulbench.py scan --repo ...` 盘点本地候选；不要在这一步运行 PoC 或固件。
3. 先验证 Phase 0–2 的合法性和可解包性，再决定是否进入 Phase 3/4；若厂商固件许可无法确认，退回 IoTGoat（训练）或 OpenWrt（无标签基线）。
4. 若使用 IoTPwnBench，只写入 synthetic 分区，单独报告，不进入真实指标。

## 7. 来源

**本地仓库（只读）**

- [ROADMAP.md](../../ROADMAP.md)（状态基线、M5 现状）
- [references/benchmark.md](../../references/benchmark.md)（分区、A–F、标签规则）
- [README.md](../../README.md)（前置条件、Phase 0 工具索引）
- [references/phase-workflow.md](../../references/phase-workflow.md)（Phase 0–5 定义）
- [adapter_iotvulbench.py](../../scripts/adapter_iotvulbench.py)、[adapter_iot_vulhub.py](../../scripts/adapter_iot_vulhub.py)、[adapter_iotpwnbench.py](../../scripts/adapter_iotpwnbench.py)、[bench_source_common.py](../../scripts/bench_source_common.py)

**数据与固件**

- [IoTVulBench](https://github.com/a101e-lab/IoTVulBench)、[LICENSE](https://github.com/a101e-lab/IoTVulBench/blob/main/LICENSE)、[vulnerabilities_list.md](https://github.com/a101e-lab/IoTVulBench/blob/main/vulnerabilities_list.md)
- [FirmEmuHub](https://github.com/a101e-lab/FirmEmuHub)、[LICENSE](https://github.com/a101e-lab/FirmEmuHub/blob/main/LICENSE)、[DEVICES.md](https://github.com/a101e-lab/FirmEmuHub/blob/main/DEVICES.md)
- [OWASP IoTGoat](https://github.com/OWASP/IoTGoat)、[LICENSE.md](https://github.com/OWASP/IoTGoat/blob/master/LICENSE.md)、[v1.0 release](https://github.com/OWASP/IoTGoat/releases/tag/v1.0)、[challenge wiki](https://github.com/OWASP/IoTGoat/wiki/IoTGoat-challenges)
- [IoT-vulhub](https://github.com/Vu1nT0tal/IoT-vulhub)、[LICENSE](https://github.com/Vu1nT0tal/IoT-vulhub/blob/master/LICENSE)、[vuln_list.md](https://github.com/Vu1nT0tal/IoT-vulhub/blob/master/vuln_list.md)
- [DVRF](https://github.com/praetorian-inc/DVRF)、[DVRF_v03.bin](https://github.com/praetorian-inc/DVRF/blob/master/Firmware/DVRF_v03.bin)、[第三方许可证通知](https://github.com/praetorian-inc/DVRF/blob/master/Firmware/FW_LICENSE_E1550_v1.0.03.002.html)
- [IoTPwnBench arXiv](https://arxiv.org/abs/2611.15316)、[GitHub](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)、[LICENSE](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/LICENSE)
- [FirmSecDataset](https://github.com/FirmSecDataset/FirmSecDataset)、[FirmAE](https://github.com/pr0v3rbs/FirmAE)
- [OpenWrt 下载](https://downloads.openwrt.org/releases/)、[25.12.6 x86/64](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/)、[COPYING](https://github.com/openwrt/openwrt/blob/main/COPYING)、[openwrt/openwrt](https://github.com/openwrt/openwrt)

**工具官方文档**

- [binwalk-ng](https://github.com/binwalk-ng/binwalk-ng)、[squashfs-tools](https://github.com/plougher/squashfs-tools)、[unblob](https://github.com/onekey-sec/unblob)、[jefferson](https://github.com/onekey-sec/jefferson)、[ubi_reader](https://github.com/jrspruitt/ubi_reader)
- [QEMU 系统仿真](https://www.qemu.org/docs/master/system/index.html)、[Qiling](https://github.com/qilingframework/qiling)、[EMBA](https://github.com/e-m-b-a/emba)、[FirmAE](https://github.com/pr0v3rbs/FirmAE)、[Firmadyne](https://github.com/firmadyne/firmadyne)
- [Docker Engine 安装（Ubuntu）](https://docs.docker.com/engine/install/ubuntu/)

**元数据**：仓库 `pushed_at`、release、license 字段来自 GitHub REST API（`/repos/{owner}/{repo}`、`/releases/latest`、`/license`），访问日期 2026-12-20。所有 URL 的最后访问日期均为 2026-12-20。
