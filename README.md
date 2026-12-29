# IoT 固件漏洞审计 Skill

![package](https://img.shields.io/badge/package-162%20files%20%C2%B7%2064288%20lines-blue)
![selftest](https://img.shields.io/badge/selftest-508%20assertions%20passing-brightgreen)
![python](https://img.shields.io/badge/python-3.10%2B-blue)

把资深固件审计员的工作骨架装进大模型：从镜像提取、攻击面建模，到静态追踪、隔离仿真、证据验证和可复现报告。

适用于路由器、摄像头、IPC、门锁、智能家居、NAS 等设备的固件与 rootfs；也适用于单个 ELF、CGI、守护进程和升级包。

## 为什么需要它

大模型做固件审计容易落入六种失效模式：

| 失效模式 | 后果 | 本项目的对抗手段 |
|---|---|---|
| 随机游走 | 审了什么无法复现 | Phase 2 Tier + 审计计划 |
| 覆盖不全 | 只读入口文件 | T1/T2 覆盖率门禁 |
| 假装覆盖 | 说「都看了」但没有结论 | 每文件 finding 或 NOT_FOUND |
| 幻觉 | 把猜测写成漏洞 | Evidence + 状态机 + 产物验证 |
| 危险调用当漏洞 | grep 到 system 就报 RCE | 三层审计 + 判据组合 |
| CVE 当漏洞 | 版本命中就写「可被利用」 | CVE V0–V4 纪律检查 |

这些失效模式分别由 Coverage Gate、Evidence 验证与 Report Lint 拦截，互不替代。

## 架构

三层结构：

| 层 | 内容 |
|---|---|
| 方法论 | 什么算漏洞、什么算证据、如何选路 |
| 决策判据 | 覆盖、状态、优先级、门禁 |
| 原子能力 | 扫描、提取、仿真、模糊、报告 |

执行分两层：

- **宏观流水线 Phase 0–5**：定界 → 解包 → 分层 → 复核 → 静态 → 动态 → 门禁。
- **黑板调度**：Fact 触发 Intent，按规则排序、准入、执行、回写；多个 worker 可并发处理不同 Intent，同一 Intent 由租约与 fence 互斥；不能跳过阶段或绕过门禁。

    Phase 0  范围 / 工具 / 度量
    Phase 1  侦察 / 解包 / rootfs_ok
    Phase 2  Tier / EALB / 审计计划
    Phase 2.5 计划 vs 声明 vs 结论
    Phase 3  Layer1 扫描 / Layer2 追踪 / Layer3 确认
    Phase 4  沙箱 / QEMU / Qiling / fuzz / 证据
    Phase 5  Report Lint → Coverage → Delivery

未达标的阶段回退补审；回退与前进都写事件，不静默降级。

## 七条铁律

1. **证据优先**：没有可复核证据，不写 CONFIRMED。
2. **空结果也要有结论**：审过且排除写 NOT_FOUND。
3. **状态落盘**：候选状态写进文件与事件，不靠对话记忆。
4. **两态结论**：CONFIRMED 或 HYPOTHESIS，没有「大概」；HYPOTHESIS 写清缺哪一步，不计入漏洞数。
5. **覆盖率可计算**：T1 100%，T2 ≥95%。
6. **凭据脱敏**：报告只留指纹；完整值单独写 50-secrets.local，不提交。
7. **CVE 命中不等于漏洞**：cve-hit 只作线索，三问成立才升 cve-reachable，动态复现才升 cve-exploitable。

完整规则见 [SKILL.md](SKILL.md) 与 [references/coverage-gate.md](references/coverage-gate.md)。

## 安装

通过 skills CLI 安装：

    npx skills add droidkali/iot-firmware-vuln-hunting
    npx skills add droidkali/iot-firmware-vuln-hunting -g          # 全局
    npx skills add droidkali/iot-firmware-vuln-hunting -a claude   # 指定 agent
    npx skills add droidkali/iot-firmware-vuln-hunting --list      # 列出可用 skill
    npx skills add droidkali/iot-firmware-vuln-hunting --agent '*' -y  # 全部 agent

管理已安装副本：

    npx skills list
    npx skills update
    npx skills remove iot-firmware-vuln-hunting

也可以直接使用仓库：

    git clone <repo-url> iot-firmware-vuln-hunting
    cd iot-firmware-vuln-hunting && python scripts/selftest.py

前置：

- Python 3.10+（核心脚本只用标准库；uv 推荐但非必需）；
- 固件工具链按需安装（binwalk-ng、unblob、squashfs-tools、QEMU、Qiling 等；binwalk-ng 的 CLI 命令名仍为 `binwalk`），缺失按 [references/atomic-capabilities.md](references/atomic-capabilities.md) §11 降级；
- Linux、Docker 或 WSL 的体验最好；Windows 原生能跑 Python 脚本，固件工具链建议放容器；
- 对目标固件的书面授权，写进 00-scope.md；
- 动态验证需要 Docker 或 Podman；没有运行时则 fail-closed，不在宿主机执行。

不得为了「工具齐全」安装 FAT、EMBA 的整条工具链；它们只作交叉验证。不假设工具存在。

## 快速开始

### 1. 验证安装

    python scripts/selftest.py

当前 40 组、516 条断言。组 14 会核对文档里的命令与真实 CLI 是否一致，所以它同时验证文档没有写错 flag。Phase 0–2/Layer 1 产物可用 `python scripts/e2e_dryrun_check.py --workspace <dir> --firmware <image>` 复核。

### 2. 盘点工具

    python scripts/tool_index.py --profile all --out fw-audit/$TARGET/00-tool-index.json

输出 41 个工具、54 项能力。缺能力时退出 3，不返回空清单。

### 3. 一次完整审计

以下命令都在 skill 根目录执行；`$TARGET` 是目标短名（如 `rt-ac1200`），产物统一写到目标项目的 `fw-audit/$TARGET/`。`00-manifest.json`、`20-tasks.json`、`30-stages.json`、`entrypoints.json`、`taint-graph.json` 的契约见 [references/data-contracts.md](references/data-contracts.md) 与 [references/phase-workflow.md](references/phase-workflow.md)。

    # Phase 0：文件级度量与初步攻击面
    python scripts/fw_triage.py fw-audit/$TARGET/firmware.bin \
        --out fw-audit/$TARGET/00-metrics.json

    # Phase 1：在 fail-closed 容器内用 unblob 解包
    python scripts/sandbox_extract.py \
        --input fw-audit/$TARGET/firmware.bin \
        --out fw-audit/$TARGET/01-extract \
        --json fw-audit/$TARGET/01-extract-sandbox.json

    # 核对 01-extract，选定完整文件系统后记为 $ROOTFS

    # Phase 2：Tier、EALB、审计计划
    python scripts/fw_triage.py --rootfs "$ROOTFS" \
        --tier --budget 800 \
        --out fw-audit/$TARGET/02-tiering.json \
        --plan fw-audit/$TARGET/03-audit-plan.md

    # Phase 3：Layer 1 规则扫描
    python scripts/sink_scan.py fw-audit/$TARGET/rootfs \
        --rules assets/sink-rules.json \
        --json fw-audit/$TARGET/10-layer1-sinks.json

    # Phase 5：报告生成后，从唯一入口做 Lint + Coverage + Delivery
    python scripts/phase5_gate.py \
        --report fw-audit/$TARGET/report.md \
        --out-dir fw-audit/$TARGET \
        --require-evidence \
        --evidence fw-audit/$TARGET/evidence/E-001.json \
        --artifact-root fw-audit/$TARGET/evidence \
        -- \
        --plan fw-audit/$TARGET/03-audit-plan.md \
        --verified fw-audit/$TARGET/30-findings-verified.md \
        --candidates fw-audit/$TARGET/20-findings-candidates.jsonl \
        --review-list fw-audit/$TARGET/25-review-list.md \
        --tiering fw-audit/$TARGET/02-tiering.json \
        --entrypoints fw-audit/$TARGET/entrypoints.json \
        --taint-graph fw-audit/$TARGET/taint-graph.json \
        --layer1 fw-audit/$TARGET/10-layer1-sinks.json \
        --stages fw-audit/$TARGET/30-stages.json \
        --manifest fw-audit/$TARGET/00-manifest.json \
        --audit-task fw-audit/$TARGET/20-tasks.json \
        --require-structural

Coverage 的 strict 档位默认要求 `--manifest` 与 `--audit-task`。phase5_gate 先冻结报告 SHA256，再跑 strict Lint；lint 通过才跑 Coverage，最后跑 Delivery。退出码 0 全部通过，1 阻断，2 用法错误。

    # 交付包不自动生成：打包前检查干净 staging 目录，打包后再检查归档
    python scripts/delivery_package_check.py \
        --input fw-audit/$TARGET/50-delivery-package \
        --json fw-audit/$TARGET/51-package-check.json

交付包检查会阻断 `50-secrets.local` 及其大小写、Unicode 规范化、路径分隔符和 Windows 尾随字符变体；归档支持 ZIP 与 tar（含 gzip/bzip2/xz），嵌套 ZIP/tar 会递归检查。超限、不支持或成员列表无法完整读取的输入以退出码 2 失败关闭。

### 4. 验证动态环境

    python scripts/sandbox_run.py --check

有运行时退出 0，没有退出 3。没有隔离环境时停止，不回退宿主机。

## 核心能力

| 能力 | 作用 | 入口 |
|---|---|---|
| 黑板 | Fact/Candidate/Intent 事件、快照、哈希链 | [references/blackboard.md](references/blackboard.md) |
| 调度 | 规则生成 Intent、租约、重试、回溯 | [references/scheduler.md](references/scheduler.md) |
| 多 Agent 协同 | 咨询式派单、分片候选合并、覆盖汇总 | [references/multi-agent.md](references/multi-agent.md) |
| 沙箱 | 不可信固件唯一执行入口，fail-closed | [references/dynamic-analysis.md](references/dynamic-analysis.md) |
| 仿真 | QEMU 整机、Qiling 单二进制、能力 L1–L7 | [references/emulation-capability.md](references/emulation-capability.md) |
| 证据 | supports 判据、产物三层验证 | [references/evidence-contracts.md](references/evidence-contracts.md) |
| 覆盖门禁 | G1–G7、四态、扫描完整性 | [references/coverage-gate.md](references/coverage-gate.md) |
| 报告 | Lint、七区块、固定状态词 | [references/report-lint.md](references/report-lint.md) |
| 基准 | 合成/真实分区、P/R/F1、准入 | [references/benchmark.md](references/benchmark.md) |

## 文档导航

人类读者：

| 想做什么 | 读什么 |
|---|---|
| 了解项目与安装 | 本文件 |
| 对齐领域术语与关键决策 | [GLOSSARY.md](GLOSSARY.md)、[docs/adr/](docs/adr/) |
| 看里程碑与边界 | [ROADMAP.md](ROADMAP.md) |
| 看数据格式 | [references/data-contracts.md](references/data-contracts.md) |
| 看方法论 | [references/methodology.md](references/methodology.md) |
| 看真实固件 dry-run 评测 | [docs/audits/2026-12-28-skill-e2e-dryrun.md](docs/audits/2026-12-28-skill-e2e-dryrun.md) |
| 看初始真实基准与 Phase 5 实跑 | [docs/audits/2026-12-29-g14-real-benchmark.md](docs/audits/2026-12-29-g14-real-benchmark.md) |

Agent 执行者：

| 当前任务 | 加载 |
|---|---|
| 全局规则与阶段骨架 | [SKILL.md](SKILL.md) |
| 架构、权威关系与文档分工 | [references/architecture.md](references/architecture.md) |
| 阶段输入/输出 | [references/phase-workflow.md](references/phase-workflow.md) |
| 采集、解包、分层 | [references/firmware-ingestion.md](references/firmware-ingestion.md) |
| 静态审计 | [references/static-analysis.md](references/static-analysis.md) |
| 动态验证 | [references/dynamic-analysis.md](references/dynamic-analysis.md) |
| 覆盖与门禁 | [references/coverage-gate.md](references/coverage-gate.md) |
| 黑板/调度 | [references/blackboard.md](references/blackboard.md)、[references/scheduler.md](references/scheduler.md) |
| 多 Agent 协同 | [references/multi-agent.md](references/multi-agent.md) |
| 证据/报告 | [references/evidence-contracts.md](references/evidence-contracts.md)、[references/report-lint.md](references/report-lint.md) |
| 基准 | [references/benchmark.md](references/benchmark.md) |
| 排错 | [references/troubleshooting.md](references/troubleshooting.md) |

只加载当前任务需要的文档；范围变化再补载。不默认读全部 references。

## 仓库布局

    SKILL.md              Agent 入口：全局规则、阶段骨架、任务路由
    README.md             人类入口：定位、安装、快速开始、导航
    GLOSSARY.md           领域术语、边界与权威来源
    ROADMAP.md            里程碑、当前能力、未验证边界
    docs/audits/          真实固件评测、缺口审计与整改记录
    docs/adr/             关键架构决策记录
    references/           按任务加载的专业文档
    scripts/              可执行工具（Python 标准库为主）
    assets/               规则库、模板、基准清单、真实运行记录
    .github/workflows/    CI

脚本与行数的完整列表见 [references/development-guide.md](references/development-guide.md)。

## 已知限制

- 初始真实基准 v0.1.0 只有 3 个 curated rootfs 片段、3 个 reviewed 标签和固定正则基线；不得外推为商业设备厂商总体检出率。
- 仿真 L1–L4 有真实记录；L3/L4 目前只覆盖 Malta 通用内核下的真实 nginx 服务，
  不等于任意服务或厂商原机可接管，L5–L7 仍未验证。
- Qiling 对 musl 动态加载器、多线程、信号支持有限，失败要分类记录。
- Scheduler 支持多 worker 并发处理不同 Intent；同一 Intent 同时只有一个租约持有者。没有跨机队列、抢占式调度或分布式锁。
- fsync 故障注入是模拟，不是真实断电测试。
- Windows 原生只保证 Python 脚本；固件工具链建议 Docker/WSL/Linux。

边界与证据见 [ROADMAP.md](ROADMAP.md) 与 [references/emulation-capability.md](references/emulation-capability.md)。

## 设计来源

方法论参考公开的 IoT 固件漏洞研究、CWE 分类与真实设备审计经验；工具接口参考 binwalk-ng、unblob、QEMU、Qiling、AFL++ 等开源项目。所有结论必须由本仓库的证据链支撑，不依赖任何单一工具的输出。

## 许可

MIT。见 LICENSE。
