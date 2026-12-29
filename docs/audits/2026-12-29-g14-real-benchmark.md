# 2026-12-29 真实固件基准与 Phase 5 实跑

- 对应缺口：G-14（issue #7）
- 结论：R03 真实基准 v0.1.0 已达到 `READY`；初始 3 个样本均通过 A–F 准入，3 个标签为
  `reviewed`，Holdout 隔离审计无告警。现有 `sink_scan` 基线在这批样本上产生
  Precision 0.0769、Recall 0.3333、FPR 1.0000，成本为 0.22 秒静态扫描、峰值 RSS 16 MiB。
- Phase 5 在现有真实阶段性报告上复现为 strict Lint 通过、Coverage/Delivery `BLOCKED`；
  阻断来自真实覆盖缺口，而不是工具崩溃或伪造通过。

## 1. 初始真实基准 v0.1.0

数据集清单：[`assets/bench/real/manifest.json`](../../assets/bench/real/manifest.json)。
清单声明 `dataset.real_contract = "r03/1.0"`，包含 3 个公开可引用样本：

| 样本 | 来源与原始包 | 架构 / 项目 | 分区 / 类型 | 用途 |
|---|---|---|---|---|
| `IOTGOAT-RPI2-1806` | [OWASP IoTGoat v1.0](https://github.com/OWASP/IoTGoat/releases/tag/v1.0)；原始包 SHA-256 `4d8d4b3e...`，33,306,530 B | `arm` / OWASP IoTGoat | `real-dev` / `vuln` | `iotgoat.lua:14` 的 CWE-78 命令注入 |
| `OPENWRT-18062-X86-64` | [OpenWrt 18.06.2](https://downloads.openwrt.org/releases/18.06.2/targets/x86/64/)；原始包 SHA-256 `3383e041...`，2,488,015 B | `x86_64` / OpenWrt | `real-holdout` / `vuln` | CVE-2019-25015 的两个 CWE-79 位置 |
| `OPENWRT-18065-X86-64-HN` | [OpenWrt 18.06.5](https://downloads.openwrt.org/releases/18.06.5/targets/x86/64/)；原始包 SHA-256 `d0be126f...`，2,488,130 B | `x86_64` / OpenWrt | `real-negative` / `hard-negative` | 同一 CVE 的上游修复版本 |

这 3 个样本是**真实提取 rootfs 的 regular-file 片段**，不是整机镜像。原始包哈希、大小和
下载 URL 均已登记，但原始包不提交；片段保留被审计的真实文件字节及其原始路径。
IoTGoat 是故意易受攻击的训练固件，OpenWrt 是开源固件项目；这里的 `vendor` 字段表示上游
项目/发行方，不能解释为商业设备厂商覆盖。IoTGoat x86 镜像是 32 位 x86，不在 R03 的
`mips/arm/x86_64` 枚举中，因此未被冒充为 `x86_64` 样本。

### 标签复核

- `L-IOTGOAT-001`：`rootfs/usr/lib/lua/luci/controller/iotgoat/iotgoat.lua:14`，
  `http.formvalue("cmd")` 直达 `io.popen()`，CWE-78。复核依据为 MrWQ 的独立
  IoTGoat 源码分析（2022-07-20，commit `1d169905...`）。
- `L-OPENWRT-001/002`：OpenWrt 18.06.2 的 `wifi_add.lua:19` 与
  `iface_overview_status.htm:86`，CWE-79。复核依据为
  [OpenWrt advisory 2019-11-05-1](https://openwrt.org/advisory/2019-11-05-1)
  与修复提交
  [`bc17ef67`](https://github.com/openwrt/luci/commit/bc17ef673f734ea8e7e696ba5735588da9111dcd)；
  18.06.5 中可见对应的 `util.pcdata()` 与数组包裹修复。
- 负样本只声称对 CVE-2019-25015 是目标性 `hard-negative`，不声称整机无漏洞。

本次 `reviewer != labeler` 成立，但复核权威来自已经公开的上游安全公告/修复提交和独立
研究文章，**不是在本轮新招募的两名人工复核者**。这种边界已写入
[`assets/bench/real/curation.json`](../../assets/bench/real/curation.json)，不得把本批
复核表述为双人人工标注认证。

### 准入与分区结果

每个样本的 `admission.json` 均为 `admitted`，A–F 六门全部 `pass`；标签复核文件通过
`bench_label_review.py validate`。`bench_eval.py validate --require-real-ready` 结果为：

- `readiness.status = READY`，空 `issues` / `blocking_codes`；
- 架构覆盖 `arm`、`x86_64`；
- 真实漏洞样本 2 个，真实负样本 1 个；
- `real-dev`、`real-holdout`、`real-negative` 各 1 个；
- Holdout 有 2 个 `reviewed` 标签；
- [`split-audit.json`](../../assets/bench/real/split-audit.json) 为 `pass`，0 fail / 0 warn。

## 2. 可复现 Precision / Recall / 成本

基线 findings 来自未启用结构引擎的现有 `sink_scan.py` 正则初筛，不读取标签来选择结果。
扫描命令按每个样本执行：

```bash
python3 scripts/sink_scan.py assets/bench/real/samples/<sample-id>/extracted/rootfs \
  --rules assets/sink-rules.json --json <scan.json> --pretty
```

扫描结果只把 `file` 规范化为 `samples/<sample-id>/extracted/rootfs/...`，未增删 finding。
可复现输入为
[`assets/bench/real/findings/layer1-20261229.json`](../../assets/bench/real/findings/layer1-20261229.json)，
评测命令为：

```bash
python3 scripts/bench_eval.py evaluate \
  --manifest assets/bench/real/manifest.json \
  --findings assets/bench/real/findings/layer1-20261229.json \
  --split all --require-real-ready --strict \
  --out assets/bench/real/evals/2026-12-29/layer1-baseline
```

评测与校验 JSON 在工作目录内使用相对路径，不嵌入本机绝对路径。

结果见
[`bench-result.json`](../../assets/bench/real/evals/2026-12-29/layer1-baseline/bench-result.json)
与 [`bench-report.md`](../../assets/bench/real/evals/2026-12-29/layer1-baseline/bench-report.md)：

| 指标 | 值 |
|---|---:|
| reviewed 标签 | 3 |
| findings | 13 |
| TP / FP / FN / TN | 1 / 12 / 2 / 0 |
| Precision | 0.076923 |
| Recall | 0.333333 |
| F1 | 0.125000 |
| FPR | 1.000000 |
| FNR | 0.666667 |

成本记录见 [`cost.json`](../../assets/bench/real/evals/2026-12-29/layer1-baseline/cost.json)：

- 3 次扫描合计 0.22 秒、峰值 RSS 16,384 KiB；
- 扫描 13 个 rootfs 文件、35,966 bytes；
- 无外部网络调用，无付费 API 成本；
- 该成本只代表 curate 后的真实片段和当前正则扫描器，**不代表整镜像扫描成本**。

这个低分是有意保留的真实基线：当前规则抓住了 IoTGoat 的 `io.popen`，但没有命中
OpenWrt 的两个已复核 XSS 位置，并对负样本产生 finding。样本量、文档中标注的
curated-fragment 边界、未启用结构引擎和上游证据复核限制均决定了它只能用于回归起点，
不能外推为整套 skill 或所有 IoT 固件的检测率。

## 3. 准入过程中修复的两个门禁问题

1. [`bench_firmware_ingest.py`](../../scripts/bench_firmware_ingest.py)：原始固件仅登记在
   `metadata.original`、仓库只保存 rootfs 片段时，旧逻辑把不存在的
   `firmware/<name>` 写成 `sample.path` 锚点，导致 A 门禁必然失败。现在保留原始包哈希，
   并选择第一个实际复制的材料文件作为锚点。
2. [`bench_eval.py`](../../scripts/bench_eval.py)：`--require-real` 旧逻辑要求 `vuln`、
   `safe`、`hard-negative` 三种 kind 同时存在，与 R03“至少一个 `safe` 或
   `hard-negative`”不一致。现在只要求存在至少一个 vuln 和至少一个负样本，避免同一
   manifest 在 readiness 与正式门禁之间得到相反结论。

两项均有回归断言；`bench_ingest_selftest.py` 通过 156 项（Windows junction 用例在
POSIX 跳过 1 项）。

## 4. 真实审计报告上的 Phase 5 实跑

输入为本地已有真实阶段性报告，报告哈希
`cced6287174a48453c7b2f916a8c47104eeb11dd97fec9e1ce26a5ed6560a238`、36,481 bytes。
为保护私有资料，只提交脱敏片段与门禁记录：

- [报告脱敏片段](evidence/g14-phase5/report-excerpt.md)
- [Report Lint 记录](evidence/g14-phase5/40-report-lint.sanitized.json)
- [Coverage gate-config](evidence/g14-phase5/40-coverage.gate-config.sanitized.json)
- [Delivery record](evidence/g14-phase5/41-delivery.sanitized.json)

使用当前仓库 `phase5_gate.py` 的 strict 入口，并把真实工作区的 plan、verified、
candidates、review-list、tiering、layer1、stages、manifest 作为 Coverage 输入。结果：

- `phase5_gate.py` 退出码 1，状态 `BLOCKED`；
- Report Lint strict 通过：0 error / 0 warning；
- Coverage 汇总：8 pass、8 fail、2 skipped（18 checks）；
- 主要阻断包括：Layer 1 有 5 个 line-limit 截断缺口；结构引擎为 partial；T1 覆盖率为
  0.57%（6/1053）、T2 为 0.0%（0/5197）；有 12,931 个未审文件；审阅清单与结论缺口；
  19 个服务型大二进制缺入口记录；未提供 `--audit-task`；
- Delivery 状态为 `BLOCKED`，并把同样的 Coverage 原因写入阻断记录；这不是伪造 PASS。

该实跑证明 Phase 5 strict 入口能消费真实报告并在真实报告哈希上保留可审计的阻断现场；
它没有把不完整审计包装成最终交付。

## 5. 边界与后续工作

- 当前基准是 3 个 curated rootfs 片段；需要更多独立设备 family、完整 rootfs/原始包和
  更丰富的正负标签后才适合对外性能声明。
- 当前基线只跑 `sink_scan` 正则层，结构引擎未启用；后续应以固定 Skill commit 重跑并
  记录不同分析配置的成本/召回轨迹。
- `reviewer != labeler` 与上游公告/修复证据可追溯，但尚非新双人人工复核；若要提升
  benchmark 的权威等级，应补独立人工复核记录。
- Phase 5 真实报告的最终交付仍需补齐审计任务契约、T1/T2 覆盖、入口枚举、Layer 1 截断
  缺口和结构引擎确认。

**边界声明**：上述 Precision / Recall / FPR 是本仓库公开初始样本上的 `sink_scan` 基线
指标，不是商业化厂商固件的总体检测率，也不能替代完整审计交付。
