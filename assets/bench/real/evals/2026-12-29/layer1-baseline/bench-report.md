# IoT 固件漏洞检测基准报告（真实固件）

生成时间：2026-12-29T01:30:02+00:00

> **边界声明**：本报告的样本登记、来源、授权和标签依据来自 manifest，属于自报元数据，不等同于第三方鉴证或独立复现。指标只覆盖已登记样本，不能外推到未登记的厂商、型号或固件版本。

## 数据集简介

- 名称：iot-firmware-launchpad-real
- 版本：0.1.0
- 类型：real（真实固件基准）
- 创建日期：2026-12-29
- 许可证：Mixed upstream licenses (MIT; GPL-2.0-only; Apache-2.0) with per-sample notices
- 真实固件：OWASP IoTGoat Raspberry Pi 2@v1.0 (OpenWrt 18.06.2 r7676-cddd7b4c77); OpenWrt x86/64 generic rootfs@18.06.2 r7676-cddd7b4c77; OpenWrt x86/64 generic rootfs@18.06.5 r7897-9d401013fc
- 样本数：3
- 划分：dev 0 个，holdout 0 个
- 四分区：synthetic-dev=0，real-dev=1，real-holdout=1，real-negative=1
- 合成/真实样本：合成 0 个，真实 3 个
- 架构分布：mips=0，arm=1，x86_64=2，none=0
- 文件系统分布：squashfs=3
- 厂商/来源分布：OWASP IoTGoat=1，OpenWrt=2
- 样本类型：vuln=2，safe=0，hard-negative=1
- 标签：总数 3，reviewed 3，不可评估 0
- 标签复核状态：reviewed=3，needs_review=0，unknown=0，other=0
- 类别覆盖：command-injection=1，web=2
- 复核流程：custodian=iot-firmware-vuln-hunting maintainers，review_process=Each reviewed label is tied to exact source bytes and an independent upstream authority: an official OpenWrt advisory/fix commit or an independent published IoTGoat analysis. reviewer != labeler. This initial curation is upstream-evidence review, not a newly recruited two-person human review.，reviewed_at=2026-12-29
- manifest SHA-256：8513873dcd797f4d536c8858f8eccd0f02724a3dfdd8fb1da0534fb11efc5b02
- manifest 规则/工具版本：1.2 / 1.0

## 评测范围与参数

- 划分：all
- 严格模式：是
- 范围内样本 3 个，reviewed 标签 3 个，不可评估标签 0 个，负样本 1 个
- 范围内标签复核状态：reviewed=3，needs_review=0，unknown=0，other=0（非 reviewed 不进入 P/R/FPR 分母）
- findings：输入 13 条，manifest 内 13 条，范围内 13 条，因 split 排除 0 条
- findings 去重 0 条，out_of_scope 0 条

## 混淆矩阵与主指标

| 指标 | 数值 |
| --- | ---: |
| TP | 1 |
| FP | 12 |
| FN | 2 |
| TN（负样本） | 0 |
| Precision | 0.0769 |
| Recall | 0.3333 |
| F1 | 0.1250 |
| FPR（样本级） | 1.0000 |
| 漏报率 | 0.6667 |
| 被标记负样本 | 1 / 1 |

主指标仅使用 reviewed 标签。Precision = TP/(TP+FP)，Recall = TP/(TP+FN)，F1 = 2PR/(P+R)，FPR = 至少一个 FP 的负样本数 / 负样本总数，漏报率 = FN/(TP+FN)。FP 以 finding 为单位，FN 以 reviewed 标签为单位，TN 为未误报负样本数；同一 finding 最多贡献一个 TP，同一标签只计一次 TP。

## 真实固件基准就绪性（R-03）

- 就绪状态：READY
- 数据集类型：real
- 真实固件登记：OWASP IoTGoat Raspberry Pi 2@v1.0 (OpenWrt 18.06.2 r7676-cddd7b4c77); OpenWrt x86/64 generic rootfs@18.06.2 r7676-cddd7b4c77; OpenWrt x86/64 generic rootfs@18.06.5 r7897-9d401013fc
- 真实样本数：3
- 分区样本数：synthetic-dev=0，real-dev=1，real-holdout=1，real-negative=1
- 阻断错误码：无
- 真实指标权威性：可引用（真实基准契约就绪且评测范围为 all，真实指标可对外引用）

只有 readiness.status=READY 且 --split all 时，真实指标才标记 authoritative；REAL_DATASET_MISSING 表示没有真实固件数据，不得宣称真实厂商固件漏洞检出率。

## 合成集与真实集分开报告

| 指标族 | 样本数 | TP | FP | FN | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| synthetic | 0 | 0 | 0 | 0 | - | - | - | - |
| real | 3 | 1 | 12 | 2 | 0.0769 | 0.3333 | 0.1250 | 1.0000 |

synthetic_metrics 只覆盖 synthetic-dev 分区，real_metrics 只覆盖 real-* 分区；两族不得合并宣称。
unknown/needs_review 标签不计入任何一族的 P/R/FPR 分母，不强行计入。

### 按类别

| 分组 | TP | FP | FN | Precision | Recall | F1 | FPR | 负样本 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| command-injection | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1 |
| attack-surface | 0 | 2 | 0 | 0.0000 | N/A | N/A | 1.0000 | 1 |
| auth | 0 | 1 | 0 | 0.0000 | N/A | N/A | 0.0000 | 1 |
| info | 0 | 5 | 0 | 0.0000 | N/A | N/A | 1.0000 | 1 |
| web | 0 | 4 | 2 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1 |

### 按架构

| 分组 | TP | FP | FN | Precision | Recall | F1 | FPR | 负样本 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| arm | 1 | 2 | 0 | 0.3333 | 1.0000 | 0.5000 | N/A | 0 |
| x86_64 | 0 | 10 | 2 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1 |

### 按文件系统

| 分组 | TP | FP | FN | Precision | Recall | F1 | FPR | 负样本 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| squashfs | 1 | 12 | 2 | 0.0769 | 0.3333 | 0.1250 | 1.0000 | 1 |

### 按厂商/来源

| 分组 | TP | FP | FN | Precision | Recall | F1 | FPR | 负样本 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| OWASP IoTGoat | 1 | 2 | 0 | 0.3333 | 1.0000 | 0.5000 | N/A | 0 |
| OpenWrt | 0 | 10 | 2 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1 |

### 按划分

| 分组 | TP | FP | FN | Precision | Recall | F1 | FPR | 负样本 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| real-dev | 1 | 2 | 0 | 0.3333 | 1.0000 | 0.5000 | N/A | 0 |
| real-holdout | 0 | 5 | 2 | 0.0000 | 0.0000 | 0.0000 | N/A | 0 |
| real-negative | 0 | 5 | 0 | 0.0000 | N/A | N/A | 1.0000 | 1 |

### 按分区

| 分组 | TP | FP | FN | Precision | Recall | F1 | FPR | 负样本 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| real-dev | 1 | 2 | 0 | 0.3333 | 1.0000 | 0.5000 | N/A | 0 |
| real-holdout | 0 | 5 | 2 | 0.0000 | 0.0000 | 0.0000 | N/A | 0 |
| real-negative | 0 | 5 | 0 | 0.0000 | N/A | N/A | 1.0000 | 1 |

### 聚合

| 聚合 | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: |
| Micro | 0.0769 | 0.3333 | 0.1250 | 1.0000 |
| Macro | 0.5000 | 0.5000 | 0.5000 | 0.6000 |

Micro 为所有 reviewed 标签/负样本合并计算；Macro 为按类别分组的未加权平均，无 TP/FP 的类别其 precision/F1 未定义、按 0 计入。类别行的 FPR 分母为全部负样本，FP 按 finding.category 归组；架构和划分行的 FPR 按对应样本归组。

## 匹配策略与未匹配原因

| 阶段 | 规则 |
| --- | --- |
| 定位 | 同一文件，行号相差不超过 3 |
| 类型 | 规范化类别相等；CWE 相等或已登记父子关系 |
| 证据 | 符号名相等，或标签符号出现在 finding 证据文本中 |
| 接受 | 类型通过，且定位或证据至少一项通过 |
| 一对多 | 按定位/符号/行差/索引确定性排序，一 finding 最多一个 TP |
| 缺失值 | CWE 或类别缺失时按剩余维度匹配，并标记 missing，不视为已验证等价 |

CWE 采用等价或父子关系兼容；未登记的 CWE 只按相等匹配。CWE 或类别缺失时只按剩余维度匹配，并在决策中标记 missing，不视为已验证等价。
同文件候选对 2 个：接受 1，类型拒绝 0，定位/证据不足 1。

### 决策样例（前 10 对）

- 标签 L-IOTGOAT-001 ↔ finding 0：定位 通过，类型 通过，证据 通过；匹配通过：定位+证据；类型通过
- 标签 L-OPENWRT-002 ↔ finding 3：定位 不通过，类型 通过，证据 不通过；定位与符号证据均不匹配（行差 75，符号 'ifc.is_alias'）

未匹配原因按标签写入 false_negatives.reason；命中但被其他标签占用的 finding 写入 duplicate_reviewed_matches，不计为 FP。

## 敏感性分析

--strict 已启用，未计算包含未复核标签的 provisional 指标。

## 误报与漏报样例（各前 10 条）

### 误报（FP）

- extracted/rootfs/etc/rc.local:5，样本 IOTGOAT-RPI2-1806（vuln），类别 auth，规则 P1-S-020；原因：漏洞样本中未命中任何标签
- extracted/rootfs/etc/openwrt_release:1，样本 IOTGOAT-RPI2-1806（vuln），类别 info，规则 P3-G-040；原因：漏洞样本中未命中任何标签
- extracted/rootfs/usr/lib/lua/luci/view/admin_network/iface_overview_status.htm:11，样本 OPENWRT-18062-X86-64（vuln），类别 web，规则 P0-J-001；原因：漏洞样本中未命中任何标签
- extracted/rootfs/usr/lib/lua/luci/view/admin_network/wifi_join.htm:91，样本 OPENWRT-18062-X86-64（vuln），类别 web，规则 P0-J-001；原因：漏洞样本中未命中任何标签
- extracted/rootfs/etc/openwrt_release:1，样本 OPENWRT-18062-X86-64（vuln），类别 info，规则 P3-G-040；原因：漏洞样本中未命中任何标签
- extracted/rootfs/etc/os-release:1，样本 OPENWRT-18062-X86-64（vuln），类别 info，规则 P3-G-040；原因：漏洞样本中未命中任何标签
- extracted/rootfs/etc/os-release:7，样本 OPENWRT-18062-X86-64（vuln），类别 attack-surface，规则 P3-G-042；原因：漏洞样本中未命中任何标签
- extracted/rootfs/usr/lib/lua/luci/view/admin_network/iface_overview_status.htm:11，样本 OPENWRT-18065-X86-64-HN（hard-negative），类别 web，规则 P0-J-001；原因：负样本中未命中任何标签
- extracted/rootfs/usr/lib/lua/luci/view/admin_network/wifi_join.htm:91，样本 OPENWRT-18065-X86-64-HN（hard-negative），类别 web，规则 P0-J-001；原因：负样本中未命中任何标签
- extracted/rootfs/etc/openwrt_release:1，样本 OPENWRT-18065-X86-64-HN（hard-negative），类别 info，规则 P3-G-040；原因：负样本中未命中任何标签

### 漏报（FN）

- extracted/rootfs/usr/lib/lua/luci/model/cbi/admin_network/wifi_add.lua:19，标签 L-OPENWRT-001（web，review=reviewed），符号 http.formvalue；原因：同一文件没有 finding 候选
- extracted/rootfs/usr/lib/lua/luci/view/admin_network/iface_overview_status.htm:86，标签 L-OPENWRT-002（web，review=reviewed），符号 ifc.is_alias；原因：1 条候选类型通过，但定位（行差>3）与符号/文本证据均不足

## 无法评估的标签

无。

## 基线比较

未提供 --baseline，regression = null，退出码 0。

## 复现信息

- manifest SHA-256：8513873dcd797f4d536c8858f8eccd0f02724a3dfdd8fb1da0534fb11efc5b02
- findings SHA-256：308a8ec5ecb979e0e13e9eb71d5cc596079d09bc7988ed5d0a17c6c819e35d6c
- 评测脚本 SHA-256：058d3c3b54dd68bdc6adc2f6412b09a2d8e95b91cc2731989bea7feeca256e08
- git commit：8f99f5b42f8457a0f43de154398a045e696cf48d
- Python：CPython 3.12.3（Linux-6.8.0-163-generic-x86_64-with-glibc2.39）
- manifest 规则/工具版本：1.2 / 1.0
- findings 工具/版本/规则：sink_scan.py / 1.3 / 1.3
- 生成时间（UTC）：2026-12-29T01:30:02+00:00

运行参数：

~~~text
python scripts/bench_eval.py evaluate --manifest assets/bench/real/manifest.json --findings assets/bench/real/findings/layer1-20261229.json --split all --require-real-ready --strict --out assets/bench/real/evals/2026-12-29/layer1-baseline --quiet
~~~

---

真实基准状态：READY；REAL_DATASET_MISSING 时不得宣称真实厂商固件漏洞检出率。

本报告由 bench_eval.py 1.0.0 生成。合成集不是真实固件评测；接入真实固件后必须重新标注、重新计算指标并单独报告。
