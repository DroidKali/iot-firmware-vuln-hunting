# 基准与评测

基准回答「这套方法在已知样本上表现如何」。合成样本用于回归，真实样本用于对外指标；两者不能混算。

## 1. 数据分区

| 分区 | 用途 | 能否进真实指标 |
|---|---|---|
| synthetic-dev | 合成开发/回归 | 否 |
| synthetic-holdout | 合成留出 | 否 |
| real-staging | 真实候选，未准入 | 否 |
| real-dev | 已准入真实开发集 | 是 |
| real-holdout | 已准入真实留出集 | 是 |
| real-negative | 已准入真实负样本 | 是（FPR） |

合成候选不能写入真实分区。[bench_firmware_ingest.py](../scripts/bench_firmware_ingest.py) 会拒绝：合成来源（candidate_type=synthetic, dataset_kind=synthetic）不得写入 real-dev/real-holdout/real-negative。

## 2. 评测指标

- TP/FN 以 reviewed 标签计；FP 以 finding 计；TN/FPR 以负样本计。
- micro 池化；macro 按 category、arch、split。
- 报告 precision、recall、F1、FPR，并分 synthetic/real 两族。
- needs_review/unknown 进 not_evaluable，不计入权威指标；非 strict 时另算 provisional（authoritative=false）。
- 只有 --split all 且数据集 READY 时 authoritative 才为 true。

## 3. 匹配规则

定位：同 sample/file，行差 ≤3。
类型：category 相同或可归一；CWE 相同或存在父子关系。
证据：symbol 相同，或 label.symbol 出现在 finding 的 pattern/evidence/text 中。

matched = 类型通过 且（定位通过 或 证据通过）。候选按确定性顺序匹配，一条 label 最多一个 TP，一条 finding 最多一个 TP。

缺 CWE/category 不直接判错，但记 missing；类型冲突（例如 SQL 注入 finding 匹配命令注入 label）拒绝。

## 4. 真实样本准入 A–F

| 门 | 检查 |
|---|---|
| A | 厂商、型号、硬件、版本、文件系统、架构、端序 |
| B | 来源 URL、获取日期、授权、分发许可 |
| C | 固件 SHA256、大小、原始文件 |
| D | 解包方法、rootfs、key_files，且与 files 对账 |
| E | 标签依据、标注人、独立复核人、复核日期 |
| F | 负样本证据、分区、Holdout 隔离 |

每样本目录：firmware/、extracted/、inventory/、evidence/、labels/、sample.json、provenance.json、admission.json。

标签状态：candidate、needs_review、reviewed、rejected、unknown。只有 reviewed 计入权威指标；reviewer 不能等于 labeler；reviewed_at 只接受 YYYY-MM-DD。

CVE、PoC、危险函数、端口响应、LLM 推断都不能单独作为 Ground Truth，必须有代码/运行证据与人工复核。

## 5. 七步工具链

| 步骤 | 工具 | 作用 |
|---|---|---|
| 1 来源扫描 | [adapter_iotvulbench.py](../scripts/adapter_iotvulbench.py) / [adapter_iot_vulhub.py](../scripts/adapter_iot_vulhub.py) | 只读盘点候选，输出 bench-source-candidates/1.0 |
| 2 采集 | [bench_firmware_ingest.py](../scripts/bench_firmware_ingest.py) | 复制材料、算哈希、映射路径、写 sample.json |
| 3 标签 | [bench_label_review.py](../scripts/bench_label_review.py) | propose → needs_review → 独立 review → reviewed |
| 4 准入 | [bench_admission.py](../scripts/bench_admission.py) | A–F 门禁，admission.json |
| 5 组装 | [bench_real_manifest.py](../scripts/bench_real_manifest.py) | 生成 bench-manifest/1.0，调用 bench_eval 校验 |
| 6 Holdout | [bench_split_guard.py](../scripts/bench_split_guard.py) | 检查泄漏，输出 split-audit/1.0 |
| 7 评测 | [bench_eval.py](../scripts/bench_eval.py) | 指标、报告、基线、readiness |

约束：不下载、不解包、不执行固件；输出 manifest 必须与 samples/ 同父级；--allow-incomplete 只能调试，不能交付。

## 6. 评测命令

```bash
python scripts/bench_eval.py validate --manifest assets/bench/manifest.json

python scripts/bench_eval.py evaluate \
    --manifest assets/bench/real/manifest.json \
    --findings assets/bench/real/findings/layer1-20261229.json \
    --split all --out build/bench-real --require-real-ready --strict
```

两档门禁：--require-real 检查基本真实字段；--require-real-ready 强制完整 r03/1.0 契约（分区、厂商/架构覆盖、负样本、Holdout、reviewed 标签）。

退出码：0 正常；1 数据集校验失败；2 参数错误；3 质量回归。

## 7. 基线与回归

基线记录 recall、FPR、F1 与完整参数。回归阈值默认：recall 下降 ≤0.05、FPR 上升 ≤0.02；超过退出 3。报告基线段写 regression: true/false。

## 8. 当前边界

- [assets/bench/manifest.json](../assets/bench/manifest.json) 是合成集（11 样本，synthetic-dev）。
- [assets/bench/real/manifest.json](../assets/bench/real/manifest.json) 已建立 v0.1.0 初始真实基准（3 个 curated rootfs 片段，R03 READY；`arm`/`x86_64`；2 个漏洞样本 + 1 个目标性 hard-negative）。
- 初始真实基线在固定正则 findings 上为 Precision 0.076923、Recall 0.333333、FPR 1.000000；它只说明当前 `sink_scan` 基线，不代表完整 skill 或所有设备。
- 真实样本不是商业设备厂商样本全集，复核依据是上游公告/修复提交和独立源码分析，不是新招募双人人工复核；详细边界见 [`docs/audits/2026-12-29-g14-real-benchmark.md`](../docs/audits/2026-12-29-g14-real-benchmark.md)。
- 合成集只能证明流水线不回归，不能证明真实效果。

## 相关文档

- 真实基准契约：[benchmark-real.md](benchmark-real.md)。
- 中间产物：[data-contracts.md](data-contracts.md) §22。
- 采集与准入：[firmware-ingestion.md](firmware-ingestion.md)、[phase-workflow.md](phase-workflow.md)。
