# 真实固件基准契约（R-03）

本文件描述真实厂商固件基准的登记契约、分区规则、就绪检查、报告口径与采集流程。

## 当前状态：初始真实基准已建立（v0.1.0，R03 READY）

- [`assets/bench/real/manifest.json`](../assets/bench/real/manifest.json) 声明 `dataset.kind = "real"` 与 `dataset.real_contract = "r03/1.0"`，含 3 个已准入的真实 rootfs regular-file 片段、`arm` / `x86_64` 两种架构、3 个 `reviewed` 标签和 1 个目标性 `hard-negative`；
- `bench_eval.py validate --require-real-ready` 当前返回 `readiness.status = READY`，Holdout 隔离审计为 `pass`；
- 这批样本包括故意易受攻击的 OWASP IoTGoat 训练固件和 OpenWrt 官方开源固件，不是商业设备厂商样本的完整覆盖；指标只代表这批 curated 片段上的固定扫描基线；
- 合成清单 [`assets/bench/manifest.json`](../assets/bench/manifest.json) 仍为 `synthetic` / `real_firmware: "pending"`，因此合成报告仍必须输出 `REAL_DATASET_MISSING`，不能把合成结果替代真实结果；
- 初始基准的完整记录与边界见 [`docs/audits/2026-12-29-g14-real-benchmark.md`](../docs/audits/2026-12-29-g14-real-benchmark.md)。
- 清单模板：[`assets/bench/real-manifest-template.json`](../assets/bench/real-manifest-template.json)（`template=true`，不含任何真实或伪造样本）；真实样本目录约定见 [`assets/bench/real/README.md`](../assets/bench/real/README.md)。

## 工具链（2026-11-23 落地，2026-12-29 完成首次真实运行）

真实基准不是一份 manifest，而是一条可审计流水线；初始 v0.1.0 已用真实来源材料跑通。

| 阶段 | 工具 | 输入 → 输出 | 当前状态 |
| --- | --- | --- | --- |
| 来源扫描 | [`scripts/adapter_iotvulbench.py`](../scripts/adapter_iotvulbench.py)、[`scripts/adapter_iot_vulhub.py`](../scripts/adapter_iot_vulhub.py)、[`scripts/adapter_iotpwnbench.py`](../scripts/adapter_iotpwnbench.py)、[`scripts/bench_source_common.py`](../scripts/bench_source_common.py) | 本地来源仓库 → `bench-source-candidates/1.0`；IoTPwnBench 强制 `dataset.kind=synthetic` | Verified（18 项独立测试，离线；真实来源仓库未纳入） |
| 采集登记 | [`scripts/bench_firmware_ingest.py`](../scripts/bench_firmware_ingest.py) | 候选 + 本地材料 + 元数据 → staging 样本目录；合成候选写 `real-*` 分区直接拒绝 | Verified（156 项独立断言；POSIX 跳过 junction 用例 1 项；已生成 3 个真实片段样本） |
| 标签复核 | [`scripts/bench_label_review.py`](../scripts/bench_label_review.py) | `candidate` → `needs_review` → `reviewed`/`rejected` | Verified（49 项独立测试，含 reviewer 独立性） |
| 准入 A–F | [`scripts/bench_admission.py`](../scripts/bench_admission.py) | staging 样本 → `bench-admission/1.0` | Verified（六门与阻断码有独立测试；3 个真实样本 A–F 全 pass） |
| 清单组装 | [`scripts/bench_real_manifest.py`](../scripts/bench_real_manifest.py) | `samples/<id>/` → `bench-manifest/1.0` | Verified（8 项独立测试 + 24 条端到端断言；真实 manifest 含 3 个准入样本） |
| Holdout 隔离 | [`scripts/bench_split_guard.py`](../scripts/bench_split_guard.py) | manifest → `split-audit/1.0` | Verified（真实 manifest 的 `real-dev` / `real-holdout` / `real-negative` 审计为 pass） |
| 正式评测 | [`scripts/bench_eval.py`](../scripts/bench_eval.py) | manifest + findings → 指标/回归 | Verified（初始真实基线的固定 `sink_scan` 输入得到 P/R/FPR；不代表完整 skill 能力） |

端到端临时夹具的断言顺序：`ingest --copy-materials` → `label propose/review/validate` → `admission evaluate` → `bench_real_manifest build` → `split_guard audit` → `bench_eval validate --require-real-ready`。测试文件是 [`scripts/bench_real_pipeline_selftest.py`](../scripts/bench_real_pipeline_selftest.py)，当前 25 条断言全通过；它使用临时目录和合成材料，不代表真实固件检出率。

工具链的硬约束：

- 来源适配器只读本地仓库，不联网、不执行仓库内 PoC/EXP；路径遍历、绝对路径、symlink/junction 逃逸都拒绝。
- [`adapter_iotpwnbench.py`](../scripts/adapter_iotpwnbench.py) 只处理合成集：输出顶层 `dataset.kind=synthetic`、`real_metrics_eligible=false`，每个候选带 `candidate_type=synthetic`；[`bench_firmware_ingest.py`](../scripts/bench_firmware_ingest.py) 拒绝把合成候选写入 `real-dev` / `real-holdout` / `real-negative`，防止合成样本污染真实指标。
- ingest 只复制已有材料并计算 SHA256；不调用 binwalk-ng/unsquashfs，不执行固件。`unpack.result` 必须由人工登记为 `success`，否则准入失败。
- admission 未通过时样本停在 `staging` 或 `blocked`；组装器只接受 `admitted`，不会把 staging 混进正式 manifest。
- manifest 输出必须与 `samples/` 同父级：`--samples-dir assets/bench/real/samples --out assets/bench/real/manifest.json`。放到 `samples/` 内部会被拒绝。
- 组装器默认要求 readiness 为 READY；未 READY 时 `--allow-incomplete` 只写 staging 清单，不能用于正式评测。
- 真实样本必须保留授权、许可证、使用限制、原始包 SHA256 与独立复核；缺一项即阻断。

当前边界：初始样本是 curated regular-file rootfs 片段，不是完整设备镜像；`reviewer` 来自上游公告/修复提交和独立研究文章，不是新招募的双人人工复核；真实指标只有 3 个 reviewed 标签、13 个正则 findings，不能外推为厂商总体检出率。完整限制见 G-14 审计记录。

## 两档真实基准门禁

| 门禁 | 触发方式 | 语义 |
| --- | --- | --- |
| 最小登记门禁 | `--require-real` | 保持历史行为：要求 `dataset.kind=real`、`real_firmware` 非占位、`curation` 登记，且逐样本校验厂商/型号/版本/文件系统、来源 URL、获取日期、授权、分发条款、解包方法/rootfs/关键文件、标签依据与独立复核。已有文档（README「真实固件基准」、[`references/data-contracts.md`](data-contracts.md) 第 9 节）描述的就是这一档。 |
| 完整 R-03 契约 | `--require-real-ready`，或 manifest 声明 `dataset.real_contract = "r03/1.0"` | 在最小门禁之上追加四分区、≥2 真实架构、≥2 厂商、真实负样本及其证据复核、Holdout 隔离、端序/原始固件包/使用限制/解包工具与结果/标签 CWE 依据与证据引用等要求，并把失败项以机器可读错误码写入 `issues` 与 `readiness`。 |

推荐真实基准一律使用 `--require-real-ready`（或声明 `real_contract`），使完整契约成为硬门禁；合成集继续走原 `--require-real` 路径，不受影响。

## 四分区

| 分区 | 含义 | 是否可调参 | 进入哪个 `--split` 范围 |
| --- | --- | --- | --- |
| `synthetic-dev` | 合成集样本（只验证评测契约） | 可 | `dev` / `all` |
| `real-dev` | 真实固件开发集，可用于分析与调参 | 可 | `dev` / `all` |
| `real-holdout` | 真实固件 Holdout，只做最终评测 | **不可** | `holdout` / `all` |
| `real-negative` | 真实安全负样本（负控制集） | **不可** | `holdout` / `all` |

- 样本可用显式 `partition` 字段声明分区；未声明时由 `dataset.kind` + `split` 派生（合成集→`synthetic-dev`；真实集 `dev`→`real-dev`、`holdout`→`real-holdout`）。
- `splits` 同时兼容旧的 `dev`/`holdout` 与四分区键；每个样本必须恰好出现在一个分组中，重复分配直接校验失败。
- `--split` 接受 `all`、旧的 `dev`/`holdout`，也接受四个分区名做精确过滤；`real-negative` 归在 Holdout 侧，不参与调参。

## 真实样本必填登记字段（完整契约）

每个 `real-*` 样本必须登记：

| 字段 | 要求 |
| --- | --- |
| `id` / `path` / `sha256` / `size` / `files[]` | 样本唯一标识与文件哈希清单（锚点文件 sha256 为 64 位十六进制） |
| `vendor` / `model` / `hardware` / `firmware_version` / `filesystem` | 厂商、型号、硬件版本、固件版本、文件系统 |
| `arch` | `mips` / `arm` / `x86_64`，真实样本不得为 `none` |
| `endianness` | `little` / `big` |
| `kind` | `vuln` / `safe` / `hard-negative`（`real-negative` 分区只允许负样本） |
| `partition` | 四分区之一；与 `split` 冲突时报 `REAL_SAMPLE_PARTITION_MISMATCH` |
| `source` | 原始获取来源，必须是 http(s) URL |
| `license` / `usage_restrictions` | 样本许可证与使用限制（可否再分发、可否用于训练等） |
| `acquired_at` | 获取日期（YYYY-MM-DD） |
| `authorization` | 合法获取与测试授权说明（授权方、范围、有效期或依据） |
| `original{sha256,size,filename}` | 原始固件包登记（不是解包后文件） |
| `unpack{method,tool,tool_version,result,rootfs,key_files[]}` | 解包方法、工具及版本、结果摘要、rootfs 根目录、关键文件；`rootfs` 必须存在，`key_files` 必须出现在 `files[]` 与磁盘 |
| `negative_evidence`（负样本） | 证明该样本“无该漏洞”的证据说明 |
| `negative_evidence_reviewer` / `negative_evidence_reviewed_at`（负样本） | 负样本证据的独立复核人与日期 |
| `distribution{allowed,terms}` | 分发许可与条款 |
| `labels[]` | `id/category/file/line/symbol/cwe/severity/evidence/review` + `basis`（标签依据）、`labeler`（标注人）、`cwe_basis`（CWE 归类依据）、`evidence_ref`（可复核证据引用）；`review=reviewed` 还必须有 `reviewer` 与 `reviewed_at`，且 `reviewer != labeler` |

## 数据集级要求（完整契约）

- `dataset.kind = real`，`dataset.real_firmware` 非占位值（`pending`/`unknown`/`tbd`/`none`/`n/a` 视为未就绪）；
- `dataset.curation` 登记 `custodian`、`review_process`、`reviewed_at`；
- 至少 2 种真实架构（`mips`/`arm`/`x86_64`）；
- 至少 2 个不同厂商/固件系列；
- 至少 1 个 `vuln` 样本且存在 `reviewed` 漏洞标签；
- 至少 1 个真实负样本（`safe` 或 `hard-negative`）且带 `negative_evidence` 与独立复核；
- `real-dev` 与 `real-holdout` 均非空，Holdout 至少 1 个 `reviewed` 漏洞标签；
- Holdout 隔离：`real-holdout`/`holdout` 样本不得同时出现在 `real-dev`/`dev` 中；
- 未标注标签不得强行计入任何指标（见下节）。

## Holdout 隔离规则

1. Holdout 样本只在最终评测时使用，不参与规则、阈值、提示词的任何调参；
2. 禁止把 Holdout 样本复制或改写到开发集；同一固件的不同版本若要拆分，必须显式声明并说明泄漏风险；
3. `real-negative` 属于 Holdout 侧负控制集，同样不得用于调参；
4. 每次评测记录 Skill Commit、工具版本、数据集版本、完整命令与运行环境，保证指标可追溯到样本与 Finding。

## 未复核与 unknown 标签

- 只有 `review=reviewed` 的标签进入 Precision/Recall/F1/FPR 分母；
- `needs_review`、`unknown` 及其他取值只出现在 `scope.labels_by_review` 与 provisional 敏感性分析中，不进入权威指标；
- `--strict` 下不计算 provisional 指标，未复核标签全部按不可评估披露；
- 标签缺失 CWE 或 CWE 依据时按待复核处理，不得推测计入。

## 合成集与真实集分开报告

评测结果 JSON 与 Markdown 报告同时给出：

- `synthetic_metrics`：仅 `synthetic-dev` 分区；
- `real_metrics`：仅 `real-*` 分区；
- `metrics.by_partition`：四分区逐项指标；
- `real_dataset.readiness`：就绪状态、阻断错误码、真实样本数；
- `real_dataset.authoritative`：只有 readiness 为 `READY` 且 `--split all` 时才为 `true`，否则真实指标为非权威披露；
- 合成集报告必须写明 `REAL_DATASET_MISSING`；当真实数据缺失时真实指标为 `null`，不得用合成集结果替代。

## 机器可读错误码

校验失败时 issue 以 `[CODE]` 开头；`validate --json` 的 `issue_codes` 与 `readiness.checks[].code` 给出同一套代码：

| 错误码 | 含义 |
| --- | --- |
| `REAL_DATASET_MISSING` | 没有真实固件数据（数据集为 synthetic 或 real_firmware 为占位值） |
| `REAL_SAMPLES_MISSING` | 数据集声明为 real 但没有任何真实样本 |
| `REAL_CURATION_MISSING` | 数据集 curator/review_process/reviewed_at 缺失 |
| `REAL_ARCH_COVERAGE_INSUFFICIENT` | 真实架构少于 2 种 |
| `REAL_VENDOR_COVERAGE_INSUFFICIENT` | 真实厂商少于 2 个 |
| `REAL_VULN_SAMPLES_MISSING` | 缺少漏洞样本 |
| `REAL_VULN_LABEL_UNREVIEWED` | 漏洞样本没有 reviewed 标签 |
| `REAL_NEGATIVE_SAMPLES_MISSING` | 缺少真实负样本 |
| `REAL_DEV_MISSING` / `REAL_HOLDOUT_MISSING` | 开发集或 Holdout 为空 |
| `REAL_HOLDOUT_LABEL_MISSING` | Holdout 没有 reviewed 漏洞标签 |
| `REAL_HOLDOUT_LEAKAGE` | Holdout 样本出现在开发集 |
| `PARTITION_UNKNOWN` | 样本 `partition` 不是四分区之一 |
| `REAL_SAMPLE_PARTITION_MISSING` / `REAL_SAMPLE_PARTITION_MISMATCH` | 真实样本未声明分区，或分区与 split 冲突 |
| `REAL_SAMPLE_FIELD_MISSING` | 真实样本缺少必需字符串字段 |
| `REAL_SAMPLE_SOURCE_INVALID` | `source` 不是 http(s) URL |
| `REAL_SAMPLE_ARCH_INVALID` | 真实样本架构不在 mips/arm/x86_64 |
| `REAL_SAMPLE_ENDIANNESS_MISSING` | 端序缺失或非法 |
| `REAL_SAMPLE_ORIGINAL_MISSING` | 原始固件包 sha256/size/filename 登记不完整 |
| `REAL_SAMPLE_USAGE_RESTRICTIONS_MISSING` | 使用限制缺失 |
| `REAL_SAMPLE_UNPACK_METADATA_MISSING` | 解包方法/工具/版本/结果/rootfs/key_files 缺失或不一致 |
| `REAL_SAMPLE_NEGATIVE_EVIDENCE_MISSING` / `REAL_SAMPLE_NEGATIVE_EVIDENCE_UNREVIEWED` | 负样本证据缺失或未经独立复核 |
| `REAL_LABEL_FIELD_MISSING` | 标签缺少 basis/labeler/cwe/cwe_basis/evidence_ref 等 |
| `REAL_LABEL_REVIEW_NOT_INDEPENDENT` | 标签复核人与标注人相同 |
| `REAL_NEGATIVE_PARTITION_KIND_MISMATCH` | `real-negative` 分区内出现非负样本 |

## 采集、授权、解包、复核与分区流程

1. **采集**：记录厂商、型号、固件版本、官方下载页面 URL、获取日期；原始包保留 SHA256 与大小，不建议直接入库。
2. **授权**：登记合法获取与测试授权依据（许可证、研究授权、厂商许可、公开下载条款），明确可否再分发与可否用于训练；写入 `authorization`、`license`、`usage_restrictions`、`distribution`。
3. **解包**：记录解包工具及版本、方法、结果摘要、rootfs 根目录与关键文件；关键文件必须出现在文件清单与磁盘上，保证可复核。
4. **标注与证据**：逐条标签写明落点（file/line/symbol）、CWE、依据（`basis`）、CWE 归类依据（`cwe_basis`）、可复核证据（`evidence_ref`）、标注人；负样本必须写 `negative_evidence`。
5. **独立复核**：每类样本至少一名独立复核人（`reviewer != labeler`），记录复核日期；负样本证据单独复核。
6. **分区**：按 `real-dev` / `real-holdout` / `real-negative` 登记，Holdout 只在最终评测使用；校验器检查泄漏。
7. **就绪检查**：运行完整契约校验，得到 `readiness.status = READY` 与空 `blocking_codes` 后才能进入正式评测；在此之前保持 `pending`。

## 命令

```bash
# 合成集契约校验（当前状态）
python -X utf8 scripts/bench_eval.py validate --manifest assets/bench/manifest.json

# R03 真实基准就绪检查（v0.1.0 应为 READY）
python -X utf8 scripts/bench_eval.py validate --manifest assets/bench/real/manifest.json --require-real-ready

# 把校验结果（含错误码与 readiness）写成 JSON 供 CI 消费
python -X utf8 scripts/bench_eval.py validate --manifest assets/bench/real/manifest.json --require-real-ready --json build/bench-real-validation.json

# 固定 findings 的真实全分区评测
python -X utf8 scripts/bench_eval.py evaluate \
  --manifest assets/bench/real/manifest.json \
  --findings assets/bench/real/findings/layer1-20261229.json \
  --split all --require-real-ready --strict --out build/bench-real
```

`validate --json` 输出 schema 为 `bench-validation/1.0`：`ok`、`issues`、`issue_codes`、`warnings`、`partitions`、`readiness`（schema `bench-real-readiness/1.0`）。

## 可复现记录

正式真实评测必须同时记录：Skill Commit、[`bench_eval.py`](../scripts/bench_eval.py) 版本、数据集版本与 manifest SHA256、解包与分析工具版本、完整命令、Python/平台、findings 文件 SHA256。评测结果 JSON 的 `reproducibility` 段自动包含其中大部分字段。

## 验收口径

- `real_firmware=pending` 不得被解读为已完成真实基准；
- Holdout 隔离与独立标签复核必须可追溯；
- 在真实 Holdout 完成并达到 `READY` 之前，任何报告都不得宣称真实厂商固件漏洞检出率；
- 每次真实评测必须在报告中分别列出 synthetic 与 real 指标，并单列 Precision/Recall/F1/FPR/漏报/误报。
