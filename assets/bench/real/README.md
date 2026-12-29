# assets/bench/real/

本目录用于存放**真实可获取固件基准**的已准入 rootfs 片段或可复核证据（仅在许可证允许再分发时存放；原始包不入库，只登记哈希与来源 URL）。

当前状态：**v0.1.0 初始基准已建立并达到 R03 READY**。清单含 3 个 curated
regular-file rootfs 片段、3 个 `reviewed` 标签与 1 个目标性 `hard-negative`。
它是可复现的初始基准，不代表完整的商业设备厂商覆盖。

- 清单模板：[`assets/bench/real-manifest-template.json`](../real-manifest-template.json)（`template=true`，不含任何真实/伪造样本）
- 采集/授权/解包/复核/分区流程与错误码：[`references/benchmark-real.md`](../../../references/benchmark-real.md)
- 真实基准就绪性由 `scripts/bench_eval.py validate --require-real-ready` 的 `readiness` 段与 `REAL_DATASET_MISSING` 等机器码判定。
- 初始基准与边界：[`docs/audits/2026-12-29-g14-real-benchmark.md`](../../../docs/audits/2026-12-29-g14-real-benchmark.md)

## 目录约定

```text
assets/bench/real/
  manifest.json            # R03 真实基准清单
  curation.json            # 数据集级 custody / review process / reviewed_at
  samples/<sample-id>/...   # 已准入样本、rootfs 片段、标签和 A-F 记录
  findings/                # 可复现的固定 findings 输入
  evals/                   # 指标、成本与评测报告
  reviews/                 # Holdout 访问审计日志
  split-audit.json         # Holdout 隔离审计结果
  validation.json          # bench_eval R03 就绪校验
```

合成清单 [`assets/bench/manifest.json`](../manifest.json) 仍保持
`dataset.real_firmware = "pending"`，因此使用合成清单时必须输出
`REAL_DATASET_MISSING`；合成集（`synthetic-dev`）指标不得表述为真实固件检出率。

初始真实基准的复核依据是公开上游安全公告/修复提交和独立源码分析，`reviewer != labeler`，
但不是本轮新招募的双人人工复核；完整边界见 G-14 审计记录。

## 校验命令

```bash
python -X utf8 scripts/bench_eval.py validate --manifest assets/bench/manifest.json
python -X utf8 scripts/bench_eval.py validate --manifest assets/bench/real/manifest.json --require-real-ready
```

第二条命令当前应通过并输出 `readiness.status = READY`；若使用合成清单或空模板，则会按
契约返回 `REAL_DATASET_MISSING`。
