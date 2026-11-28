# assets/bench/real/

本目录用于存放**真实厂商固件基准**的解包产物或可复核证据（仅在许可证允许再分发时存放；不允许时只登记哈希与来源 URL，原始包不入库）。

当前状态：**pending（未建立）**。目录为空是预期状态，不代表采集已完成。

- 清单模板：[`assets/bench/real-manifest-template.json`](../real-manifest-template.json)（`template=true`，不含任何真实/伪造样本）
- 采集/授权/解包/复核/分区流程与错误码：[`references/benchmark-real.md`](../../../references/benchmark-real.md)
- 真实基准就绪性由 `scripts/bench_eval.py validate --require-real-ready` 的 `readiness` 段与 `REAL_DATASET_MISSING` 等机器码判定。

## 目录约定

```text
assets/bench/real/
  manifest.json            # 由模板填写后的真实基准清单（未就绪前不创建）
  samples/<sample-id>/...   # 解包后的 rootfs 片段（许可证允许时）
```

在真实样本完成采集、授权、解包、标注与独立复核之前：

1. [`assets/bench/manifest.json`](../manifest.json) 的 `dataset.real_firmware` 保持 `pending`；
2. 报告必须输出 `REAL_DATASET_MISSING`；
3. 合成集（`synthetic-dev`）指标不得被表述为真实固件检出率。

## 校验命令

```bash
python -X utf8 scripts/bench_eval.py validate --manifest assets/bench/manifest.json
python -X utf8 scripts/bench_eval.py validate --manifest assets/bench/real/manifest.json --require-real-ready
```

未登记真实数据前，第二条命令会以 `REAL_DATASET_MISSING` 失败，这是预期的就绪检查行为。
