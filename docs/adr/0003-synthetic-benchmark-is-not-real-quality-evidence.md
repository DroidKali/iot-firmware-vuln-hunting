# 合成基准不能替代真实固件质量证据

真实厂商固件、独立复核标签与 Holdout 尚未建立，合成集只能验证评测契约和工具行为，无法证明真实检测能力。因此真实基准保持 `pending`，`--require-real-ready` 返回 `REAL_DATASET_MISSING`，合成指标与真实指标分栏报告，不用合成结果填补真实指标。

**Consequences**

在真实样本、授权、独立复核与 Holdout 隔离全部就绪前，任何对外材料都不得宣称真实厂商固件检出率或 Precision/Recall/F1。

