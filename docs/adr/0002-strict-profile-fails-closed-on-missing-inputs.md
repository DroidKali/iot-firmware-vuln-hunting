# 正式审计在缺失输入时执行 fail-closed

正式交付不能把未执行的覆盖检查当成通过，因此 Phase 5 固定注入 `strict`，要求 G4–G7、类型 Base、`--manifest` 与 `--audit-task` 齐备，必需检查为 `SKIPPED` 即失败。`standard` 保留为开发与探索档位，未执行项必须显式列出，不能冒充通过。

**Consequences**

缺少输入时报告不能交付，必须回补对应阶段产物；不能通过降低档位或省略参数绕过 strict。

