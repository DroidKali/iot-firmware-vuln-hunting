# 领域文档

适用范围：本仓库的 Agent 在探索代码库之前，如何使用这里的领域文档。

## 探索之前先读这些

- 仓库根目录的 `GLOSSARY.md`；
- 若根目录有 `GLOSSARY-MAP.md`：它指向每个上下文各自的 `GLOSSARY.md`，读取与当前主题相关的那些；
- `docs/adr/`：读取涉及你即将改动的区域的 ADR。多上下文仓库还要查看对应上下文的 ADR 目录（例如 `src/<context>/docs/adr/`）。

如果这些文件或目录不存在，**静默继续**：不要指出缺失，也不要主动提议创建。遇到真实的术语歧义或架构决策而尚无 Glossary / ADR 可记录时，在当前任务结果中标注待维护事项，然后继续工作；等术语或决策真正落定，再按需创建。环境里装有 `/domain-modeling`、`/grill-with-docs`、`/improve-codebase-architecture` 等 skill 时，可以按它们的指引维护；没有安装也不影响使用本文档，按同样的原则手动执行即可。

在术语表建立前，沿用现有代码与文档里的项目术语，例如 `Firmware`、`RootFS`、`Fact`、`Candidate`、`Hint`、`Intent`、`Evidence`、`Coverage Gate`、`Delivery Gate`、`Benchmark`、`EmulationResult`，并以现有代码契约为准。

## 文件结构

本仓库按单上下文（single-context）领域文档约定组织：`GLOSSARY.md` 在根目录，决策记录在 `docs/adr/`。这些文件可能尚未建立；不存在时按上文的缺失处理规则静默继续。如果根目录出现 `GLOSSARY-MAP.md`，按它指向的路径分别读取各上下文的 `GLOSSARY.md` 和 `docs/adr/`。

## 使用术语表里的词汇

当你的输出提到领域概念（issue 标题、重构提案、假设、测试名）时，使用 `GLOSSARY.md` 中定义的词，不要改用术语表明确排除的同义词。

如果你需要的概念还不在术语表里，这是一个信号：要么你在发明项目不用的词（重新考虑），要么这里确实有缺口（记下来，留待之后补充术语表）。

## 标出 ADR 冲突

如果你的输出与现有 ADR 矛盾，明确指出来，不要静默覆盖：

> _与 ADR-0007 冲突，但值得重开，因为……_
