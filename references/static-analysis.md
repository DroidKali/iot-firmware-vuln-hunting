# 静态审计（Phase 3）

静态审计分三层：Layer 1 规则扫描找候选，Layer 2 数据流追踪建立可解释的路径，Layer 3 反编译/反汇编确认关键函数。三层都不能单独把候选升级为 confirmed。

## 1. Layer 1：规则扫描

```bash
python scripts/sink_scan.py fw-audit/$TARGET/rootfs \
    --rules assets/sink-rules.json \
    --json fw-audit/$TARGET/10-layer1-sinks.json
```

规则按 P0–P3 分级：P0 直接危险调用且参数可控；P1 危险调用需要上下文判断；P2 弱信号；P3 信息性。规则命中只是候选，不是漏洞。

排噪：libc/busybox 等标准库默认排除；需要时用 --include-stdlib。同一文件内重复模式按规则去重。

### 1.1 扫描完整性

输出里的 scan_integrity 必须看：

| 字段/verdict | 含义 |
|---|---|
| complete | 全部可读文件已扫描 |
| scoped | 有目录/规则级排除，需要 waiver |
| partial | 有文件读失败、超大跳过、部分扫描 |
| failed | 根目录不可读或 stat 失败 |

complete:false 时不得在报告里写「完整扫描」。缺口包括 skip-dir、excluded、too-large、stat-failed、read-error、partial_files。

### 1.2 结构引擎

可选 ast-grep/semgrep 做二次过滤。engine_status.verdict：success、partial、skipped、failed。

- 默认 analyzer-mode=none，不执行外部分析器。
- sandbox 模式需要固定镜像 tag/digest，经 sandbox_run 执行。
- host 模式需要 --i-understand-analyzer-host-risk；命中 LAYER1_ANALYZER_HOST 时阻断。
- regex_fallback>0 记 partial；引擎错误记 failed。failed 无条件阻断，partial 默认 WARN。

## 2. Layer 2：三条追踪路径

### Track A：从 sink 向上

适用：已知危险调用，问「参数能否被外部控制」。

1. 定位 sink 与参数位置；
2. 向上追赋值、拷贝、解析；
3. 到入口（HTTP 参数、配置文件、IPC、环境变量）为止；
4. 记录每跳的地址/行号与证据。

### Track B：从入口向下

适用：已知攻击面，问「能到达哪些 sink」。

1. 枚举入口与 handler；
2. 沿调用图向下；
3. 标记经过的过滤/校验；
4. 到 sink 或证明不可达。

### Track C：跨请求污点

适用：请求 1 写入持久化存储，请求 2 读出触发 sink。

存储类型：NVRAM/UCI、文件（/tmp、/var、/dev/shm）、IPC（共享内存、消息队列、socket）、环境变量。

三步：

1. 找写入面：哪个入口、哪个函数、写入哪个键；
2. 找读取面：哪个请求、哪个 handler、读到哪个 sink；
3. 对齐键与生命周期：键必须字面一致；跨进程要给 via_control。

污点图用 taint_graph.py 生成：

```bash
python scripts/taint_graph.py build --facts fw-audit/$TARGET/taint-facts.json \
    --out fw-audit/$TARGET/taint-graph.json
```

图里每条链要有写 action、读 action、键、两端地址与证据。缺一不可。

### Tier 深度

| Tier | 深度 |
|---|---|
| T1 | 入口枚举 + 调用链 + 污点 + 动态选路，至少 8 项检查 |
| T2 | sink 上下文 + 关键路径，至少 3 项 |
| T3 | 模式匹配 + 抽样确认 |

动态提升（promotions）：静态发现入口可达或参数可疑时，把文件提升到更高深度；每个 promotion 必须有升级后的分析，不能只写「已提升」。

## 3. 绕过假设（B1–B12）

凡是准备写「已鉴权 / 已过滤 / 已验签 / 已限长 / 不可利用」，必须先穷举绕过假设，并在同一章节给出 B1–B12 矩阵。

矩阵至少覆盖：认证绕过、路径规范化、编码差异、参数污染、长度边界、类型混淆、竞态、配置覆盖、权限边界、协议解析差异、错误处理路径、版本差异。具体条目与判据见 methodology.md §3.1。

「有防护」不等于「防护有效」；修复建议不算断言，不触发 G5。

## 4. Layer 3：确认关键函数

两条路径：

| 路径 | 工具 | 适用 |
|---|---|---|
| A | IDA MCP / pyghidra | 有 IDA 或可编程反编译 |
| B | radare2、Ghidra headless、binutils、strings | 无 IDA 或许可受限 |

硬规则：

- 伪代码不是证据；关键结论要有地址、反汇编片段或可复核的运行记录。
- 工具能力不同不降低证据标准。
- 字符串命中只能作线索，不能证明调用关系。
- 反编译结果要标注函数地址与二进制 SHA256。

## 5. 候选记录

候选写入 20-findings-candidates.jsonl，每行一个 JSON 对象。至少包含：id、status、file、line 或地址、type/category、source、sink、confidence、evidence_refs、notes。

status 只能取状态机枚举；没有结论的候选写 pending_static_analysis 或 pending_dynamic_validation，不得写 confirmed。

同一候选的多条证据要能分别支撑判据；不能拿一条 execve 证据同时冒充可达性、输入来源和 sink 执行。

## 6. 每个文件的结论

30-findings-verified.md 每个计划文件至少一行：

- 有发现：F-xxx + 标题 + 类型 + 证据引用；
- 无发现：NOT_FOUND + 审了什么 + 为什么排除；
- 未审：写明原因与影响范围（不得静默省略）。

## 7. 退出条件

- T1 覆盖率 100%，T2 ≥95%；
- Layer 1 完整性已处置；
- 候选有结构化状态；
- promotions 有后续分析；
- 报告声称高阶时，taint-graph 存在且链完整。

## 相关文档

- 方法论：methodology.md、high-order-taint.md。
- 规则库：sink-patterns.md、vuln-conditions.md、vuln-taxonomy.md。
- 覆盖判据：coverage-gate.md。
- 证据：evidence-contracts.md。
