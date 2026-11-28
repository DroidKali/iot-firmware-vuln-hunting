# 静态审计（Phase 3）

静态审计分三层：Layer 1 规则扫描找候选，Layer 2 数据流追踪建立可解释的路径，Layer 3 反编译/反汇编确认关键函数。三层都不能单独把候选升级为 confirmed。

## 1. Layer 1：规则扫描

```bash
python scripts/sink_scan.py fw-audit/$TARGET/rootfs \
    --rules assets/sink-rules.json \
    --json fw-audit/$TARGET/10-layer1-sinks.json
```

规则按 P0–P3 分级：P0 直接危险调用且参数可控；P1 危险调用需要上下文判断；P2 弱信号；P3 信息性。规则命中只是候选，不是漏洞。

排噪四条：

- 跳过 R0 目录（doc/man/locale/zoneinfo/licenses/fonts/terminfo/包元数据）；
- 二进制只报可打印字符串命中，不把字符串当调用关系；
- 同一文件同一规则只报首个命中，其余只计数，避免同一模式刷屏；
- 跳过 import 行、注释掉的代码、文档示例。

libc/busybox 等标准库默认排除；需要时用 --include-stdlib。

### 1.1 扫描完整性

输出里的 scan_integrity 必须看：

| 字段/verdict | 含义 |
|---|---|
| complete | 全部可读文件已扫描 |
| scoped | 有目录/规则级排除，需要 waiver |
| partial | 有文件读失败、超大跳过、部分扫描 |
| failed | 根目录不可读或 stat 失败 |

complete:false 时不得在报告里写「完整扫描」。缺口包括 skip-dir、excluded、too-large、stat-failed、read-error、partial_files。

默认上限：二进制按 --read-chunk-mb 默认 4 MiB 流式读取，跨块 carry 不丢命中；文本 --max-lines 默认 40 万行；单文件 --max-file-mb 默认 96 MB。四类跳过（skip-dir、excluded、too-large、stat-failed）必须分开统计，不能合并成「无命中」。scan_integrity 是完整性唯一可信来源，不能拿「命令退出 0」代替。

### 1.2 结构引擎

可选 ast-grep/semgrep 做二次过滤。engine_status.verdict：success、partial、skipped、failed。

- 默认 analyzer-mode=none，不执行外部分析器。
- sandbox 模式需要固定镜像 tag/digest，经 sandbox_run 执行。
- host 模式需要 --i-understand-analyzer-host-risk；命中 LAYER1_ANALYZER_HOST 时阻断。
- regex_fallback>0 记 partial；引擎错误记 failed。failed 无条件阻断，partial 默认 WARN。

结构过滤只用于二次过滤，不能生成候选：只对 script/web 的 P0/P1 生效；对剥离符号的 ELF 不适用；不要把 IDA 伪代码喂给 AST 引擎。引擎缺失或报错要记 engine-error，不能当成「未命中」。

### 1.3 Layer 1 只是辅助（P0）

Layer 1 只用于定位候选，不等于审计完成。模型必须逐文件阅读分配到的全部代码；只看规则标记会漏掉认证绕过、状态机缺陷、验签缺失和跨文件数据流。每文件结论必须来自实际阅读，不能只抄 Layer 1 命中表。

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

适用：请求 1 写入持久化存储，请求 2 读出触发 sink。认证绕过、OTA 无验签、越权只能由 Track B 或 Track C 证明，Track A 从 sink 向上通常看不到。

四类存储与代表 API：

| 存储 | 代表 API |
|---|---|
| NVRAM/UCI | nvram_get/nvram_set、acosNvramConfig_get/set、uci_get/uci_set |
| 文件（/tmp、/var、/etc、/dev/shm） | fopen/fwrite、open/write、rename、symlink |
| IPC（共享内存、消息队列、socket） | shmget/shmat、msgget/msgsnd、socketpair |
| 环境变量 | getenv/setenv、启动脚本 export |

三步：

1. 枚举写面：哪个入口、哪个函数、写入哪个键（write.action）；
2. 枚举读面并配对：哪个请求、哪个 handler、读到哪个 sink（read.trigger_action）；
3. 闭合溯源：键、生命周期、跨进程通道全部对齐。

每条链写成五元组加补充字段：

    write.action - key - store - key - read.trigger_action
    + via_control（跨进程/线程时必填）
    + read.binary:addr
    + sink

五判据缺一不可：

1. 写请求与读请求不是同一个请求；
2. 两端键字面一致；动态拼接的键必须回溯出组成，不能只写变量名；
3. 读面到 sink 可达，且有调用链/地址；
4. 写端与读端都有 binary 地址和 Evidence；
5. 跨进程读写必须给 via_control（共享内存、socket、文件锁等）。

分析方法：AEH（入口枚举）、BDG（向后数据流）、OD-ICP（跨请求常量传播）、ADG（action 依赖图）、欠约束符号执行。DIR878 是已知的跨请求误报模式，必须排除「同名键但不同存储域」的配对。动态拼接键无法回溯时记 unknown，不得猜测，也不得据此升级。

污点图用 [taint_graph.py](../scripts/taint_graph.py) 生成：

```bash
python scripts/taint_graph.py build --facts fw-audit/$TARGET/taint-facts.json \
    --out fw-audit/$TARGET/taint-graph.json
```

图里每条链要有写 action、读 action、键、两端地址与证据。缺一不可。

### Tier 深度

| Tier | 必做深度 |
|---|---|
| T1 | 至少 8 项：入口枚举、数据流、安全控制、敏感操作、封装库、配置初始化、业务逻辑、B1–B12 |
| T2 | 至少 3 项：数据流、敏感操作、安全控制 |
| T3 | 3 类模式：硬编码凭据、调试接口、危险字符串；再做抽样确认 |

动态提升（promotions）：T2→T1（发现入口可达或封装危险操作），T3→T2（发现业务逻辑/脚本执行）。每个 promotion 写入 tiering.promotions，并补上对应深度的分析，不能只写「已提升」。

## 3. 绕过假设（B1–B12）

凡是准备写「已鉴权 / 已过滤 / 已验签 / 已限长 / 不可利用」，必须先穷举绕过假设，并在同一章节给出 B1–B12 矩阵。

矩阵至少覆盖：认证绕过、路径规范化、编码差异、参数污染、长度边界、类型混淆、竞态、配置覆盖、权限边界、协议解析差异、错误处理路径、版本差异。具体条目与判据见 [methodology.md](methodology.md) §3.1。

每个 B 项必须三选一收口：

1. N/A：写清不适用的理由；
2. 已测不可绕过：写测试方法与证据；
3. 可绕过：升级为 finding，并保留输入与结果。

结论写入 bypass_matrix（字段见 [data-contracts.md](data-contracts.md)），不能只在正文写「已鉴权」。

「有防护」不等于「防护有效」；修复建议不算断言，不触发 G5。

## 4. Layer 3：确认关键函数

两条路径：

| 路径 | 工具 | 适用 |
|---|---|---|
| A | IDA MCP / pyghidra | 有 IDA 或可编程反编译 |
| B | radare2、Ghidra headless、binutils、strings | 无 IDA 或许可受限 |

路径 A 的前置与安全边界：

- 需要 IDA 9.4+、idalib 与 Python 3.11+；MCP 暴露 6 个工具，关键入口是 execute_python。
- 需要商业授权。没有授权就退回路径 B，不得绕过许可或使用来源不明的 IDA。
- execute_python 默认 flush_database=True，会写 .id0/.id1；必须对二进制副本操作，不能改原始样本。
- 单命令超时默认 360 秒，只是请求中断，guest 内的 sleep/循环可能仍在跑；不要假设已经停止。
- 调用失败不自动重试；记录错误、保存现场，再决定是否换路径。

路径 B 常用命令：

```bash
radare2 -A -q -c 'axt @ sym.imp.system' fw-audit/$TARGET/rootfs/usr/sbin/httpd
objdump -d -M intel fw-audit/$TARGET/rootfs/usr/sbin/httpd
strings -tx fw-audit/$TARGET/rootfs/usr/sbin/httpd | rg -n 'system|/cgi-bin/'
# Ghidra headless：analyzeHeadless <proj> <name> -import <bin> -postScript <script>
```

xref 至少追三跳；每跳记录 file:offset 或函数地址。剥离符号时用字符串锚点回溯调用者，并标明这是推断链。

硬规则：

- 伪代码不是证据；关键结论要有地址、反汇编片段或可复核的运行记录。
- 工具能力不同不降低证据标准。
- 字符串命中只能作线索，不能证明调用关系。
- 反编译结果要标注函数地址与二进制 SHA256。
- 反汇编不可用时降级为 rg + strings + objdump，并在结论标注「静态链路，未经反汇编确认」。
- 证据等级：IDA MCP > Ghidra > radare2 > objdump；等级降低不等于证据标准降低。

## 5. 候选记录

候选写入 20-findings-candidates.jsonl，每行一个 JSON 对象。至少包含：id、status、file、offset 或 line、tier、track、sink、source_hypothesis、rule、evidence、confidence、needs、evidence_refs、notes。

30-findings-verified.md 的每条 finding 至少写：ID、标题、类型、file:offset、Source、Sink、完整调用链（逐跳）、前置条件、影响、置信度、证据片段。标题只写事实，不写 P0/P1 或「严重」等评级。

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

- 方法论：[methodology.md](methodology.md)、[high-order-taint.md](high-order-taint.md)。
- 规则库：[sink-patterns.md](sink-patterns.md)、[vuln-conditions.md](vuln-conditions.md)、[vuln-taxonomy.md](vuln-taxonomy.md)。
- 覆盖判据：[coverage-gate.md](coverage-gate.md)。
- 证据：[evidence-contracts.md](evidence-contracts.md)。
