# 证据与验证

证据是结论的唯一支点。没有可复核证据的候选只能停在 hypothesis；证据存在不等于证据有效，还要过语义与产物两层检查。

## 1. 证据记录

schema evidence/1.1。最低字段：

| 字段 | 要求 |
|---|---|
| evidence_id | 唯一、稳定 |
| type | dynamic / static / emulation / fuzzing / manual 等固定枚举 |
| status | success / failed / partial 等 |
| source | 工具、命令、采集方式 |
| target | 目标文件/服务/函数 |
| run_id | 与候选同一运行 |
| firmware_sha256 | 64 位小写十六进制 |
| target_sha256 | 具体漏洞类型必需 |
| supports | 判据支撑数组 |
| created_at | ISO 8601 |

可选：content_sha256、revoked、revoked_at、expires_at、superseded_by、conflict_group、supersedes、contradicts。

## 2. supports：一条证据只能证明它证明的事

supports 的每一项：

    {"criterion": "sink_reachable", "kind": "call-path",
     "details": {"path": ["0x401000", "0x401120"], "artifact": {...}}}

| 判据 | 允许 kind | 必需 details | 可用证据类型 |
|---|---|---|---|
| sink_reachable | call-path | path，至少 2 跳 | static/dynamic/emulation |
| user_controlled_input | input-origin | origin + field | dynamic/emulation/fuzzing |
| command_execution | sink-execution | sink + argv | dynamic/emulation/fuzzing |
| memory_write | memory-write | 地址/长度/内容 | dynamic/emulation |
| crash | crash | 信号/PC/输入 | dynamic/fuzzing |
| path_input | path-input | 来源字段 | dynamic/emulation |
| path_traversal | path-traversal | 构造路径与规范化结果 | dynamic/emulation |
| file_access | file-access | 实际访问路径 | dynamic/emulation |
| credential_source | credential | 位置与值哈希 | static/manual |
| credential_effective | credential-effective | 使用点 | dynamic/emulation |
| quality | quality | 判定依据 | manual/static |
| endpoint | endpoint | 地址/端口/协议 | static/dynamic |
| auth_bypass | auth-bypass | 请求与响应 | dynamic/emulation |
| unauthorized_access | unauthorized-access | 访问结果 | dynamic/emulation |
| parser_input | parser-input | 输入格式与字段 | dynamic/fuzzing |
| gadget | gadget | 地址与寄存器 | static |

具体类型要求的判据组合见 [board_transitions.py](../scripts/board_transitions.py) 的 CRITERION_SUPPORT。缺一项即 CONFIRM_CRITERION_SEMANTICS；类型不匹配即 CONFIRM_CRITERION_TYPE。

不能拿同一条 execve 记录同时充当可达性、输入来源和 sink 执行。三个判据必须分别有 supports。

## 3. 产物（artifact）

supports[].details.artifact 记录可复核产物：

| 字段 | 要求 |
|---|---|
| id 或 path | 至少一个；path 相对 artifact_root |
| sha256 | 64 位十六进制，文件真实哈希 |
| size | 字节数，必须与文件一致 |
| tool / tool_version | 真实工具；模型/代理/人工不算 |
| firmware_sha256 | 与证据一致 |
| target_sha256 | 与证据一致 |

按 kind 还要有材料：call-path 要有 CFG 节点/边/函数地址；input-origin 要有请求/配置记录、字段映射、传播；sink-execution 要有 Trace/事件、函数、参数；network-reachability 要有监听、请求、响应、服务身份；static-match 要有反汇编/反编译产物、规则 ID、匹配位置、工具版本。

## 4. 三层验证

| 层 | 检查 | 失败码 |
|---|---|---|
| Schema | evidence 结构、supports 字段、类型 | EVIDENCE_INVALID |
| Semantic | 判据组合、类型、路径长度、sink 白名单 | CONFIRM_CRITERION_* |
| Artifact | 文件存在、哈希、大小、工具、材料 | CONFIRM_ARTIFACT_* |

[evidence_verify.py](../scripts/evidence_verify.py) 独立执行三层的后两层：

```bash
python scripts/evidence_verify.py --evidence fw-audit/$TARGET/evidence/E-001.json \
    --artifact-root fw-audit/$TARGET/artifacts \
    --vuln-type command-injection \
    --json fw-audit/$TARGET/evidence/E-001.verify.json
```

状态优先级：invalid > unverifiable > missing > ok。缺 artifact_root、文件不存在、只有 ID 无法定位都记 unverifiable，不得当作通过。

工具可信度：模型、代理、人工、self、chatgpt、deepseek 等名称直接拒绝（ARTIFACT_TOOL_UNTRUSTED）。名字黑名单不是强证明，但能拦住明显的自证。

## 5. 升级到 confirmed

confirmed 必须同时满足：

1. 候选自带 run_id 与 firmware_sha256；
2. 所有证据是 evidence/1.1，同一 run、同一固件；
3. 按漏洞类型提供 target_sha256；
4. 判据组合完整，且每条证据只支撑它该支撑的判据；
5. 产物通过哈希、大小、材料检查；
6. 证据未被撤销、过期、取代或冲突；
7. contracts 可用，验证器存在。

任何一条不满足都拒绝；错误码写入转换结果，保留原状态。

## 6. 证据生命周期

| 状态 | 含义 |
|---|---|
| active | 可用 |
| revoked | 撤销，不能再支撑结论 |
| expired | 过期，需要重采 |
| superseded | 被新证据取代，保留历史 |
| conflict | 与同组证据矛盾，需人工裁决 |

撤销/过期/取代不删除文件；历史结论仍可追溯，但不能再用于新的 confirmed。

## 7. 置信度与结论等级

- CONFIRMED：有可复核证据，判据齐全，产物通过验证。
- HYPOTHESIS：有线索但缺判据或产物，不得写成漏洞。
- NOT_FOUND：审过且排除，写清审了什么。
- NOT_APPLICABLE：不适用，写理由。
- BLOCKED_BY_ENVIRONMENT：环境阻塞，写缺什么。

报告里「疑似」「可能」「应该」不能出现在 CONFIRMED 结论中；不确定就降级为 HYPOTHESIS 并写缺口。

## 8. 报告中的证据

第 4 区块每条漏洞至少给：Evidence ID、path:line 或 path:0xoffset、复现步骤、预期/实际结果。证据文件放 evidence/，产物放 artifacts/，报告只引用不复制大段内容。

## 9. 与其他 Gate 的关系

- Evidence 验证通过，不代表覆盖完整；Coverage 独立判定。
- Coverage 通过，不代表证据真实；本文件与状态机负责。
- Report Lint 只查报告结构与措辞，不验证证据。
- Delivery 只接受已通过 Lint 与 Coverage 的记录。

字段细节见 [data-contracts.md](data-contracts.md)；判据实现见 [board_transitions.py](../scripts/board_transitions.py) 与 [evidence_verify.py](../scripts/evidence_verify.py)。
