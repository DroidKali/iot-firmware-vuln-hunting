# 黑板与事实层

黑板保存审计期间产生的事实、候选、提示和调度动作。它解决三个问题：结论是否有来源、状态是否真实、过程能否重放。

## 1. 真相源与快照

| 文件 | 作用 | 规则 |
|---|---|---|
| board-events.jsonl | 真相源，追加写 | 只追加，不改旧行 |
| board-state.json | 加速快照 | 可重建，不是真相源 |
| board.lock | 跨进程写锁 | 写事件与重建快照时持有 |

事件带 seq、event_id、dedupe_key、prev_hash、hash。dedupe_key 是 sha256("board-event/1.0\n" + type + "\n" + canonical_json(payload))；hash 覆盖去掉 hash 字段后的整条事件。重放时校验 seq 连续、哈希链完整。

每次追加：先隔离被截断的尾行，再写一行，fsync 文件，fsync 父目录。写失败不得返回成功；目录 fsync 在 Windows 记为 unsupported，在 POSIX 真实 I/O 错误必须抛错。

## 2. 对象

| 对象 | schema | 关键约束 |
|---|---|---|
| Fact | fact/1.0 | 必须有 evidence_refs；类型来自固定枚举 |
| Candidate | candidate/1.0 | 状态机管理；confirmed 必须有证据 |
| Hint | hint/1.0 | 只影响优先级，不改范围 |
| Intent | intent/1.1 | 状态 open/claimed/done/failed/cancelled；带租约 |
| Evidence | evidence/1.1 | 必须有来源、目标、运行绑定 |
| EmulationResult | emulation-result/1.0 | 六态结果与限制 |
| BoardEvent | board-event/1.1 | 哈希链；类型固定 |

## 3. 候选状态机

    hypothesis
      → pending_static_analysis
      → pending_dynamic_validation
      → validated
      → confirmed

终态：confirmed、not_found、not_reproduced、not_applicable。终态不能再转换。

规则：

- validated 与 confirmed 必须带 evidence/1.1。
- 候选必须自带合法 run_id 与 firmware_sha256；证据必须同 run、同固件。
- 按漏洞类型要求 target_sha256：命令注入、缓冲区溢出、路径穿越、认证绕过、SSRF、反序列化必须给；硬编码凭据和 other 不要求。
- 证据被撤销、过期、被取代、存在冲突时拒绝升级。
- 同一判据的多条证据不能互相冒充：command-injection 的 sink_reachable、user_controlled_input、command_execution 必须分别有匹配的 supports。
- confirmed 还要通过 evidence_verify 的产物检查；缺产物、哈希不符、工具不可信都拒绝。
- contracts 不可用时 fail-closed，不允许降级为不校验。

错误码：ILLEGAL_TRANSITION、EVIDENCE_REQUIRED、EVIDENCE_SCHEMA_REQUIRED、RUN_ID_MISMATCH、FIRMWARE_MISMATCH、TARGET_HASH_REQUIRED、EVIDENCE_REVOKED、EVIDENCE_EXPIRED、EVIDENCE_CONFLICT、CONFIRM_CRITERION_TYPE、CONFIRM_CRITERION_SEMANTICS、CONFIRM_ARTIFACT_MISSING、CONFIRM_ARTIFACT_UNVERIFIABLE、CONTRACT_UNAVAILABLE。

```bash
python scripts/board_transitions.py check --candidate cand.json --to confirmed \
    --evidence ev.json --run-id RUN-2026-01 --firmware-sha256 $FW_SHA256
```

## 4. 三类语义分离

| 对象 | 能证明什么 | 不能证明什么 |
|---|---|---|
| Fact | 观察到某个现象 | 现象可利用 |
| Candidate | 存在待验证假设 | 漏洞已确认 |
| Hint | 值得优先看 | 事实或结论 |

Candidate 不得自动变成 Fact；Hint 不得绕过 Gate；Fact 不得没有证据引用。

## 5. 事件类型

| 类型 | 作用 |
|---|---|
| RUN_STARTED | 初始化运行 |
| FACT_ADDED / CANDIDATE_ADDED / HINT_ADDED | 追加对象 |
| CANDIDATE_TRANSITIONED | 候选状态转换，带 evidence_refs |
| INTENT_CREATED / INTENT_STATUS_CHANGED | 调度动作与结果 |
| INTENT_LEASE_RENEWED | 续租，必须同 worker 同 lease_id |
| PHASE_ADVANCED | 阶段前进，只能逐阶段 |
| BACKTRACK | 阶段回退，必须从当前阶段 |
| EVIDENCE_RECORDED / FACT_RECORDED | Phase 4 回写 |

INTENT_STATUS_CHANGED 的所有字段校验通过后才写 status；claimed 的 attempts 必须等于旧值加一；done 的成功类 outcome、failed 的失败类 outcome 与 last_failure 必须匹配；result_refs 必须已存在，重试时追加不覆盖。

## 6. 阶段前进与回退

PHASE_ADVANCED 要求 from 等于当前阶段、to 是下一阶段、reason 非空；证据可选，但给了必须存在。

BACKTRACK 要求 from 等于当前阶段、to 更早、reason 非空、必须带触发证据。前进与回退不能混用；回退后重新前进仍需逐阶段。

```bash
python scripts/board_store.py init --workspace fw-audit/$TARGET/board \
    --run-id RUN-2026-01 --firmware-sha256 $FW_SHA256 --manifest-id FW-001

python scripts/board_store.py advance --workspace fw-audit/$TARGET/board \
    --to-phase P1 --reason "rootfs 已解包并通过 rootfs_ok"

python scripts/board_store.py verify --workspace fw-audit/$TARGET/board
python scripts/board_store.py show --workspace fw-audit/$TARGET/board \
    --json fw-audit/$TARGET/board-snapshot.json
```

## 7. 导入与重放

[board_store.py](../scripts/board_store.py) import 支持 Phase 0–5 结构化产物、EMBA 导入、Qiling 导入。导入顺序：先 Evidence，再 Fact，最后 EmulationResult；缺 Intent 的 Qiling 结果报 QILING_INTENT_MISSING。

replay 从事件日志重建状态；verify 校验 seq、dedupe_key、哈希链和对象引用。发现中间行损坏时整份日志判为 EVENTS_CORRUPT，不得跳过继续。

## 8. 并发与租约

写操作持 board.lock。不同 Intent 可由多个 worker 并发领取；同一 Intent 的领取带 lease_id 与 fence：lease_id 形如 L-<attempt>-<32hex>，fence 等于 attempts，永不复用。心跳必须带同一 lease_id；回收只处理过期 claimed，旧 token 永久失效。`board_multiagent.py dispatch` 只是建议分配，不写黑板也不授予租约；协同协议见 [multi-agent.md](multi-agent.md)。

## 9. 与其他组件的关系

- Scheduler 通过事件改 Intent 状态，不直接改快照。
- Multi-agent 的派单、分片合并与覆盖汇总只读黑板或运行产物，不绕过 Scheduler 租约。
- Coverage Gate 读候选文件，不读黑板内存。
- Evidence 验证独立于黑板；黑板只保存引用。
- 报告只能引用已验证、可追溯的结论。

字段与完整事件表见 [data-contracts.md](data-contracts.md) §12–§16。
