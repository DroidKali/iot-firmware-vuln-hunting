# Scheduler：从 Fact 到 Intent

Scheduler 是确定性的单任务调度层。它把 Fact 按规则映射成 Intent，排序、检查依赖、通过资源准入后领取，执行完把结果写回黑板。多个 worker 可并发处理不同 Intent；派单、分片合并与覆盖汇总见 [multi-agent.md](multi-agent.md)。它不判断漏洞，也不绕过门禁。

## 1. 规则文件

规则是 scheduler-rules/1.0：

    {"schema": "scheduler-rules/1.0", "rules": [
      {"id": "R-SERVICE-DYNAMIC", "version": 1, "enabled": true,
       "when": {"fact_type": "service", "value_present": ["port"]},
       "intent": {"type": "dynamic-validation",
                  "description": "验证服务 {value.service} 端口 {value.port}",
                  "target": "{value.service}", "priority": 60,
                  "timeout_seconds": 120, "max_retries": 1,
                  "params": {"port": "{value.port}"}}}]}

when 只允许四个键：fact_type（字符串或非空数组）、value_present（字段名数组）、value_truthy（字段名数组）、value_equals（标量对象）。未知键报 UNKNOWN_FIELD，不静默忽略。

规则 id 匹配 ^R-[A-Za-z0-9][A-Za-z0-9._-]*$；重复 id 报 DUPLICATE_ID；depends_on 必须指向同文件规则，禁止自依赖，环报 DEPENDENCY_CYCLE。

## 2. 生成与去重

dedupe_key = sha256(rule_id, rule_version, intent_type, target, params) 的规范形式。同一 Fact 重复 plan 只生成一次 Intent；已有相同 dedupe_key 记 deduped，不新建、不改 revision。

Intent 带 creator=rule:<id>@<version>、from=[fact_id]、provenance（规则 id、事实 id、hint 影响）。生成后可被 Coverage Gate 检查，但生成本身不代表事实成立。

## 3. 优先级与依赖

priority 范围 0–100。Hint 只加优先级：每条命中 +5，封顶 +15；Hint 不能改变规则匹配、范围或门禁。排序键：(-priority, created_at, intent_id)。

依赖状态：

| 状态 | 含义 |
|---|---|
| READY | 依赖全部 done，可以领取 |
| WAITING | 依赖还在 open/claimed |
| BLOCKED | 依赖 failed、cancelled 或缺失 |

依赖失败不会永久 WAITING；错误码 DEPENDENCY_FAILED / DEPENDENCY_CANCELLED / DEPENDENCY_MISSING。

## 4. 领取与资源准入

claim 先做资源预检，再生成租约：

```bash
python scripts/board_scheduler.py plan --workspace fw-audit/$TARGET/board --write
python scripts/board_scheduler.py next --workspace fw-audit/$TARGET/board
python scripts/board_scheduler.py claim --workspace fw-audit/$TARGET/board \
    --intent I-0123456789ab --worker agent-1 \
    --policy fw-audit/$TARGET/sandbox-policy.json --lease-seconds 900
```

预检参数：timeout、memory、cpus、pids、image、mode，来自 Intent 或 params，默认 120 秒、512m、1 CPU、128 PID、debian:bookworm-slim、sandbox。超预算或策略不允许 host 时退出 5，Intent 保持 open。

claim 只做预检，不占容器槽；真实槽位由 sandbox_run 启动时占。因此 claim 成功不等于资源已锁定。

租约：lease_id = L-<attempt>-<32hex>，fence = attempt，均不可复用；attempt 每次领取加一。心跳必须带 lease_id：

```bash
python scripts/board_scheduler.py heartbeat --workspace fw-audit/$TARGET/board \
    --intent I-0123456789ab --worker agent-1 \
    --lease-id L-1-0123456789abcdef0123456789abcdef --lease-seconds 900
```

reclaim 只回收过期 claimed，回到 open 并保留 attempts；旧 lease 永久失效。

## 5. 结果回写

结果文件是 scheduler-result/1.1，必须带 worker、attempt、lease_id、run_id、firmware_sha256、status、finished_at。Evidence 与 Fact 必须自带 run_id 与 firmware_sha256；Scheduler 只交叉校验，不替你补字段。

```bash
python scripts/board_scheduler.py complete --workspace fw-audit/$TARGET/board \
    --intent I-0123456789ab --result fw-audit/$TARGET/results/I-0123456789ab.json
```

complete 的顺序：

1. 校验 schema 版本（1.0 拒绝，报 RESULT_VERSION_UNSUPPORTED）；
2. 校验 worker/attempt/lease_id 齐全；
3. 契约校验；
4. 校验 Intent 的 run/固件；
5. 非 claimed 时，只有 completed_worker、completed_attempt、completed_lease_id 全等才视为重复（幂等），否则 WORKER_MISMATCH / ATTEMPT_MISMATCH / STALE_LEASE；
6. claimed 时校验持有者、attempt、lease_id、fence 与过期时间，过期报 LEASE_EXPIRED；
7. 全部通过后才写 Evidence / Fact，再改 Intent 状态。

旧 token、旧 attempt、新 attempt 配旧 lease 都拒绝，且不产生任何 Evidence/Fact。

## 6. 失败、重试与停止

| status | 结果 |
|---|---|
| SUCCESS / PARTIAL / NOT_APPLICABLE | Intent → done，outcome 对应 |
| FAILED / BLOCKED / TIMED_OUT | 可重试且未超 max_retries → open；否则 failed |
| CANCELLED | Intent → cancelled，依赖者转 BLOCKED |

失败结果必须带 failure{code,message,category,retryable}。PARTIAL 必须带非空 limitations。SUCCESS/PARTIAL 至少要有一条 Evidence 或 Fact，否则 RESULT_NO_OUTPUT。

停止条件由执行器遵守：预算耗尽、连续失败、依赖取消、租约丢失。Scheduler 只强制 max_retries 与状态机，不替执行器判断业务上是否继续。

## 7. 回溯

backtrack 记录阶段回退，必须从当前阶段回退、带原因与证据：

```bash
python scripts/board_scheduler.py backtrack --workspace fw-audit/$TARGET/board \
    --from-phase P4 --to-phase P3 --reason "Qiling 无法接管，需补静态调用链" \
    --evidence E-004
```

前进用 [board_store.py](../scripts/board_store.py) advance，只能逐阶段。回退不是删除结论：已有 Evidence/Fact 保留，Candidate 状态按状态机重新处置。

## 8. 边界

- 同一 Intent 同一时刻只有一个租约持有者；不同 Intent 可由多个 worker 并发处理，唯一性由黑板锁内 CAS 与 fence 保证。
- `board_multiagent.py` 的 dispatch 仅是建议分配，不预留任务、不授予租约；没有跨机器队列或抢占式调度。
- 不判断漏洞；只保证动作可追溯、可重试、可停止。
- 不替代 Coverage、Evidence、Report Lint、Delivery 任一 Gate。
- 规则是确定性 JSON，不允许自然语言隐式规则。

字段与错误码见 [data-contracts.md](data-contracts.md) §20；事件见 [blackboard.md](blackboard.md)。
