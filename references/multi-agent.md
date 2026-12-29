# 多 Agent 协同：派单、租约、合并与覆盖汇总

多 Agent 只做三件事：把独立任务分给不同 worker、用黑板租约阻止重复执行、把各分片产物可审计地合并。它不调用模型做安全判断，也不替代 Evidence、Coverage、Report Lint 或 Delivery Gate。

实现入口是 [`board_multiagent.py`](../scripts/board_multiagent.py)，租约与结果回写仍由 [`board_scheduler.py`](../scripts/board_scheduler.py) 和 [`board_store.py`](../scripts/board_store.py) 负责。

## 1. 协议

### 1.1 静态分片

1. Coordinator 读取 `02-tiering.json` 的 `shards`。每个 shard 是一个独立工作单元。
2. 每个 worker 只写自己的 `20-findings-candidates.<shard>.jsonl` 或 `.json`，不得直接写最终的 `20-findings-candidates.jsonl`。
3. 合并器只在所有 shard 产物齐全且可解析后生成最终候选文件。缺分片或坏分片时退出 3，不生成“看起来完整”的合并结果。

### 1.2 动态任务

1. `board_scheduler.py plan --write` 从 Fact 生成 Intent。
2. `board_multiagent.py dispatch` 把 READY Intent 作为**建议分配**给 worker。dispatch 不写黑板、不授予租约，重复派单是允许的。
3. 每个 worker 必须独立调用 `board_scheduler.py claim`。黑板锁内的 CAS 使同一 Intent 只有一个 worker 成功；`lease_id` 与 `fence` 随 attempt 单调且永不复用。
4. 长任务用 `heartbeat --lease-id` 续租。租约过期后可 `reclaim`，旧 token 永久失效；旧 attempt、旧 lease 或错误 worker 的迟到结果在写入任何 Evidence/Fact 前被拒绝。
5. worker 只把 `scheduler-result/1.1` 交给 `complete`。结果必须带回当前 worker、attempt 与 lease_id。

### 1.3 合并与覆盖

- 合并按 `file` 加位置去重：优先 `offset`，其次 `line`，其次 `function`；三者都没有时按候选自身保留，不把未知位置硬合并。
- 同一位置的候选按置信度保留一条，其余 ID 与它们已有的 `dupes` 写入胜出候选的 `dupes`。
- 同一候选 ID 在不同分片内容一致时视为重复；内容不同时报 `CANDIDATE_ID_CONFLICT`，拒绝静默覆盖。
- 覆盖汇总分别统计调度任务与分片产物完成度。任务覆盖率不是漏洞覆盖率，分片完成也不代表每个文件都审过；最终文件覆盖仍由 `coverage_gate.py` 判定。

置信度比较取显式 `confidence` 与 `status` 的较高档：

| 显式 confidence | status | 档位 |
|---|---|---:|
| `confirmed` | `confirmed` | 7 |
| `validated` | `validated` | 6 |
| `high` | `pending_dynamic_validation` | 5 |
| `medium` | `pending_static_analysis` | 4 |
| `candidate` | `hypothesis` | 3 |
| `low` | `blocked_by_environment` / `not_reproduced` | 2 |
| `hypothesis` | `not_applicable` / `not_found` | 1 |

同档时按 shard ID、候选 ID 升序稳定决胜，并在合并报告写 `deterministic-tie-break`。

## 2. 最小并行场景

两个 worker 共享一个黑板，各自领取不同 Intent；第三个 Intent 用于验证并发竞争。

```bash
python scripts/board_scheduler.py plan \
    --workspace fw-audit/$TARGET/board --write
python scripts/board_multiagent.py dispatch \
    --workspace fw-audit/$TARGET/board \
    --worker agent-a --worker agent-b \
    --out fw-audit/$TARGET/30-dispatch.json
python scripts/board_scheduler.py claim \
    --workspace fw-audit/$TARGET/board \
    --intent I-0123456789ab --worker agent-a \
    --policy fw-audit/$TARGET/sandbox-policy.json --lease-seconds 900
python scripts/board_scheduler.py claim \
    --workspace fw-audit/$TARGET/board \
    --intent I-abcdef012345 --worker agent-b \
    --policy fw-audit/$TARGET/sandbox-policy.json --lease-seconds 900
python scripts/board_scheduler.py heartbeat \
    --workspace fw-audit/$TARGET/board \
    --intent I-0123456789ab --worker agent-a \
    --lease-id L-1-0123456789abcdef0123456789abcdef --lease-seconds 900
```

worker 完成执行后，各自写 `scheduler-result/1.1`，再调用：

```bash
python scripts/board_scheduler.py complete \
    --workspace fw-audit/$TARGET/board \
    --intent I-0123456789ab \
    --result fw-audit/$TARGET/results/I-0123456789ab.json
```

静态分片合并与覆盖汇总：

```bash
python scripts/board_multiagent.py merge \
    --tiering fw-audit/$TARGET/02-tiering.json \
    --shards-dir fw-audit/$TARGET/shards \
    --out fw-audit/$TARGET/20-findings-candidates.jsonl \
    --report fw-audit/$TARGET/20-findings-merge.json
python scripts/board_multiagent.py coverage \
    --workspace fw-audit/$TARGET/board \
    --merge-report fw-audit/$TARGET/20-findings-merge.json \
    --out fw-audit/$TARGET/30-multiagent-coverage.json
```

合并输出是 `candidates/1.0` envelope，即使路径仍使用 `.jsonl` 后缀也由 Coverage Gate 按 envelope 解析。最终报告仍需执行完整的 `phase5_gate.py --profile strict`。

## 3. 结果状态

`board_multiagent.py coverage` 输出：

- `tasks.status`：`empty` / `in-progress` / `partial` / `complete`。`partial` 表示所有任务已结束但存在 failed 或 cancelled。
- `tasks.by_status`、`tasks.by_outcome`、`tasks.unfinished`：逐任务对账，未结束项保留 worker 与依赖状态。
- `workers`：按 worker 汇总 claimed / done / failed / cancelled 数量。
- `shards`：来自合并报告的 complete / missing / invalid 分片数；缺失时整体为 `incomplete`。
- 顶层 `status`：`complete` 仅表示调度任务与已提供分片都完成，不表示漏洞审计通过。

## 4. 边界

- 黑板锁只覆盖同一主机、同一工作区的本地文件系统；不是分布式队列，不提供跨机器互斥。
- dispatch 是咨询性分配，不预留任务；最终唯一性只由 `claim` 的 CAS 与租约保证。
- 不抢占正在执行的 worker；只有租约过期后才能 reclaim。
- 合并只消费本地候选文件，不执行目标、不产生动态证据，也不把候选升级为 confirmed。
- 当前自检覆盖并发 claim、迟到结果、冲突合并与缺分片 fail-closed；尚未在真实多机集群或网络文件系统上验证。
