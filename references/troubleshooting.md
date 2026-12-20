# 常见失败与排错

排错先判断失败层：输入、提取、覆盖、证据、门禁、报告。不要用「环境问题」概括所有失败。

## 1. 提取失败

| 现象 | 可能原因 | 处理 |
|---|---|---|
| unsquashfs 报坏超级块 | 偏移不对/镜像有头部 | 用 binwalk-ng 找偏移，再指定 offset |
| UBI 解出空 | 没先分离 volume | 先 ubireader 分离，再解 UBIFS |
| JFFS2 端序错 | 大小端判断反了 | 用 file/头部确认端序 |
| rootfs 缺 /bin | 只解出部分分区 | 查分区表，逐分区解 |
| 熵 >7.9 | 加密或强压缩 | 记录阻塞，不硬解 |
| 工具不存在 | 环境缺能力 | 记限制，按 atomic-capabilities §11 降级 |

所有尝试写进 extraction attempts，包含命令、退出码、产物、错误。

## 2. 覆盖不足

| 门禁信息 | 含义 | 修复 |
|---|---|---|
| CHECK_FAILED + T1 | T1 文件没结论 | 回 Phase 3 补审 |
| G1 | 声明未勾 | 补勾或自动重总结 |
| G2 | 计划未声明 | 补充分片或书面 waiver |
| G3 | 勾选无结论 | 补结论 |
| STAGE_* | 阶段状态不对 | 补阶段产物或修 stages 文件 |
| LAYER1_* | 扫描不完整 | 补扫或逐条 waiver |

覆盖率不够时不要改阈值；阈值只能收紧，不能为了过门禁放宽。

## 3. 候选解析失败

| 现象 | 原因 | 处理 |
|---|---|---|
| CAND_PARSE_ERROR | JSONL 某行非法 | 看报告的行号/原因/片段修 |
| CAND_INPUT_INVALID | 缺文件、schema 不识别、无 envelope | 用 candidates/1.0 envelope |
| 空清单失败 | 没有 --allow-empty-candidates | 真空才加；有候选就补 |
| legacy-text 模式 | 用了旧文本行 | 正式交付改结构化 |

解析失败不会被静默跳过；报告里有「候选文件解析失败」表。

## 4. 证据被拒

| 错误码 | 含义 | 处理 |
|---|---|---|
| EVIDENCE_REQUIRED | 没有证据 | 补证据 |
| EVIDENCE_SCHEMA_REQUIRED | 不是 evidence/1.1 | 升级证据格式 |
| RUN_ID_MISMATCH | 证据与候选不同 run | 用同一次运行重采 |
| FIRMWARE_MISMATCH | 固件哈希不一致 | 确认镜像没换 |
| TARGET_HASH_REQUIRED | 缺 target_sha256 | 补目标二进制哈希 |
| CONFIRM_CRITERION_TYPE | 证据类型不支撑判据 | 换对应类型证据 |
| CONFIRM_CRITERION_SEMANTICS | 缺 kind/details | 补路径、来源、sink、argv |
| CONFIRM_ARTIFACT_MISSING | 缺产物 | 补 Trace/CFG/请求记录 |
| CONFIRM_ARTIFACT_UNVERIFIABLE | 产物找不到或越界 | 检查 artifact_root 与路径 |
| EVIDENCE_REVOKED/EXPIRED/CONFLICT | 证据失效 | 重采或裁决 |

不要用一条证据硬凑三个判据；状态机会拒绝。

## 5. 沙箱与仿真

| 现象 | 原因 | 处理 |
|---|---|---|
| 退出 3 | 没有 docker/podman | 安装运行时或改用有运行时的机器；不得回退宿主机 |
| 退出 4 | 策略拒绝/host 未授权 | 检查 --mode、--i-understand-host-risk、路径重叠 |
| 退出 5 | 资源准入失败 | 放宽策略或减少并发；不得绕过 |
| 超时 124 | 预算耗尽 | 提高 timeout 或缩小命令；记录未结论 |
| QEMU 起不来 | 内核格式/架构/machine 不匹配 | 检查 kernel、arch、machine |
| Qiling 加载失败 | 动态加载器/ABI 不支持 | 换静态目标或记录 blocker |
| 端口通但请求失败 | 服务未真正启动 | 降级为 L3 未达 L4 |

仿真失败要写 EmulationResult 的 failure/limitations，不得只写「环境问题」。

## 6. 门禁与报告

| 现象 | 原因 | 处理 |
|---|---|---|
| phase5 退出 2 | 参数错误/报告不可读 | 检查 --report 与 -- 后参数 |
| lint 失败 | 缺区块/状态词/证据定位 | 按 [report-lint.md](report-lint.md) 修 |
| coverage 失败 | 覆盖或证据不足 | 回对应阶段补 |
| REPORT_CHANGED_DURING_PHASE5 | 报告在流程中被替换 | 用同一份报告重跑 |
| delivery BLOCKED | 上游未过 | 先修 lint/coverage |
| V4 | 同一 CVE 在两处 | 移动而非复制 |

## 7. 黑板与调度

| 现象 | 原因 | 处理 |
|---|---|---|
| EVENTS_CORRUPT | 中间行损坏 | 从备份恢复或重建；不得跳过 |
| HASH_MISMATCH | 事件被改 | 查篡改点，重建日志 |
| STALE_LEASE | 旧租约/旧 attempt | 重新 claim，旧 token 永久失效 |
| LEASE_EXPIRED | 心跳超时 | reclaim 后重新领取 |
| DEPENDENCY_CANCELLED | 依赖被取消 | 改规则或取消下游 |
| RESULT_VERSION_UNSUPPORTED | 用了 scheduler-result/1.0 | 升级到 1.1 |
| RESULT_NO_OUTPUT | 成功结果没有证据/事实 | 补输出或改状态 |

## 8. 文档与测试

| 现象 | 原因 | 处理 |
|---|---|---|
| 第 14 组失败 | 文档命令 flag 不存在 | 对照 --help 修文档 |
| 第 32 组 POSIX 失败 | 跳过数与 Windows 不同 | 断言要接受 pass+skip，不硬编码单一平台 |
| exec_paths unclassified | 新脚本没登记 | 在 KNOWN 加分类 |
| 链接 404 | 文档改名 | 修相对链接 |

## 9. 何时停止

- 授权不清；
- 镜像哈希变化；
- 隔离不可用且无 host 授权；
- 证据无法复核；
- 两轮门禁仍不过且无 waiver；
- 预算耗尽但覆盖未达标。

停止时报告：做到哪、缺什么、为什么、下一步需要谁决定。
