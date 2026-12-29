# 服务级仿真运行记录（RUN-PINEAPPLE-NGINX-001）

✅ **SUCCESS**　·　L4

| 项 | 值 |
|---|---|
| service | nginx |
| capability | L4 |
| network | user |
| listen | [{'proto': 'tcp', 'port': 80, 'process': 'nginx'}] |
| request | REQ-PINEAPPLE-NGINX-001 |
| response | 200 |
| failure | None |

## 观察

- 预期：nginx 经启动脚本常驻；guest 内监听 TCP/80；受控请求 REQ-PINEAPPLE-NGINX-001 返回 HTTP 200
- 实际：start_rc=0 listen=True request_rc=0 status=200 handler_trace=True

## 限制

- 使用 OpenWrt 19.07.2 Malta 通用内核，不是固件 ath79 厂商内核；不证明原机硬件、驱动或无线语义
- QEMU user-mode 网络位于 sandbox_run 的 --network none 容器内；请求只访问 guest loopback，不允许外网
- 未覆盖 NVRAM/配置变更（L5）、完整多进程/权限/启动顺序矩阵（L6）或危险 sink 端到端 PoC（L7）
- 把 /etc/inittab 控制台临时改为 /bin/sh 是自动化测试补丁，不代表固件原登录行为
- HTTP 200 只证明服务可达与处理入口被触发，不证明漏洞存在或输入到达危险 sink
- 目标 /index.php 不输出应用内容；HTTP/1.1 chunked 解码后的响应体为 0 字节，Access Log 中的 5 字节是线上 body 计数，不代表应用内容
- 端口响应必须在容器内验证；本计划不把 hostfwd 开放到宿主
- QEMU 在观察窗口结束时被沙箱终止；成功只覆盖窗口内已观察到的服务行为

---

监听与 HTTP 响应只证明服务可达；不证明输入到达危险 sink，也不证明漏洞成立。
