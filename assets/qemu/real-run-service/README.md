# 真实固件 nginx 服务级运行记录（Malta / MIPS BE）

本目录保存一次真实固件服务级验证：OpenWrt rootfs 经 QEMU Malta 启动到
`/sbin/init`，由固件原 `/etc/init.d/nginx` 脚本拉起 nginx，随后在 guest 内
通过 loopback 发起受控 HTTP 请求，并采集监听、响应与服务端 Access Log。
该记录支持 **L3（服务进程启动）与 L4（监听、请求、响应及服务处理 Trace）**，
不是漏洞成立或可利用证明。

## 输入与版本

| 对象 | 值 |
|---|---|
| 固件 | Hak5 WiFi Pineapple Nano 2.7.0 / OpenWrt 19.07.2；sha256 `c69629ef90c715600e09f22ef12732c593f886db3b0ed145f549de551c48f79d` |
| SquashFS | sha256 `3a4ca5579281d7f4c0da79479a0915e048cfb0c49b8966bdfb4eca041b968dae` |
| 补丁后 rootfs 目录 | 1,901 文件 / 42,147,229 字节；清单 sha256 `55255a3b003ab24f3c544c912936cc764dbe3d013e6059d9f2e581baca46d7da` |
| ext2 镜像 | 168 MiB；sha256 `c8af70568f40a49d89bd41854bec4be21f7cb62e6d5c40dab3f7710f9237b409` |
| Malta 通用内核 | `openwrt-19.07.2-malta-be-vmlinux.elf`；sha256 `de20f4cbb6df11d17058a3fb836b788bae6b4137e9d19df50b3ddd3652e3b7bc` |
| nginx 二进制 | `/usr/sbin/nginx`；sha256 `101112ec4e5b8f4808b4f285e54ae8e0bbeb61a39f1fd2acaf0f4a2692de5ed9` |
| 执行镜像 | `iot-fw/qemu:latest`；image id `sha256:bc01391a65544a28f4e4c3c3ed1ca73fda9f2b2e4dbf595d9b58d75fa3c90d7b` |
| 镜像内 QEMU | 7.2.22；`qemu-system-mips -M malta -cpu 24Kc` |

固件、rootfs 与镜像二进制不纳入仓库；上表哈希和命令用于复现。运行记录中的
artifact 路径均相对于本目录。

## 镜像与运行时补丁

这些补丁均记录在 `service-case.json` 与 `emulation-run-record.json` 中：

1. 移除镜像副本中 `/etc/modules-boot.d` 与 `/etc/modules.d` 的厂商模块清单，
   避免通用 Malta 内核加载重复导出符号而 panic。
2. 把 `/etc/inittab` 的 `askconsole` / `askfirst` 从 `/bin/login` 改为 `/bin/sh`，
   仅用于自动化串口控制，不代表原机登录行为。
3. 运行时把 nginx 的 `access_log` / `error_log` 从 `/dev/null` 改到 `/tmp`，
   用于采集服务处理 Trace。
4. 在 nginx 前启动固件原 `/etc/init.d/php7-fpm`，使 `/index.php` 返回 HTTP 200。

## 结果

- 目标服务 `/etc/init.d/nginx start` 返回 0，PID 为 nginx **master** 进程。
- guest 内 `/proc/net/tcp` 出现 `0.0.0.0:80` 的 `LISTEN`，进程为 nginx。
- guest 内 `/usr/bin/wget` 请求 `http://127.0.0.1/` 返回 `HTTP/1.1 200 OK`。
- nginx Access Log 记录同一请求：`"GET / HTTP/1.1" 200 5`。
- `service-trace.jsonl` 将 service-start、network-listen、request、response 与
  service-handler 事件绑定到同一 `request_id`。
- 记录结论为 `status=SUCCESS`、`capability_level=4`；本次新增证明 L3/L4，
  L5/L6/L7 保持未验证。

响应体为 **0 字节**；HTTP 状态来自 wget 响应头和 nginx Access Log，不把空响应体
解释为应用具体内容。`response.headers`、`response.body`、`listen.txt` 与
`process.txt` 已去除串口命令回显。

## 成功命令

以下命令在仓库根目录执行；`--out` 不可见时先创建目录，工具也会自动建立。

```bash
python3 scripts/emu_service.py \
  --plan assets/qemu/real-run-service/plan.json \
  --case assets/qemu/real-run-service/service-case.json \
  --out assets/qemu/real-run-service \
  --image iot-fw/qemu:latest \
  --timeout 28 \
  --boot-wait 8
```

该命令只通过 `scripts/sandbox_run.py` 启动容器内 QEMU，不改用宿主机执行固件。
`--boot-wait` 若省略，则读取 case 的 `boot_wait_seconds`。

## 判据与限制

- **L3 判据**：固件服务启动脚本成功，目标进程在 guest 内运行，PID 与完整启动
  命令可观察；仅有 shell prompt 不算。
- **L4 判据**：guest 内监听、受控客户端请求、响应状态与服务端处理 Access Log
  同时存在，并通过同一 `request_id` 形成 Trace。
- 使用 Malta 通用内核而非固件 ath79 厂商内核；不证明原机硬件、驱动、无线行为，
  也不能据此断言厂商内核在原机上不可启动。
- 未覆盖 NVRAM/配置状态（L5）、完整多进程/IPC/权限/启动顺序矩阵（L6）或危险
  sink 端到端 PoC（L7）。
- L4 只证明服务处理入口可达；危险 sink 到达、输入可控与漏洞成立属于 L7，
  必须由独立 PoC 和 Evidence 判据支持。
