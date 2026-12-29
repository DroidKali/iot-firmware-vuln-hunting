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

## 从原始固件重建输入

以下步骤只提取与准备输入，不执行固件代码。需要 `unsquashfs`、`mke2fs`
与 `e2fsck`；先在受控工作目录执行。路径是本次复现使用的示例。

```bash
FW=/path/to/upgrade-2.7.0.bin
WORK=/path/to/iot-m4/fw
ROOTFS="$WORK/rootfs-service9"
SQUASHFS="$WORK/rootfs.squashfs"
mkdir -p "$WORK"

# 1. 核对原始固件；SquashFS 位于 offset 0x18657c，大小 13,619,288 字节。
sha256sum "$FW"
dd if="$FW" of="$SQUASHFS" bs=1 skip=$((0x18657c)) count=13619288 status=none
sha256sum "$SQUASHFS"

# 2. 解包出可写副本。
unsquashfs -no-progress -d "$ROOTFS" "$SQUASHFS"

# 3. 移除厂商模块清单，并让串口控制台直接进入 shell；空目录保留。
rm -f "$ROOTFS"/etc/modules-boot.d/* "$ROOTFS"/etc/modules.d/*
sed -i \
  -e 's#^\([0-9]\+:::askconsole:\)/bin/login#\1/bin/sh#' \
  -e 's#^\([0-9]\+:::askfirst:\)/bin/login#\1/bin/sh#' \
  "$ROOTFS/etc/inittab"

# 4. 构建整盘 ext2；不需要 loop mount。
truncate -s 168M "$WORK/rootfs-service9.img"
mke2fs -q -F -t ext2 -b 4096 -d "$ROOTFS" "$WORK/rootfs-service9.img"
e2fsck -fn "$WORK/rootfs-service9.img"
```

再把匹配 OpenWrt 19.07.2 Malta BE 的 `openwrt-19.07.2-malta-be-vmlinux.elf`
放入 `$WORK`；它的 hash 必须与上表一致。它不是从厂商固件中提取的 ath79 内核。
在命令行运行阶段，`service-case.json` 还会把 nginx 的 access/error log 临时改到
`/tmp`，并在 nginx 前启动固件原 `/etc/init.d/php7-fpm`；这些修改不会写回输入
镜像。

`mke2fs` 的 UUID、inode 布局和时间戳会使重建镜像的 hash 与本次不同；此时应重新
运行 `emu_plan.py`，生成绑定新 hash 的计划和新运行记录，不能沿用本次记录的 hash。

## 生成计划与运行

从本仓库根目录执行：

```bash
python3 scripts/emu_plan.py \
  --rootfs "$ROOTFS" \
  --kernel "$WORK/openwrt-19.07.2-malta-be-vmlinux.elf" \
  --firmware-root "$WORK" \
  --image-out "$WORK/rootfs-service9.img" \
  --init /sbin/init \
  --network user \
  --timeout 28 \
  --machine malta --cpu 24Kc \
  --run-id RUN-PINEAPPLE-NGINX-001 \
  --intent-id INTENT-M4-NGINX-001 \
  --firmware-sha256 c69629ef90c715600e09f22ef12732c593f886db3b0ed145f549de551c48f79d \
  --json assets/qemu/real-run-service/plan.json

python3 scripts/emu_service.py \
  --plan assets/qemu/real-run-service/plan.json \
  --case assets/qemu/real-run-service/service-case.json \
  --out assets/qemu/real-run-service \
  --image iot-fw/qemu:latest \
  --timeout 28 \
  --boot-wait 8
```

第二条命令只通过 `scripts/sandbox_run.py` 启动容器内 QEMU；`--boot-wait` 若省略，
则读取 case 的 `boot_wait_seconds`。`--check` 可先用于离线核对 case 与计划。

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
解释为应用具体内容。该样例的 `/index.php` 不输出内容；HTTP/1.1 使用 chunked 传输，
wget 解码后保存 0 字节，Access Log 的 `5` 是 nginx 记录的线上 body 字节数，
不等同于解码后的应用响应体。`response.headers`、`response.body`、`listen.txt`
与 `process.txt` 已去除串口命令回显。

## 判据与限制

- **L3 判据**：固件服务启动脚本成功，目标进程在 guest 内运行，PID 与完整启动
  命令可观察；仅有 shell prompt 不算。
- **L4 判据**：guest 内监听、受控客户端请求、响应状态与服务端处理 Access Log
  同时存在，并通过同一 `request_id` 形成 Trace。
- 使用 Malta 通用内核而非固件 ath79 厂商内核；不证明原机硬件、驱动、无线行为，
  也不能据此断言厂商内核在原机上不可启动。
- 本次只实现并验证了 **QEMU 全系统**服务级路径；Qiling 分支仍只覆盖单二进制 /
  单 applet 的 L1/L2，不覆盖 init、procd、nginx 常驻或网络服务。
- 未覆盖 NVRAM/配置状态（L5）、完整多进程/IPC/权限/启动顺序矩阵（L6）或危险
  sink 端到端 PoC（L7）。
- L4 只证明服务处理入口可达；危险 sink 到达、输入可控与漏洞成立属于 L7，
  必须由独立 PoC 和 Evidence 判据支持。
