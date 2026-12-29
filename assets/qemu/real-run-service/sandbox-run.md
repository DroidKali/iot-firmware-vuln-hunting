# 沙箱执行记录

> schema `sandbox-run/1.1`　·　工具 `sandbox_run.py 1.1`

| 项 | 值 |
|---|---|
| 模式 | `sandbox`（host_fallback=False） |
| 运行时 | `docker 29.10.2`（/usr/bin/docker） |
| 镜像 | `iot-fw/qemu:latest` |
| 退出码 | 未执行 |
| 耗时 | 36.844 s |
| 是否超时 | 是 |
| 结果 | 未成功 / 已拒绝 |

## 隔离参数

| 项 | 值 |
|---|---|
| 网络 | `none`（请求 `none`） |
| 根文件系统 | 只读 |
| 能力（cap-drop） | `--cap-drop=ALL` |
| no-new-privileges | 是 |
| 运行用户 | `65534:65534` |
| 内存 | `512m` |
| CPU | `1` |
| PID 上限 | `128` |
| tmpfs | `/tmp:rw,noexec,nosuid,size=64m` |
| 超时 | 28 s |
| 宿主机执行 | `forbidden` |

## 资源准入

| 项 | 值 |
|---|---|
| 决策 | `admitted`（code=—） |
| 策略 | `3b7ec7f137c8…`（来源 defaults） |
| 槽位 | 0 / 1（等待 0.0s） |
| 预算 | 1800.0 s（已用 0.035 s，剩余 1799.965 s） |
| 说明 | — |

## 挂载与指纹

| 挂载点 | 宿主机路径 | 只读 | sha256 |
|---|---|---|---|
| `/firmware` | `/root/iot-m4/fw` | 是 | `d8444226a4c5d5dcab347f63b185b2c2d88e296745b1246cc0433cdc4dca3dae` |
| `/out` | `/root/iot-firmware-vuln-hunting/assets/qemu/real-run-service` | 否 | — |

## 命令

```bash
/usr/bin/docker run --rm --name iotfw-sandbox-4419d1084749 --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges --user 65534:65534 --memory 512m --cpus 1 --pids-limit 128 --tmpfs /tmp:rw,noexec,nosuid,size=64m --tmpfs /var/tmp:rw,noexec,nosuid,size=64m -e TMPDIR=/tmp -v /root/iot-m4/fw:/firmware:ro -v /root/iot-firmware-vuln-hunting/assets/qemu/real-run-service:/out:rw --workdir /out --entrypoint /bin/sh iot-fw/qemu:latest -c '(sleep 8
while IFS= read -r line; do
  printf '"'"'%s\n'"'"' "$line"
  sleep 0.1
done <<'"'"'__IOT_EMU_SERIAL_INPUT_EOF__'"'"'
mount -t proc proc /proc
mkdir -p /var/run /var/log/nginx /var/lib/nginx /var/tmp /tmp
/sbin/ifconfig lo 127.0.0.1 netmask 255.0.0.0 up
sed -i '"'"'s#access_log /dev/null;#access_log /tmp/nginx-access.log;#'"'"' /etc/nginx/nginx.conf
sed -i '"'"'s#error_log /dev/null;#error_log /tmp/nginx-error.log;#'"'"' /etc/nginx/nginx.conf
/etc/init.d/php7-fpm start
sleep 1
echo __IOT_EMU_SERVICE_START_BEGIN__
/etc/init.d/nginx start
echo __IOT_EMU_SERVICE_START_RC__=$?
sleep 4
echo __IOT_EMU_LISTEN_BEGIN__
cat /proc/net/tcp
echo __IOT_EMU_LISTEN_END__
echo __IOT_EMU_PROCESS_BEGIN__
pids="$(pidof nginx 2>/dev/null || true)"
echo __IOT_EMU_PID__=$pids
for pid in $pids; do
  cmd="$(tr '"'"'\000'"'"' '"'"' '"'"' < /proc/$pid/cmdline 2>/dev/null || true)"
  echo "__IOT_EMU_PROC__=$pid $cmd"
done
for pid in $pids; do
  for fd in /proc/$pid/fd/*; do
    target="$(readlink "$fd" 2>/dev/null || true)"
    case "$target" in socket:*)
      echo "__IOT_EMU_SOCKET__=$pid $target"
      ;;
    esac
  done
done
echo __IOT_EMU_PROCESS_END__
echo __IOT_EMU_REQUEST_BEGIN__
/usr/bin/wget -S -T 5 -O /tmp/emu-http-body http://127.0.0.1/ 2>/tmp/emu-http-headers
echo __IOT_EMU_REQUEST_RC__=$?
echo __IOT_EMU_RESPONSE_HEADERS_BEGIN__
cat /tmp/emu-http-headers
echo __IOT_EMU_RESPONSE_HEADERS_END__
echo __IOT_EMU_RESPONSE_BODY_BEGIN__
cat /tmp/emu-http-body
echo __IOT_EMU_RESPONSE_BODY_END__
echo __IOT_EMU_ACCESS_LOG_BEGIN__
cat /tmp/nginx-access.log 2>/dev/null || true
echo __IOT_EMU_ACCESS_LOG_END__
echo __IOT_EMU_DONE__
__IOT_EMU_SERIAL_INPUT_EOF__
sleep 2) | timeout 26 qemu-system-mips -M malta -cpu 24Kc -m 512m -smp 1 -kernel /firmware/openwrt-19.07.2-malta-be-vmlinux.elf -drive if=ide,file=/firmware/rootfs-service9.img,format=raw -append '"'"'root=/dev/sda rw console=ttyS0,115200 init=/sbin/init ignore_loglevel panic=5'"'"' -netdev user,id=n0 -device e1000,netdev=n0 -display none -monitor none -serial stdio -no-reboot -snapshot > /out/serial.log 2> /out/qemu.stderr'
```

## 结果

- 退出码：`未执行`　耗时 `36.844 s`　超时：是
- stdout 0 字节，stderr 0 字节

## 备注

- 输出目录 /root/iot-firmware-vuln-hunting/assets/qemu/real-run-service 已 chmod 0700 并 chown 65534:65534，执行后恢复
- 固件目录含符号链接 3139 个，已跳过（不跟随、不计入清单哈希）
- 固件目录含非普通文件 8 个，已跳过（不计入清单哈希）
- 固件清单哈希覆盖 15351 个文件（按相对路径排序）
- 容器不注入任何宿主机环境变量（无凭据）；容器以 uid 65534:65534 运行，输出目录不放宽 other 权限，写入失败仍会如实记录 exit_code
- 超时后已删除可能残留的容器：iotfw-sandbox-4419d1084749
- 命令超过 28.0s 未结束，已被 kill（退出码 124）
- 输出目录权限已恢复：/root/iot-firmware-vuln-hunting/assets/qemu/real-run-service

