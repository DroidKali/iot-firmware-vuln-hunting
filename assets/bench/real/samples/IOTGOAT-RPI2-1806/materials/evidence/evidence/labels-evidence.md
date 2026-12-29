# L-IOTGOAT-001 evidence

- Sample: OWASP IoTGoat v1.0, Raspberry Pi 2 sysupgrade image.
- Upstream artifact: `IoTGoat-raspberry-pi2-sysupgrade.img`, SHA-256 `4d8d4b3edc4ad98b59965ca011b77cf9074b7756eccb8045d49a7501cca4be97`.
- The extracted file `usr/lib/lua/luci/controller/iotgoat/iotgoat.lua` exposes `webcmd()` at line 11.
- `local cmd = http.formvalue("cmd")` at line 12 reads unvalidated HTTP input.
- `local fp = io.popen(tostring(cmd).." 2>&1")` at line 14 passes that value directly to a shell command.
- OWASP describes IoTGoat as deliberately insecure firmware: <https://github.com/OWASP/IoTGoat/blob/a42df0ef9b1e3b69fda7253edccec3a1697bc949/README.md>.
- Independent researcher write-up (MrWQ, 2022-07-20, commit `1d1699053183e1e67b0d36fce6fb1f94edf2a3c4`) reproduces `admin/iotgoat/webcmd` and illustrates `cmd` executing system commands: <https://github.com/MrWQ/vulnerability-paper/blob/1d1699053183e1e67b0d36fce6fb1f94edf2a3c4/bugs/%E7%B3%BB%E5%88%97OWASP_IoTGoat_%E5%9B%BA%E4%BB%B6%E6%BC%8F%E6%B4%9E%E6%8C%96%E6%8E%98_03.md>.
- This benchmark label uses the independent upstream/source verification; it does not claim a new two-person human review.

Expected source line:

```lua
local fp = io.popen(tostring(cmd).." 2>&1")
```
