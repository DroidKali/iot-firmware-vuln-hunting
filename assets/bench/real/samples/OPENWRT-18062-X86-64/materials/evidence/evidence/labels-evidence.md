# CVE-2019-25015 evidence

- Advisory: <https://openwrt.org/advisory/2019-11-05-1>.
- CVE description: LuCI in OpenWrt 18.06.0 through 18.06.4 allows stored XSS via a crafted SSID.
- Fix commit: <https://github.com/openwrt/luci/commit/bc17ef673f734ea8e7e696ba5735588da9111dcd> (2019-11-05, Jo-Philipp Wich).
- Vulnerable OpenWrt 18.06.2 file `usr/lib/lua/luci/model/cbi/admin_network/wifi_add.lua` line 19 interpolates `http.formvalue("join")` without `util.pcdata`.
- Vulnerable OpenWrt 18.06.2 file `usr/lib/lua/luci/view/admin_network/iface_overview_status.htm` line 86 passes the dynamic interface label directly to `E('small', {}, ...)`; the fix wraps it in an array so it is inserted as a text child.
- Fixed OpenWrt 18.06.5 contains `util.pcdata(http.formvalue("join"))` at `wifi_add.lua` line 20 and the array-wrapped child at `iface_overview_status.htm` line 86.
- The 18.06.5 artifact is therefore a targeted hard negative for this vulnerability, not a claim that the whole firmware has no vulnerabilities.
