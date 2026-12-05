# Changelog

## 0.1.1 — 2026-12-05

- Fixed: README images and links on PyPI. They were relative to the repository, which PyPI can't
  resolve; they are now absolute URLs, and a test keeps them that way.

## 0.1.0 — 2026-12-05

First release.

- Read tools: `router_info`, `interfaces`, `dhcp_leases`, `wifi_status`, `wifi_clients`, `firewall_config`,
  `uci_show`, `system_log`, `pending_changes`.
- Write tools, preview first and applied only with `confirm: true`: static leases, port forwards and
  firewall traffic rules, add and remove.
- Every change is applied with UCI's rollback timer, checked with a fresh login after a settle delay
  (`OPENWRT_SETTLE_SECONDS`, default 5), and only then confirmed. A failed check leaves the router to roll
  the change back; the server watches until it has and reports `rolled_back`.
- Router-side ACL (`rpcd/acl.d/openwrt-ubus-mcp.json`) and an idempotent installer (`rpcd/install.sh`,
  read-only unless `--write`) with `rpcd/uninstall.sh`.
- Secret redaction by option name and by value, in tool output and logs.
- stdio and streamable HTTP with a bearer token; Docker image with a read-only filesystem.
- Tested live on OpenWrt 25.12.6 (a real router) and 24.10.8 (a KVM virtual machine).
- `uci_show` answers with no sections, not an error, for a config the router doesn't have
  (e.g. `wireless` on a router without Wi-Fi).
