# Changelog

## 0.3.0 — 2026-12-15

- Fixed: over HTTP, a bare name in `MCP_HTTP_ALLOWED_HOSTS` now matches a Host header with no port.
  Behind a reverse proxy on port 80/443 the proxy sends `name`, not `name:port`, and the server refused it
  (421). `name:port` entries still match exactly. The README has a new "Behind a reverse proxy" section.
- `security_audit` adds `ssh_keys_note` when keys are installed: it can see only that the key file isn't
  empty, not the key types or whether dropbear accepts them. Only a real key login proves a key works.
- New: `port_forward_set_enabled` and `firewall_rule_set_enabled`. Turn entries on or off through the
  `enabled` option, so nothing is deleted and turning one back on restores it exactly. `names` takes
  several, applied as one change with one rollback window. Entries already in the wanted state are left
  alone (`no_change`). Ones this server didn't make (LuCI, OpenWrt defaults) need `force=true`.
- New: `exposed_ports` (read, everyday login): what the upstream network can reach, from the firewall
  config. Port forwards, rules accepting from WAN, and WAN zone policies, each marked `made_by_server`
  or `openwrt_default`. Disabled entries are listed separately. Findings skip OpenWrt's default rules.
- New: the admin override, a second rpcd login (`install.sh --admin`, user `mcp-admin`) with its own
  ACL group. The server offers its tools only while `OPENWRT_ADMIN_PASSWORD` is set, and the router
  refuses them to the everyday login either way.
  - `security_audit`: root password set, SSH password logins and keys, Wi-Fi encryption, WPS and
    password length (never the password), the router's logins, management rules.
  - `ssh_key_only`: SSH password logins off. Refused when no key is installed, and applies only with
    `key_login_tested=true`: a key file can exist that the router won't take (seen live: ed25519 on a
    small-flash dropbear build), and the rollback can't catch an SSH lockout.
  - `wifi_harden`: WPA2 → WPA2/WPA3 mixed and WPS off, with a longer settle for the radio restart.
- Fixed: `uninstall.sh` removed the shared ACL file whenever it removed a login. It now keeps it while
  another login still uses it, so removing `mcp-admin` leaves the everyday login working.

## 0.2.0 — 2026-12-08

- New: optional connectivity probes (`OPENWRT_PROBES`). After the fresh-login check, the server
  opens a TCP connection to each `host:port` target before it confirms a change. The whole set
  shares one deadline (`OPENWRT_PROBE_DEADLINE`, default 8 s), which must end at least 10 s before
  the rollback timeout. A probe that fails, or hasn't connected by the deadline, leaves the change
  unconfirmed, and the router rolls it back.
- New: the probes also run once before a change is applied. If one already fails, nothing is
  applied and the tool returns `not_applied`.
- Docs: the README says plainly that the checks only test paths the server's host can see.
- Thanks to krotname on the OpenWrt forum, who asked what happens when management still works
  but a forwarding rule breaks client access, and suggested one deadline for the whole probe set
  rather than a timeout per host.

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
