# openwrt-ubus-mcp: design and plan

## Shape
- Python 3.11+, the official `mcp` SDK, `httpx`. One package: `openwrt_ubus_mcp`.
- Talks to rpcd's JSON-RPC at `<router>/ubus`: `session login` → `ubus_rpc_session`, then
  `call` with that session. Re-login on `-32002` (access denied / expired).
- Transports: stdio (default) and streamable HTTP. HTTP binds 127.0.0.1 by default and
  requires a bearer token (`MCP_BEARER_TOKEN`); keep the Host-header check.
- Runs anywhere that can reach the router: a PC, a Pi, or a container. Not on the router
  itself (small routers don't have the RAM for Python).
- Config from env (`.env` git-ignored, `example.env` shipped).

## Router side (no root, no shell)
- A dedicated rpcd login (`mcp`) with only the ACL groups in `rpcd/acl.d/`.
- Phase 1 needs only `openwrt-ubus-mcp-read`. No `file`, no `rc`, no `exec`.

## Phase 1 tools (read-only)
| Tool | ubus |
|---|---|
| `router_info` | `system board`, `system info` |
| `interfaces` | `network.interface dump` |
| `dhcp_leases` | `luci-rpc getDHCPLeases` |
| `wifi_status` | `iwinfo devices` / `info` |
| `wifi_clients` | `iwinfo assoclist` |
| `firewall_config` | `uci get firewall` (zones, forwardings, rules, redirects) |
| `uci_show` | `uci get <config>` for network, dhcp, firewall, system, wireless |
| `system_log` | `log read` (last N lines, optional filter) |

**Redaction (must have tests):** any UCI option named `key`, `password`, `sae_password`,
`auth_secret`, `priv_key`, `private_key` or `psk` is replaced with `"***"` before it leaves
the server. Wireless keys must never appear in tool output or logs.

## Phase 2 tools (writes, each with rollback)
- `static_lease_add` / `static_lease_remove` (dhcp `host` sections)
- `port_forward_add` / `port_forward_remove` (firewall `redirect`)
- `firewall_rule_add` / `firewall_rule_remove` (firewall `rule`)
Flow for every write: `uci set/add/delete` → `uci apply {rollback: true, timeout: 30}` →
re-login and call `system board` → `uci confirm`. If the check fails, do nothing: the router
rolls back by itself when the timeout ends. Report what happened either way.
Interfaces, bridges and the WAN stay out of scope until the rest is proven.
ACL group `openwrt-ubus-mcp-write`: `uci` write on `dhcp` and `firewall` only, plus
`uci` `set/add/delete/apply/confirm/rollback/changes`.

## Tests
- Unit tests against a fake ubus (no router): login, session expiry, every tool's output
  shape, redaction, and the rollback flow (confirm on success, no confirm on failure).
- A live test script, opt-in by env var, run against a real router by hand.

## Release (later, Steve's OK only)
- gitleaks on every push; Docker image; PyPI; MCP Registry entry.
- No real addresses, hostnames, Tailscale details, tokens or hashes in the repo, ever.

## 0.3.0: admin override, and "connect this / close this" in one request

Schedule (Steve, 2026-12-08): **0.3.0 ships Tuesday 2026-12-15, 0.4.0 Tuesday 2026-12-22**. Work happens on the
`0.3.0` branch; `main` doesn't change before then.

- 0.3.0: the admin override, `exposed_ports`, enable/disable in place, README for key-only SSH, notebook.
- 0.4.0: `expose_service`, the DNS tool.

Goal (Steve, 2026-12-08): say "make a connection to this new service", "close this port" or
"make sure no one can log in to the router but us", and have it done without logging in to the
router. The everyday login stays as narrow as it is; more power comes only through a switch that
**the router enforces**.

### Admin override (build first)
- **The switch is a second rpcd login**, `mcp-admin`, with its own password and the ACL group
  `openwrt-ubus-mcp-admin`. `install.sh --admin` creates or updates it (on top of read + write);
  `uninstall.sh --user mcp-admin` removes it. The everyday `mcp` login never gets the admin group.
- **Server side:** admin tools exist only when `OPENWRT_ADMIN_PASSWORD` is set (user
  `OPENWRT_ADMIN_USER`, default `mcp-admin`). Unset means the tools aren't registered at all, and
  even if they were, rpcd would refuse them: two keys, and the router holds the real one.
- `uninstall.sh` removes the shared ACL file only when no login still uses an openwrt-ubus-mcp
  group, so switching admin off never strips the everyday login.
- Admin ACL: read `uci` dropbear and rpcd; `file stat` on `/etc/dropbear/authorized_keys` only
  (the one `file` call in the project: it learns whether keys exist, never their content);
  write `uci` dropbear and wireless.
- **Tools**
  - `security_audit` (read): root password set (an empty-password root login is tried and must
    fail), SSH (password login, root password login, interface, authorized keys present), Wi-Fi
    (encryption, WPS, password length: never the value), rpcd logins and their groups, and who can
    reach router management (WAN rules, lan allow/block rules). Findings with a severity each.
  - `ssh_key_only` (write): PasswordAuth and RootPasswordAuth off on every dropbear instance.
    Refused when no authorized keys exist, so it can't lock SSH out.
  - `wifi_harden` (write): WPA2 → WPA2/WPA3 mixed (`sae-mixed`) and WPS off, per AP interface.
    Kept mixed so WPA2-only devices (the Pi, ESP32s) stay connected. A longer settle, since the
    radio restarts; if the server's host loses Wi-Fi the check fails and the router rolls back.
- **Not in the first version:** changing the root password (`luci setPassword` is not UCI, so it
  has no rollback) and changing the Wi-Fi password (the server's host is on that Wi-Fi). Both need
  their own design.
- Redaction stays on for everything, including rpcd password hashes.

### Then
- ~~`exposed_ports`~~ done (unreleased): everything reachable from WAN and why (forwards, WAN accept
  rules, zone policy), each marked made-by-server or OpenWrt default; disabled entries listed apart.
- ~~Enable/disable in place~~ done (branch 0.3.0): `port_forward_set_enabled`, `firewall_rule_set_enabled`;
  several in one change; LuCI-made entries need `force=true`.
- `expose_service` (write): static lease if needed + forward, one change, auto-probing
  `dest_ip:dest_port`.
- A DNS tool for dnsmasq `address` entries (e.g. the `*.lab.internal` wildcard).
