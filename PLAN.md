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
