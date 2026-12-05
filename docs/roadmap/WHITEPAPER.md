# Safe AI-Assisted Management of OpenWrt Router Fleets

*Roadmap document. Sections 1–5 describe openwrt-ubus-mcp as built and tested. Section 6 is the planned fleet design.*

## Abstract

An AI assistant can manage OpenWrt routers safely when two conditions hold: the router itself limits what can be changed, and the router undoes any change that breaks access. openwrt-ubus-mcp is a Model Context Protocol (MCP) server that connects an assistant to a router's ubus interface without SSH or a shell.

- **Limited login.** A dedicated rpcd login restricts it to reading status and changing DHCP and firewall settings.
- **Safe changes.** Every change is previewed and confirmed by a person, then applied under OpenWrt's rollback timer. It is committed only after a fresh login proves the router still answers.
- **Tested.** 122 automated tests pass. On a TL-WA801ND v5 running OpenWrt 25.12.6, the router reverted an unconfirmed change on its own after 30 s in 4 of 4 runs, and the same tests pass on OpenWrt 24.10.8 in a virtual machine.
- **A finding along the way.** Testing uncovered an undocumented rpcd behavior that would otherwise mislead a client about whether a rollback happened.

This paper describes the design and the test results, and how the same safety model extends to a fleet of routers managed from one console.

## 1. Background

Small routers in the field are usually managed one at a time through a web page. Existing AI tools reach them over SSH, through software installed on the router, or read-only.

**Consumer routers in the field.** Sites often grow a scattering of inexpensive routers and access points, each configured by hand through its own web page. Stock firmware offers no programmable interface, vendors stop updating older models, and there is no shared inventory or health view.

**OpenWrt.** OpenWrt is an open-source Linux distribution for routers and supports many consumer models. Hardware limits matter: devices with 4 MB of flash and 32 MB of RAM no longer get current releases, so 8 MB flash and 64 MB RAM is the practical minimum.

**ubus and rpcd.** Inside OpenWrt, services talk over [ubus](https://openwrt.org/docs/techref/ubus), a small message bus. [rpcd](https://openwrt.org/docs/techref/rpcd) exposes ubus over HTTP as JSON-RPC at `/ubus`, which is also how the LuCI web interface works. ACL files restrict each rpcd login to the ubus objects, methods and configuration files it may use. The router enforces these limits, not the client.

**Existing MCP servers for OpenWrt** take three broad approaches, and the most developed of them cover far more of the router than this one does:
- **SSH-based:** some log in over SSH and run commands, which gives an AI assistant broad control, up to root.
- **Software on the router:** others install their own daemon or REST API on the router. Some of these add a policy engine, an audit log and rollback-armed changes.
- **Read-only:** some are read-only by design.

What sets openwrt-ubus-mcp apart is narrower: **nothing is installed on the router, there is no SSH at all, and the limits are enforced by stock rpcd.** Rollback on its own is not unique.

## 2. Design of openwrt-ubus-mcp

The server is a thin, testable Python layer between the assistant and rpcd. The router's own ACL decides what it may do.

**Components.** A Python 3 package built on the official MCP SDK serves tools over stdio or streamable HTTP. HTTP binds to a chosen private address and requires a bearer token. The server runs on a separate host, not on the router, because small routers lack the memory for Python. In testing it ran in a read-only container with no added Linux capabilities, reachable only over a private network.

**Router-enforced permissions.** The router has a dedicated rpcd login, `mcp`, with two ACL groups:

| ACL group | Allows | Refused (verified live) |
| --- | --- | --- |
| `openwrt-ubus-mcp-read` | Reads: system, interfaces, DHCP leases, Wi-Fi status, log. UCI reads: network, dhcp, firewall, system, wireless | `file read`, `file exec`, `rc list` |
| `openwrt-ubus-mcp-write` | UCI add, set, delete, changes, revert, apply, confirm and rollback, on `dhcp` and `firewall` only | writes to network, wireless, system, rpcd |

rpcd refuses in two ways. A forbidden object or method returns JSON-RPC error -32002. A forbidden configuration on an allowed method returns ubus status 6.

**Tools: 15 in total.**

| Kind | Tools |
| --- | --- |
| Read | `router_info`, `interfaces`, `dhcp_leases`, `wifi_status`, `wifi_clients`, `firewall_config`, `uci_show`, `system_log` |
| Write | `static_lease_add` / `_remove`, `port_forward_add` / `_remove`, `firewall_rule_add` / `_remove` |
| Inspect | `pending_changes` |

The server names every section it creates with an `mcp_` prefix. The remove tools refuse to delete anything else unless explicitly forced.

**Secret redaction, in two layers:**
1. UCI options with secret names are replaced with `***`. The names covered are `key`, `password`, `sae_password`, `psk`, `preshared_key`, `auth_secret`, `acct_secret` and private keys.
2. The actual secret values, read from the wireless and network configuration, are scrubbed from every output and log line. So a log entry that happens to contain the Wi-Fi passphrase is caught too.

**Sessions.** rpcd returns -32002 both for an expired session and for an ACL refusal. The server logs in again once, then reports access denied, which avoids a retry loop.

## 3. The change-safety protocol

No change is kept unless a person approved it and the router was still reachable afterward. OpenWrt's own rollback timer does the recovery.

```mermaid
flowchart LR
    v["Validate input<br/><small>MAC, subnet, ports</small>"] --> s["Stage and preview<br/><small>nothing applied yet</small>"]
    s --> c["Person confirms<br/><small>no confirm, no change</small>"]
    c --> a["Apply with rollback<br/><small>30 s timer starts</small>"]
    a --> w["Settle 5 s<br/><small>services reload</small>"]
    w --> q{"Fresh login<br/>answers?"}
    q -- yes --> k["Commit (uci confirm)<br/><small>change kept</small>"]
    q -- no --> r["Router rolls back by itself<br/><small>old config restored at +30 s</small>"]
```

The person's confirmation starts the change, but the router decides whether it stays. If there's no answer after the settle delay, the router restores the old configuration on its own.

**Steps:**
1. **Validate** the request: MAC format, an address inside the LAN subnet, ports, protocol and zone names.
2. **Stage** the change in UCI and return a **preview** of the pending changes. Nothing is applied yet.
3. **Confirm.** Only a second call with `confirm: true` continues. Clients that display tool calls show this step to the person.
4. **Apply with rollback:** `uci apply {rollback: true, timeout: 30}`. The router starts a 30 s timer.
5. **Settle:** wait 5 s by default (adjustable from 0 to 20 s), so the check runs after the router has finished reloading services.
6. **Check through a fresh login:** a new rpcd session calls `system board`, up to three times, 3 s apart. This proves the router still answers and still accepts logins.
7. **Commit** with `uci confirm` from the applying session. If the check fails, nothing is confirmed, and the router restores the previous configuration by itself when the timer ends.

Any error along the way reverts the staged changes, so nothing is ever left half-applied.

**Finding: rpcd restages a rolled-back change.** Live tests showed that when rpcd rolls back, it puts the reverted changes back into the applying session as staged changes. The router's saved configuration is clean, but that session still sees the rule. A client that checks from the applying session would wrongly conclude the change is still present. So openwrt-ubus-mcp checks the outcome through a fresh login, then reverts what rpcd put back. The simulated router in the test suite reproduces this behavior, and the earlier code fails two tests against it.

## 4. Evaluation

Every live test passed on the test router, and the rollback worked in all four forced-failure runs.

**Setup.** One TP-Link TL-WA801ND v5 (MediaTek MT7628AN, 8 MB flash, 64 MB RAM) running OpenWrt 25.12.6, set up as a single-port NAT router. The server ran in a container on a separate host on the same LAN. Each live change was announced in advance and watched in LuCI.

| Test (Dec 2026) | Result |
| --- | --- |
| Read tools against LuCI: 6 IPv4 and 2 IPv6 leases, 6 Wi-Fi clients, firewall zones and forwarding | All matched; Wi-Fi signals within a few dB |
| Wireless key in `uci_show wireless` and in logs | Shown as `***` |
| Calls outside the ACL (`file read`, `file exec`, `uci set` with the read-only login, `rc list`) | All refused |
| Writes to network, wireless, system, rpcd | All refused (ubus status 6) |
| Static lease add (before the settle delay was added) | Applied at +0.0 s, checked +0.1 s, confirmed +0.1 s; kept |
| Lease add and remove, with the 5 s settle delay | Checked +5.1 s, confirmed +5.1 s; dhcp identical to before after the remove |
| Forced-failure rollback with a disabled test rule | Removed by the router at +30 s in 4 of 4 runs; reported `rolled_back` at +31 s once the restage fix was in |
| Port forward added, then removed | Firewall configuration identical to before; nothing left staged |
| `install.sh` run again on the configured router | Updated the one `mcp` login in place; the running server was unaffected |
| OpenWrt 24.10.8 (official arm64 image in a KVM virtual machine) | `install.sh`, read tools, ACL refusals, a lease add and remove, and the forced rollback all passed; rpcd restages rolled-back changes there too |

**Automated tests.** 122 tests run against a simulated ubus, and against the router scripts under BusyBox ash, so no router is needed. They cover:
- login and session expiry
- every tool's output
- redaction
- input validation
- the preview and confirm steps
- the prefix guard on remove
- both rollback outcomes
- the install and uninstall scripts, including typing the password at a terminal

**Mutation testing.** Eight safety rules were broken on purpose, one at a time, to check that the tests notice.
- At first, one break went unnoticed: no revert after a half-staged change. The only error test failed before anything was staged.
- A test for that case was added, and now all eight are caught.
- Switching off either redaction layer also makes tests fail.

## 5. Threat model

Each risk is answered by a control the router or a person enforces, not by trusting the assistant to behave.

| Risk | Mitigation |
| --- | --- |
| The assistant proposes a harmful or mistaken change | Preview and human confirmation; the router's ACL limits writes to DHCP and firewall; rollback if access is lost |
| Instructions hidden in data the assistant reads (prompt injection) | The assistant can't confirm its own changes; tool output is treated as data, not commands; the ACL limits the damage |
| A change cuts off management access | 30 s rollback timer on the router; commit only after a fresh-login check; interfaces, uplink and reboots are out of scope |
| The MCP server's credential is stolen | The login can only touch DHCP and firewall, with no shell or file access; the password lives only on the management host; rotate it by re-running the install script |
| Access to the console is stolen | Private network only, with its own login; every change still needs confirmation and stays inside each router's ACL |
| Secrets leak into logs, chat or public code | Two-layer redaction; secret scanning (gitleaks) on every push; no addresses or names in published material |
| An unknown or rogue device is added to the fleet | Enrollment needs a one-time token and human approval; no network scanning |
| A bad change spreads across a fleet | Canary first, small batches, stop at the first failure, rollback on each router |

## 6. Extending to a fleet (planned)

Once a staged rollout is added, the per-router safety model carries over to many routers, so one bad change stops at the first router it reaches.

- **Inventory.** A list of routers, each with a name, address, groups, and a pointer to where its credential is stored. Secrets are never kept in the inventory itself.
- **Targets.** Every tool takes one router, a group, or all routers. Read tools return a single table across the targets.
- **Staged rollout:**
  1. One preview covers all targets, followed by one confirmation.
  2. The change goes to a canary router first: apply, settle, check, commit.
  3. Only if that succeeds do the rest follow, in small batches.
  4. The rollout stops at the first failure. The failed router rolls itself back, and routers not yet reached are left untouched.
  5. The result is a report for each router: committed, rolled back or skipped.
- **Drift detection.** A hash of each router's DHCP and firewall configuration shows changes made by hand outside the console.
- **Health monitoring.** Every minute, a collector records each router's reachability, uptime, load, free memory, uplink state and address, Wi-Fi client count, firmware version and configuration hash. The data goes to a time-series database with history graphs. Alerts fire when a router goes down, loses its uplink, runs low on memory, or drifts.
- **Web console.** A private web page lists the routers with their status, groups and pending changes, shows rollout progress, and has a Confirm button. The AI assistant works through the same MCP server: it stages and previews, and a person confirms.
- **Enrollment instead of discovery:**
  1. Someone runs the install script on a router with a one-time token from the console.
  2. The script creates the limited login, with a password generated on the router.
  3. It then registers the router with the console, where it appears as pending until a person approves it.

  Nothing scans the network.
- **Test fleet.** Several OpenWrt virtual machines on 25.12 and 24.10 (the arm64 image runs at full speed under KVM on an arm64 host such as a Raspberry Pi 5), plus a physical router. The key test: a deliberately broken group change must stop at the canary and leave the rest of the fleet untouched.

## 7. Limitations and roadmap

The results so far come from one physical router and one virtual machine, and the fleet features are still a design.

**Limitations:**
- Only one physical router (on 25.12.6) and one virtual machine (on 24.10.8) have been tested.
- The post-apply check proves the router answers and accepts logins, not that every service is healthy.
- Only DHCP and firewall changes are supported. Interfaces, the uplink, wireless settings and reboots are left out on purpose. Firmware upgrades are planned only as a separate, opt-in feature (roadmap item 5).
- Devices running stock vendor firmware have to be flashed with OpenWrt first, and only on supported hardware (8 MB flash and 64 MB RAM minimum).

**Roadmap:**
1. **v0.1:** release packaging, the router install script, CI and documentation
2. **v0.2:** multi-router targets, staged rollout and drift detection, tested on a virtual fleet
3. **Health collector,** history graphs and alerts
4. **Web console** with token enrollment
5. **Remote firmware upgrades (opt-in, console only).** A person starts each one; the assistant never does. Each upgrade runs in this order:
    1. Back up the config.
    2. Check the image: right model, point release only, enough free flash, checksum.
    3. Build it with Attended Sysupgrade, so installed packages are kept.
    4. Upgrade a canary router first, then one router at a time.
    5. After each one, check that the router answers, runs the new version and has the same config hash. Stop at the first failure.

    Upgrades get a separate ACL group, off unless requested. Already in v0.1: the install script lists the ACL file in `/etc/sysupgrade.conf`, so the limited login keeps its permissions through an upgrade.
6. **Later options:** more read-only views, blocking a client by MAC, turning Wi-Fi on and off, and a guest network

## References

- [ubus (OpenWrt micro bus architecture)](https://openwrt.org/docs/techref/ubus), OpenWrt documentation
- [rpcd: OpenWrt ubus RPC daemon](https://openwrt.org/docs/techref/rpcd), OpenWrt documentation
- [REGENT: an MCP server for configuring OpenWrt routers](https://dev.to/m-o-z-z-i-x/i-made-regent-an-mcp-server-for-configuring-openwrt-routers-through-an-ai-2j62), DEV Community
- [OpenWRT-MCP (read-only)](https://mcpservers.org/servers/paulomac1000/openwrt-mcp), mcpservers.org
- [OpenWRT SSH MCP Server](https://glama.ai/mcp/servers/il1w9vo8nr), Glama
