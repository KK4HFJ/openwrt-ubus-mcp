# OpenWrt Fleet Console: Executive Summary

*Roadmap document. openwrt-ubus-mcp v0.1 is the control layer and is tested. The fleet console described here is planned and not built yet.*

## The problem

Sites that grow a scattering of small routers and access points end up managing them one at a time, each through its own web page.

- **No inventory:** there is no single list of what is deployed, where it is, or what firmware it runs.
- **No health view:** a device that drops off or loses its uplink is noticed only when someone complains.
- **No safe bulk changes:** changing one setting on many devices means many manual logins. One mistyped firewall rule can cut off remote access to a device.
- **Stock firmware:** vendor firmware usually offers no programmable interface, and older models stop getting security updates.

## The proposal

Supported routers run OpenWrt and are managed from one web console. An AI assistant drafts changes, and a person approves each one.

- **openwrt-ubus-mcp is the control layer.** It talks to each router's own management interface (ubus), with no SSH and no shell.
- **The console** lists every router with its health status. It groups routers (for example by building or site) and applies a change to one router, a group, or all of them.
- **The AI assistant** turns a request such as "open port 8080 to the camera on every site-B router" into a change and shows a preview. Nothing is applied until a person clicks Confirm.
- **Rollouts are staged.** The change goes to one router first. The others follow, a few at a time, only if that router is still healthy afterward. The rollout stops at the first failure.
- **Health monitoring** records each router's status every minute. It raises an alert when a router goes down, loses its uplink, or is changed by hand outside the console.

```mermaid
flowchart TB
    op["Operator<br/><small>reviews and confirms</small>"]
    ai["AI assistant<br/><small>drafts changes, cannot approve</small>"]
    con["Web console (private network only)<br/><small>inventory, groups, health, preview and confirm<br/>staged rollout: one router first, then the rest</small>"]
    mcp["openwrt-ubus-mcp<br/><small>ubus only: no SSH, no shell</small>"]
    mon["Health monitor<br/><small>status every minute, alerts</small>"]
    r1["Router 1 (first)<br/><small>router-enforced permissions<br/>30 s automatic rollback</small>"]
    ga["Group A routers<br/><small>only if router 1 is healthy</small>"]
    gb["Group B routers<br/><small>a few at a time, stops at first failure</small>"]
    op -- confirms --> con
    ai -- proposes --> con
    con -- changes --> mcp
    mon -- health --> con
    mcp --> r1
    mcp --> ga
    mcp --> gb
    mon -. reads status .-> r1
    mon -. reads status .-> ga
    mon -. reads status .-> gb
```

The assistant can only propose. A person confirms, the first router proves the change is safe, and every router can undo a change on its own.

## Proven on a test router

The control layer already works on a real router. Every live test passed, and a deliberately bad change reverted itself in 4 out of 4 runs.

| Test (TL-WA801ND v5 on OpenWrt 25.12.6, and a 24.10.8 virtual machine, Dec 2026) | Result |
| --- | --- |
| Status read back (DHCP leases, Wi-Fi clients, firewall zones) | Matched the router's own web page exactly |
| Wi-Fi password shown in any output | Never: always replaced with `***` |
| Commands outside its permissions (files, shell, network, Wi-Fi and system settings) | Refused by the router |
| Add a fixed address for a device | Applied and confirmed; still in place |
| Unconfirmed change (rollback test) | The router removed it by itself after 30 s, 4 of 4 runs |
| Add, then remove, a port forward | Firewall left identical to before |
| Same tests on OpenWrt 24.10.8 (virtual machine) | All passed, including the 30 s rollback |
| Automated tests | 122 passing |

## Safety and security

The router decides what may be changed, not the software, and a person approves every change.

- **No root, no shell.** Each router gets a dedicated management login. It can read status and change only DHCP and firewall settings. The router itself refuses network, Wi-Fi and system settings.
- **Preview, then confirm.** Every change is shown before it is applied, and a person must confirm it. The AI assistant proposes; it cannot approve.
- **Automatic rollback.** Every change is applied on a 30-second timer. If the router can't be reached afterward, it undoes the change on its own, so a bad rule can't lock out remote management.
- **No network scanning.** A router joins the console only when someone sets it up with a one-time enrollment token. Unknown devices are never added automatically.
- **Private access only.** The console is reachable only over a private network (for example Tailscale), with its own login. Wi-Fi keys and passwords are never shown or logged.
- **Left out on purpose:** changes to interfaces or the uplink, and reboots. These carry the highest risk of losing access. Firmware upgrades are planned as a separate, opt-in console feature that only a person can start, never the AI assistant.

## Roadmap

1. **v0.1, control layer:** packaging, router install script, CI and documentation.
2. **v0.2, multi-router rollouts:** groups, staged rollout with automatic stop, and detection of hand-made changes. Tested on a fleet of virtual OpenWrt routers.
3. **Health monitoring and alerts:** per-minute status, history graphs and alerts.
4. **Web console with enrollment:** router list, groups, preview and confirm, rollout progress.
5. **Remote firmware upgrades that keep each router's settings** (opt-in): a config backup first, a checked image, one router at a time, stopping at the first failure.
6. **Demonstration:** live fleet status; a plain-language change previewed and confirmed; a deliberately bad change stopped on the first router and reverted; a new router enrolled with a token.

See [WHITEPAPER.md](WHITEPAPER.md) for the technical design.
