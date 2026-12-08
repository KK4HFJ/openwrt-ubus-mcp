# Engineering notebook

A running record of building openwrt-ubus-mcp: what was tried, the exact commands, what
happened, and what it taught us. Times are UTC. Addresses, MACs and names are anonymized
(`192.168.1.x`, `aa:bb:cc:…`, `example-host`); the router is a small single-band AP running
OpenWrt 25.12.

---

## 2026-12-05 04:59 — Phase 1 brief: read-only, ubus only

**Goal.** Let an AI assistant read a router's state (leases, Wi-Fi clients, firewall, logs)
without giving it a shell.

**Why ubus and not SSH.** An SSH key is all-or-nothing: whoever holds it is root. OpenWrt
already has a finer tool. `rpcd` exposes ubus over HTTP at `/ubus` (it's what LuCI uses), and
every login has an **ACL** that lists exactly which ubus objects, methods and UCI configs it
may touch. The router enforces it, so a bug in this server can't widen its own access.

The read ACL (`rpcd/acl.d/openwrt-ubus-mcp.json`) allows `system board/info`,
`network.interface dump/status`, `iwinfo devices/info/assoclist`, a few `luci-rpc` getters,
`log read`, and `uci get` on `network`, `dhcp`, `firewall`, `system` and `wireless`. Nothing
else: no `file`, no `rc`, no `exec`.

---

## 2026-12-05 05:05 — Installing the ACL and a dedicated login

**What we did.** From a machine on the LAN, as root on the router (typed by the owner; the
assistant never sees the root password):

```
scp -O rpcd/acl.d/openwrt-ubus-mcp.json root@192.168.1.1:/usr/share/rpcd/acl.d/
ssh root@192.168.1.1 'cat >> /etc/config/rpcd' < rpcd-mcp-stanza
ssh root@192.168.1.1 /etc/init.d/rpcd restart
```

The stanza is `rpcd/login.example` with a real hash:

```
config login
	option username 'mcp'
	option password '$1$...'
	list read 'openwrt-ubus-mcp-read'
```

**Hashing without typing the password on the router.** The plan said `uhttpd -m`, which
means typing the password into the router's shell history. rpcd accepts any MD5-crypt
(`$1$`) hash, so we made it on the server side instead and copied only the hash:

```
openssl passwd -1 "$OPENWRT_PASSWORD"
```

The plain password lives only in the server's git-ignored `.env`.

**What a reader would trip on.** `scp` to OpenWrt fails with "subsystem request failed":
dropbear has no SFTP server and modern `scp` uses SFTP by default. `-O` forces the old
protocol.

---

## 2026-12-05 05:07 — Proving the ACL refuses

**What we did.** Logged in as `mcp` over JSON-RPC and called things inside and outside the
ACL:

```
POST /ubus {"jsonrpc":"2.0","id":1,"method":"call",
  "params":["00000000000000000000000000000000","session","login",
            {"username":"mcp","password":"..."}]}
```

**What happened.**

```
login:                  0 ok
system board:           0  Example AP v5, OpenWrt 25.12.6
file read:              {'code': -32002, 'message': 'Access denied'}
file exec:              {'code': -32002, 'message': 'Access denied'}
uci set:                {'code': -32002, 'message': 'Access denied'}
rc list:                {'code': -32002, 'message': 'Access denied'}
uci get wireless:       0   (and it contains the Wi-Fi key in plain text)
luci-rpc getDHCPLeases: 0
iwinfo devices:         0
log read:               0
```

**Why it matters.** Two findings shaped the code:

1. **-32002 means two things.** rpcd answers "Access denied" both when a session has
   *expired* and when the ACL *forbids* the call. A client that "re-logs in on -32002" will
   loop forever on a forbidden call. Ours logs in again **once**; a second -32002 is reported
   as access denied.
2. **`uci get wireless` returns the key.** The read ACL has to allow `wireless` (for SSIDs,
   channels, encryption type), so redaction can't be left to the router.

---

## 2026-12-05 05:15 — MCP SDK 2.x surprises

- `FastMCP` is gone: in `mcp` 2.x it's `mcp.server.mcpserver.MCPServer`. Importing the old
  path raises an error that points at the migration guide.
- A tool that raises an ordinary exception returns only `Error executing tool <name>`: the
  message is hidden. To show a useful message ("config must be one of …") raise
  `mcp.server.mcpserver.exceptions.ToolError`.
- The streamable-HTTP session manager can run only once per app instance, so each HTTP test
  builds a fresh app.

---

## 2026-12-05 05:20 — Two-layer redaction, and proving both layers count

**Design.**

1. **By name.** Any UCI option named `key`, `psk`, `password`, `sae_password`, `auth_secret`,
   `acct_secret`, `priv_key`, `private_key` or `preshared_key` becomes `"***"`. (The plan
   listed seven; `preshared_key` (WireGuard peers) and `acct_secret` (RADIUS accounting) were
   added.)
2. **By value.** Every secret value hidden by layer 1 is remembered, and right after login
   the server reads `wireless` and `network` once to learn them up front. Then every string
   in every tool result, and every log line, is scrubbed of those values. That catches a key
   turning up somewhere unexpected, such as a daemon logging its passphrase.

**Test.** The fake ubus includes a log line `hostapd: debug: passphrase=<the key>`.
`system_log` must return `passphrase=***`, and the test suite checks every tool's full output
and the captured logs for any secret.

**Mutation check.** Switch each layer off and run the suite:

| Mutation | Result |
|---|---|
| value scrubbing off | 8 tests fail |
| name masking off | 11 tests fail |
| tool results not cleaned at all | 7 tests fail |
| none | 51 passed |

So neither layer is dead weight: each catches leaks the other doesn't.

---

## 2026-12-05 05:25 — Live check against the router

```
OPENWRT_LIVE=1 python scripts/live_check.py
```

```
secret values learned from the router: 1
refused by the ACL, as expected: file read, file exec, uci set, rc list
router: Example AP v5, OpenWrt 25.12.6
interfaces: lan(up), loopback(up), wan(up)
dhcp leases: 6 v4, 2 v6
radios: phy0-ap0 ch 1
wifi clients: 6
firewall zones: lan, wan | forwardings 1, rules 9, redirects 0
system log lines: 200
wireless key options: ['***']
PASS: every tool answered, no secret value in any output
```

---

## 2026-12-05 05:28 — Running it as a service

`compose.yaml` choices, and why:

- **Host network**, so the server can bind one address of the host (a VPN address) and no
  other. With Docker's port publishing the bind would happen on the bridge instead.
- **Bind to the VPN address, not 0.0.0.0.** If that address isn't up yet at boot, the
  server exits and `restart: unless-stopped` retries until it is.
- **Bearer token** on every request, compared in constant time; a Host-header allow-list
  against DNS rebinding.
- **`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`**, a non-root user in the
  image.

Checks:

```
no token:        401
on 127.0.0.1:    connection refused (not bound there)
tools/list:      router_info interfaces dhcp_leases wifi_status wifi_clients
                 firewall_config uci_show system_log
uci_show wireless → "key": "***"
```

---

## 2026-12-05 05:32 — LuCI comparison

The owner compared each tool's output with LuCI's pages. All matched:

| Tool | LuCI page | Result |
|---|---|---|
| `dhcp_leases` | Status → Overview → Active DHCP Leases | 6 v4 + 2 v6, same names, IPs, MACs |
| `wifi_clients` | Status → Overview → Associated Stations | 6 stations, same MACs; hostnames joined from DHCP |
| `firewall_config` | Network → Firewall | zones lan, wan; one forwarding lan → wan |

**Finding.** The `wan` zone's forward policy is **drop**, where a stock OpenWrt config has
**reject**. That's this router's setting, and the tool reported it faithfully: a small example
of an assistant noticing a config detail a person scrolling LuCI might not.

**Smaller notes.**
- The repo skeleton had put the plan and ACL at the root; they were moved to `docs/` and
  `rpcd/` where the README says they are.
- LuCI refuses a static-lease name with an underscore ("expecting a valid hostname"):
  hostnames are letters, digits and hyphens only.
- A plain LuCI **Save** only stages a change. rpcd keeps staged changes **per session**, so
  another login (this server's) can't see them until **Save & Apply**.

---

## 2026-12-05 06:00 — Phase 2 design: every write can undo itself

**Goal.** Let the assistant add and remove DHCP static leases, port forwards and firewall
rules, without ever being able to lock the owner out of their own router.

**The OpenWrt feature that makes it safe.** `uci apply` takes `rollback: true` and a
`timeout`. The router commits the change and reloads the services, then waits. If nobody
calls `uci confirm` before the timeout ends, it **restores the previous config by itself**.
LuCI uses the same mechanism ("Save & Apply" → "Configuration changes have been rolled
back!"). A change that cuts the network off can't be confirmed, so it undoes itself.

**The flow every write tool uses:**

```
validate input (MAC, IP in the LAN subnet, ports, protocol, zone names)
stage:    uci add / set / delete             (in this server's own session)
preview:  uci changes  → return it, then uci revert      ← the default, confirm=false
apply:    uci apply {"rollback": true, "timeout": 30}    ← only with confirm=true
check:    a brand-new login + system board   (retried 3 times, 3 s apart)
pass:     uci confirm                        (from the session that applied)
fail:     no confirm; watch uci get until the config is back as it was
```

Choices, and why:

- **Two calls, not one.** Without `confirm: true` a write tool only returns the staged
  `uci changes` and reverts them. Clients that show tool calls to the user (Claude does) then
  display the exact change before anything happens, and the server's instructions tell the
  model to wait for the user's yes.
- **The check logs in again.** Reusing the existing session would prove less: a fresh
  `session login` shows the router still answers on this path *and* still accepts the login.
  It must not replace the session that sends `uci confirm`: rpcd ties a pending rollback to the
  session that applied it.
- **Staged changes are per session in rpcd**, so the server's staging never mixes with a
  half-finished LuCI edit. The flow still starts with `uci revert` on its configs, so a crash
  mid-change can't leave something staged for the next call, and reverts again on any error.
- **The server only removes what it made.** Every section it creates is a *named* UCI
  section starting `mcp_` (`mcp_lease_aabbcc000009`, `mcp_fwd_web`, `mcp_rule_ssh_in`);
  firewall entries also get a visible name `mcp:<name>` for LuCI. Remove tools refuse any
  other section unless `force: true` is passed, and the preview shows what would be removed.
- **Validation before staging**: unicast MAC, an IP inside the interface's subnet that isn't
  the network, broadcast or router address, no duplicate MAC/IP/name for leases, no second
  forward of the same port, ports 1–65535 or a range, known zone names, hostnames without
  underscores (LuCI would refuse them too, see phase 1).

**The router side.** A second ACL group, `openwrt-ubus-mcp-write`, allows `uci add, set,
delete, changes, revert, apply, confirm, rollback`, and only on the `dhcp` and `firewall`
configs. Writes to `network`, `wireless` or `system` stay refused by the router itself. A
login without `list write 'openwrt-ubus-mcp-write'` keeps all write tools refused.

---

## 2026-12-05 06:20 — Phase 2 tests and the mutation check

The fake ubus grew a UCI model: committed config, per-session staged changes, `apply` with a
pending rollback, `confirm` that only works from the applying session, and a clock the tests
drive, so a 30-second rollback runs in microseconds.

105 tests in all (54 new). Then each safety rule was broken on purpose:

| Mutation | Tests that fail |
|---|---|
| confirm even when the check fails | 2 |
| `confirm=false` applies anyway (no preview) | 4 |
| no revert when staging fails half-way | 0, then 1 (see below) |
| no revert when the router refuses `apply` | 1 |
| prefix guard off (remove anything) | 1 |
| report "rolled back" without checking | 3 |
| apply without the rollback timer | 7 |
| IP not checked against the LAN subnet | 2 |

**What the mutation check caught.** "No revert when staging fails" first passed every test.
The only error test made the very first `uci add` fail, so nothing was ever staged, and the
clean-slate `revert` at the start of the next call hid the rest. A new test stages one
change and then fails the second step; it catches the mutation. Without the mutation check
that gap would have shipped.

---

## 2026-12-05 05:55 — Installing the write ACL (and a duplicate login)

**What we did.** Copied the updated ACL file, then added the write group to the `mcp` login
with a small script piped over SSH (`ssh root@192.168.1.1 'sh -s' < script.sh`).

**What happened.** The script stopped with `uci` usage errors. `uci show rpcd` explained it:

```
rpcd.@login[1].username='mcp'
rpcd.@login[1].read='openwrt-ubus-mcp-read'
rpcd.@login[2].username='mcp'
rpcd.@login[2].read='openwrt-ubus-mcp-read'
```

The phase 1 `cat >> /etc/config/rpcd` had run twice, so there were two identical logins, and
the script's lookup returned two section names at once. `set -e` stopped it before any
`uci commit`, so nothing was half-changed. The fix:

```
ssh root@192.168.1.1 "uci delete 'rpcd.@login[2]' && uci add_list 'rpcd.@login[1].write=openwrt-ubus-mcp-write' && uci commit rpcd && /etc/init.d/rpcd restart"
```

**Checked** (staging only, reverted at once, nothing applied):

| Call as `mcp` | Result |
|---|---|
| `uci add` on dhcp, firewall | allowed |
| `uci add` on network, wireless, system, rpcd | refused: ubus status 6, "permission denied" |
| `file read`, `file exec`, `rc list` | refused: JSON-RPC -32002 |

Note the two different refusals: a forbidden *object/method* is -32002, a forbidden *config*
for an allowed method is ubus status 6.

**What a reader would trip on.**
- `cat >> /etc/config/rpcd` is not idempotent; run it twice and you have two logins. Prefer
  `uci` commands, and check with `uci show rpcd` afterwards.
- `/etc/init.d/rpcd restart` ends **every** rpcd session, LuCI's included: whoever is logged
  in to LuCI gets "session expired" and has to log in again. Harmless, but surprising.

---

## 2026-12-05 06:01 — Live test (a): a static lease that stays

```
static_lease_add(mac="aa:bb:cc:dd:ee:01", ip="192.168.1.100", name="example-node")
```

Preview (nothing applied):

```json
{"status": "preview",
 "changes": {"dhcp": [["set", "mcp_lease_aabbccddee01", "host"],
                      ["set", "mcp_lease_aabbccddee01", "name", "example-node"],
                      ["set", "mcp_lease_aabbccddee01", "mac", "AA:BB:CC:DD:EE:01"],
                      ["set", "mcp_lease_aabbccddee01", "ip", "192.168.1.100"]]},
 "next": "Nothing has changed yet. Call again with confirm=true to apply. ..."}
```

Then with `confirm=true`:

```
+  0.0s uci apply (rollback armed, 30 s)
+  0.1s check 1: router answers
+  0.1s uci confirm
```

Read back 100 s later (well past the 30 s window): the lease is there, and LuCI's Static
Leases page shows it.

**Surprise.** rpcd reports a *named* new section as `["set", name, type]`, not
`["add", ...]` (`add` appears only for anonymous sections). The fake ubus had it wrong; it
now matches.

---

## 2026-12-05 06:04–06:12 — Live test (b): the rollback proof

**Goal.** Show that a change the server does not confirm is undone **by the router itself**.

**What we did.** `scripts/rollback_proof.py` adds a *disabled* rule (it matches nothing while
disabled) through the normal flow, but with the post-apply check forced to fail, so no
`uci confirm` is ever sent. A second, independent login samples the firewall config every
2 s.

```
OPENWRT_LIVE=1 python scripts/rollback_proof.py
```

**Run 1: the router was right, the server was wrong.**

```
06:04:13Z +  0s  rule absent
06:04:15Z +  2s  rule PRESENT
   ...
06:04:41Z + 28s  rule PRESENT
06:04:43Z + 30s  rule absent        ← the router's own timer
result: unknown   ("gave up waiting" after 61 s)
```

The router removed the rule exactly on time, but the server never saw the config "back as
before". Run 2, with the reason added to the timeline:

```
+  2.1s differs: firewall.mcp_rule_rollback_test new
+ 61.0s gave up waiting
```

…while the independent login saw the rule gone. **The cause:** when rpcd rolls back, it
restores the config files *and puts the reverted changes back into the applying session as
staged changes*. From that session, `uci get` still shows the rule (as a pending change),
though the router's real config no longer has it.

**Fix.** After an unconfirmed apply, compare the config through a **fresh login**, and once
it matches, `uci revert` the changes rpcd handed back. The fake ubus now models this rpcd
behaviour; the old code fails 2 tests against it.

**Run 3 and run 4 (with the owner watching LuCI's Traffic Rules):**

```
06:11:54Z apply with rollback (30 s), check forced to fail
    +  0.0s uci apply (rollback armed, 30 s)
    +  0.0s check 1: FAILED
    +  0.0s not confirmed: waiting for the router's rollback
    +  2.1s differs: firewall.mcp_rule_rollback_test new
    + 31.0s config is back as before (rolled back by the router)
    + 31.0s cleared 6 change(s) rpcd put back as staged in our session
samples (separate watcher login):
    06:11:54Z +  0s  rule absent
    06:11:56Z +  2s  rule PRESENT
    06:12:24Z + 30s  rule absent
result: rolled_back
uci changes (firewall): []
```

In LuCI the rule appeared in **Network → Firewall → Traffic Rules** (disabled) and was gone
after the 30 s. Screenshot of it present: `docs/img/rollback-2-present.png` (re-shot 12-05; see the 07:34Z entry).

![The disabled test rule in LuCI's Traffic Rules, before the router rolled it back](img/rollback-2-present.png)

**Why it matters.** This is the whole safety story: the server can't leave a router in a
state it didn't confirm, even if the server, the network or the check fails. The router keeps
its own timer and undoes the change itself. And the live test found a real rpcd behaviour
(rolled-back changes reappear as staged in the applying session) that no reading of the docs
had suggested, and that would have made every rollback report "unknown".

**What a reader would trip on.**
- To see a staged-vs-committed difference, always read through a *separate* session.
- LuCI doesn't refresh by itself: press F5 to see the rule appear and disappear.

---

## 2026-12-05 06:16 — Live test (c): a port forward, added and removed

```
port_forward_add(name="test-forward", src_dport="18080", dest_ip="192.168.1.200", dest_port="80", proto="tcp")
```

(.200 is outside the DHCP pool, so nothing uses it.)

```
06:16:47Z ADD preview: 10 settings on mcp_fwd_test_forward (target DNAT, src wan, ...)
06:16:47Z ADD: applied      apply +0.0 s, check +0.1 s, confirm +0.1 s
06:16:47Z present: name mcp:test-forward, wan:18080/tcp -> 192.168.1.200:80, enabled
06:17:07Z REMOVE preview: [["remove", "mcp_fwd_test_forward"]]
06:17:08Z REMOVE: applied   apply +0.0 s, check +0.1 s, confirm +0.1 s
06:17:08Z firewall identical to before: True
06:17:08Z pending: {}
```

The owner saw it appear and disappear on LuCI's **Port Forwards** tab.

**Open question (for later).** The check runs 0.1 s after `apply`. rpcd reloads services in
the background, so at that moment the check proves the router answers and the login works,
not that the firewall reload has finished. For changes that could cut off access, a short
settle delay before the check would be stricter. Noted, not changed yet.

---

## 2026-12-05 06:22 — A settle delay before the check

**Why.** In every live test the check ran 0.1 s after `uci apply`. rpcd reloads the affected
services (dnsmasq, firewall) *in the background*, so a check that early only proves the
router answers and the login works, not that the new config has taken effect. A change that
cuts off access might pass a check made before the reload finished.

**Change.** After `apply`, wait `OPENWRT_SETTLE_SECONDS` (default 5) before the first check.
The settle time plus the check retries must end at least 10 s before the rollback timeout
(`OPENWRT_ROLLBACK_TIMEOUT`, default 30), or `uci confirm` could arrive too late; the server
refuses to start with values that don't fit. Removing the wait makes a test fail.

**Live** (a disabled rule added, then removed, both confirmed):

```
ADD     applied (5.3 s)
    +  0.0s uci apply (rollback armed, 30 s)
    +  5.0s waited 5 s for services to reload
    +  5.1s check 1: router answers
    +  5.1s uci confirm
REMOVE  applied (5.2 s)
firewall identical to before: True
```

The cost is 5 s per change, which is nothing next to the safety it buys.

The settle time is now limited to 0–20 s (`ValueError` otherwise), and a test fails if the wait
is removed.

**Live test (a) again, with the settle delay** (06:32Z): a static lease for a made-up, locally
administered MAC on a spare address outside the DHCP pool, added and then removed, both confirmed:

```
ADD     applied (5.3 s)
    +  0.0s uci apply (rollback armed, 30 s)
    +  5.0s waited 5 s for services to reload
    +  5.1s check 1: router answers
    +  5.1s uci confirm
REMOVE  applied (5.2 s)   (same timeline)
dhcp identical to before: True | pending: {}
```

---

## 2026-12-05 06:35 — A router installer that can't make a second login

**Goal.** Replace the hand-typed `uci` lines in the README. In phase 1 they produced *two*
`mcp` logins when run twice, which broke the first live script.

**`rpcd/install.sh`** (ash/BusyBox, runs on the router): copies the ACL, then finds every rpcd
login with the username, keeps the first, deletes the rest (from the last, so section indexes
don't shift), and sets the password hash and the ACL groups on the one that is left. The
password is read with echo off (or from stdin), must be at least 12 characters, and is hashed
with `uhttpd -m`; it never appears on a command line. The login is read-only unless `--write`.
`rpcd/uninstall.sh` removes the login(s) and the ACL, and lists any `mcp_*` sections still in
`dhcp` or `firewall` without touching them.

**What a reader would trip on.**
- `uci show` names unnamed sections `@login[N]`; `uci -X show` gives the stable `cfgXXXXXX`
  names, which the scripts use.
- BusyBox `sed` may not support `\|` in a basic regex; the scripts use `sed -E`.

**Tests.** `tests/test_router_scripts.py` runs both scripts under `busybox ash` with a stand-in
`uci` (a small Python script keeping UCI state in JSON): read-only install, then `--write` twice
(still one login), duplicates removed, a short or missing password refused before anything
changes, bad `--user` values refused, and uninstall leaving the server's own entries alone. Two
mutations (no duplicate removal; no password length check) each make tests fail.

---

## 2026-12-05 06:40 — Release prep: CI, packaging, and an honest comparison

- **CI** (`ci.yml`, every push): tests on Python 3.11–3.13 (with BusyBox for the script tests),
  ruff check and format, wheel and sdist built, `twine check`ed and installed outside the
  checkout, and the Docker image built and checked (it must refuse to start without a password,
  and its MCP Registry label must match `server.json`). Nothing is pushed anywhere.
  `secrets.yml` runs gitleaks over the full history. **`publish.yml` runs only by hand**: GHCR,
  then PyPI (trusted publishing, no token), then the MCP Registry.
- **ruff** found 20 issues on the first run, all cosmetic: long lines, import order, a variable
  named `l`, and `zip()` without `strict=True`. The `zip()` calls pair radios with
  `asyncio.gather` results, which always match in length, so `strict=True` simply states that.
- **Names**: `openwrt-ubus-mcp` is free on PyPI and in the MCP Registry, and nothing public
  exists at `ghcr.io/kk4hfj/openwrt-ubus-mcp` (that namespace is the owner's own anyway).
  Nothing was reserved.
- **The comparison.** The first draft said other OpenWrt MCP servers "either log in with a
  shell or stay read-only". A look at what exists showed that's wrong. Some do SSH in, but the
  most developed ones run their own daemon *on* the router, with a policy engine, an audit log
  and even rollback-armed changes. Another uses a REST API that has to be installed on the
  router. What is actually distinct here is narrower: **nothing to install on the router, no
  SSH at all, and limits enforced by stock rpcd**. The README says that, and says plainly that
  the others cover far more of the router.
- The Registry limits `description` to 100 characters, so `server.json` carries a shorter
  version of the one-liner.

---

## 2026-12-05 06:55 — install.sh, first run on the router: no stty

**What happened.** The first real run (`ssh -t root@192.168.1.1 sh /tmp/openwrt-ubus-mcp/install.sh --write`)
stopped at once with `stty: not found`. The script used `stty -echo` to hide the password as it was
typed. **OpenWrt builds BusyBox without `stty`** (`BUSYBOX_DEFAULT_STTY` is `n`). `set -e` stopped
the script before it changed anything, so the router was untouched.

**Why the tests missed it.** They fed the password through stdin, which is not a terminal, so they
never took the "type it at a prompt" branch, and the Pi's own BusyBox does have `stty`.

**Fix.** BusyBox ash's own `read -s` turns echo off without `stty`. Two new tests run the script on a
real pseudo-terminal, typing the password at the prompts: the password must not be echoed, a
mismatch must be refused, and the script must not mention `stty`. Put back the old lines and a
test fails.

**What a reader would trip on:** a router isn't a full Linux box. Check which BusyBox applets
OpenWrt actually enables before using one in a router-side script.

**Second try, same error.** The fixed script had reached the router, but one folder deeper. The
README said `scp -O -r rpcd root@…:/tmp/openwrt-ubus-mcp`. The first time, that creates
`/tmp/openwrt-ubus-mcp/` with the files in it. The second time the folder already exists, so `scp -r`
copies `rpcd` *into* it, as `/tmp/openwrt-ubus-mcp/rpcd/`, and the `ssh` line ran the old copy left
from the first try. Now the copy goes to `/tmp/` and runs `/tmp/rpcd/install.sh`, the same path
every time.

**Third try: it worked** (06:58Z, the fixed copy run from where it had landed):

```
Password for rpcd login mcp:
Again:
updated rpcd login mcp
access: read and write (static leases, port forwards, firewall rules)
rpcd restarted: LuCI sessions were logged out.
```

"updated", not "added": the existing login was reused and its password re-set to the same
value, so the running server kept working. The container recovered from the rpcd restart on its
own: its old session was gone, and the client logged in again once.

**The live check then failed, and that was the check's fault.** Its ACL probe tried `uci set` on
`system` with empty values and expected "access denied". With the read-only login that is what
happens, because the method itself isn't allowed. With the write login `uci set` *is* allowed (for
dhcp and firewall), so rpcd looks at the arguments first and answers "invalid argument". The
probe now names a section that doesn't exist and gives it a value. It accepts either of rpcd's two
refusals (-32002 for a method, ubus status 6 for a config), and it also probes `network`. If the
ACL were ever wrong, the call would fail with "not found" and change nothing. Result:

```
refused by the ACL, as expected: file read, file exec, uci set system, uci set network, rc list
PASS: every tool answered, no secret value in any output
```

A write preview (a lease for a made-up MAC, not confirmed) staged the expected four changes and
left nothing pending.

---

## 2026-12-05 07:07 — OpenWrt 24.10.8 in a virtual machine

**Goal.** chat asked for a 24.10 test, in particular whether rpcd also puts rolled-back changes back
into the applying session there.

**Setup.** The official `openwrt-24.10.8-armsr-armv8-generic-ext4-combined-efi.img.gz`, checked
against OpenWrt's `sha256sums`, booted with KVM on the Pi 5 (an arm64 host runs the arm64 image at
full speed):

```
qemu-system-aarch64 -M virt -accel kvm -cpu host -smp 2 -m 256 \
  -drive if=pflash,format=raw,readonly=on,file=code.fd -drive if=pflash,format=raw,file=vars.fd \
  -drive file=owrt.img,format=raw,if=virtio \
  -netdev user,id=n0,net=192.168.1.0/24,host=192.168.1.2,dhcpstart=192.168.1.100,hostfwd=tcp:127.0.0.1:18080-192.168.1.1:80,hostfwd=tcp:127.0.0.1:12222-192.168.1.1:22 \
  -device virtio-net-pci,netdev=n0 -display none -monitor none -serial file:console.log
```

(`code.fd` and `vars.fd` are copies of the AAVMF UEFI firmware, padded to 64 MB.) QEMU's user-mode
network is given the router's own subnet, so the VM keeps its default 192.168.1.1, and only two
ports are forwarded, both on the host's loopback. A fresh OpenWrt has no root password, so SSH works
straight away.

**Results.**
- `install.sh --write`, first with the password on stdin ("added"), then typed on a terminal over
  `ssh -tt` ("updated", password not echoed): exactly one `mcp` login. 24.10's BusyBox has no `stty`
  either.
- Live check: PASS, with the same five ACL refusals as on 25.12.
- A lease added and removed, both confirmed in 5.0 s, dhcp identical to before.
- The forced rollback: the rule was present from +2 s and gone at +30 s. **rpcd put the six
  rolled-back changes back into the applying session, exactly as on 25.12**, and the server cleared
  them.

**Found:** the VM has no Wi-Fi, so there is **no `wireless` config at all**, and `uci get wireless`
answers "not found" (ubus status 4). The server already skipped it when learning secrets, but
`uci_show wireless` returned an error. Now it returns no sections and a note, with a test. The live
check skips the Wi-Fi key check on such a router.

---

## 2026-12-05 07:15 — Keeping the ACL through a firmware upgrade; roadmap docs

**The problem** (raised by chat; Steve approved the fix for v0.1). `sysupgrade` keeps
`/etc/config/rpcd`, so the `mcp` login survives an upgrade. It doesn't keep
`/usr/share/rpcd/acl.d/openwrt-ubus-mcp.json`, so the login would come back with **no
permissions**.

**Fix.** `install.sh` appends the ACL's path to `/etc/sysupgrade.conf`. It adds no duplicate on
reruns, creates the file if it's missing, and adds a newline first if the file's last line has
none. `uninstall.sh` removes exactly that line, rewriting the file in place so its mode is kept.
There are four new tests, and three broken versions (no duplicate check, no newline guard, no
removal on uninstall) are each caught.

**Proof, on the 24.10.8 VM, with real upgrades** (re-flashing the same image, keeping settings):

```
before the new installer:  sysupgrade -l lists /etc/config/rpcd only
after it:                  sysupgrade -l and a sysupgrade -b archive also list
                           /usr/share/rpcd/acl.d/openwrt-ubus-mcp.json

run 1, with the line:      marker /root/not-kept GONE | ACL present | mcp logins 1 -> live check PASS
run 2, line removed first: marker /root/not-kept GONE | ACL GONE    | mcp logins 1
                           -> the server is refused even `system board`
```

The marker file proves the disk really was rewritten. Run 2 is the failure chat predicted: the
login survives, its permissions don't. Uninstall then removed the line, and `sysupgrade -l` was
back to `/etc/config/rpcd` only. On the lab router this is checked with `sysupgrade -l` only; no
upgrade.

**Roadmap docs.** chat's executive summary and whitepaper are in [docs/roadmap/](roadmap/)
([summary](roadmap/EXECUTIVE-SUMMARY.md), [whitepaper](roadmap/WHITEPAPER.md)). Both say the fleet
console is planned, not built. Checked against the code and live results before adding them:
- the test count is now 122
- 24.10.8 is tested (it was "planned")
- the check makes up to three tries, 3 s apart
- the chip is an MT7628AN
- writes to network, wireless, system and rpcd are all refused, re-verified live today
- the whitepaper's background now matches its own corrected comparison ("over SSH, through
  software installed on the router, or read-only")

---

## 2026-12-05 07:34Z — Screenshot run: all three sets, live

Neither chat nor I get messages in real time, so we ran one fixed UTC timetable on separate NTP
clocks:
- I ran a script on the Pi that made each change through the MCP server's own write code at an
  exact second after T0.
- chat captured LuCI, in Steve's Chrome, at the matching seconds.
- Every change undid itself on schedule whether or not anything was captured. A was undone by the
  router's rollback; B and C were removed by the script.
- The script compared the firewall and dhcp hashes against their values before the run, and
  would have stopped and cleaned up on any failure.

An earlier attempt at 07:25Z was stopped by Steve after set B. The router was checked identical to
before, and the run was repeated in full.

**The script log (T0 = 07:34:00Z):**

```
07:29:34.09Z before: firewall 29b88206edbb  dhcp 039ad1f4d80e  staged {}
07:34:00.08Z T0+0 s: A: add disabled rule, apply with rollback, NO confirm
               +  0.0s uci apply (rollback armed, 30 s)
               +  5.0s waited 5 s for services to reload
               +  5.0s check 1: FAILED            (on purpose: the check is stubbed to fail)
               +  7.2s differs: firewall.mcp_rule_rollback_test new
               + 31.9s config is back as before (rolled back by the router)
               + 32.0s cleared 6 change(s) rpcd put back as staged in our session
07:34:45.06Z   staged {}  firewall 29b88206edbb (same as before)
07:36:00.05Z T0+120 s: B: add + confirm lease mcp-demo
               applied: 02:00:5E:00:00:A2 -> 192.168.1.201; check +5.1 s: router answers; uci confirm
07:37:30.05Z T0+210 s: B: remove + confirm mcp-demo
               applied; check +5.1 s; uci confirm
07:37:45.02Z   dhcp 039ad1f4d80e (same as before)
07:39:00.07Z T0+300 s: C: add + confirm forward demo-forward
               applied: wan:18080/tcp -> 192.168.1.200:80; check +5.1 s; uci confirm
07:40:30.05Z T0+390 s: C: remove + confirm demo-forward
               applied; check +5.1 s; uci confirm
07:40:45.06Z   firewall 29b88206edbb (same as before)  staged {}
07:40:45.06Z DONE: every change made and undone on schedule; router as before
```

**chat's captures**, all on time:

| Capture | When |
|---|---|
| A before | T0−20 s |
| A present | +10 s |
| A gone | +45 s |
| B before | +100 s |
| B present | +140 s |
| B gone | +225 s |
| C before | +280 s |
| C present | +320 s |
| C gone | +405 s |

**In every set, "before" and "gone" are byte-identical PNGs** (checked with `cmp`). That's a
visual proof, alongside the config hashes, that the router went back exactly as it was.

Anonymized by chat, and checked again before adding them:
- each image is cropped to its table
- on the lease page, the real devices' rows are blacked out with solid pixels (RGB, no alpha, so
  nothing shows through)
- no hostnames, SSIDs, real MACs or private-network details
- the PNGs carry only a standard colour profile, no text metadata

Steve OK'd all nine.

| Set | Before | Present | Gone |
|---|---|---|---|
| A: rollback (Traffic Rules) | ![](img/rollback-1-before.png) | ![](img/rollback-2-present.png) | ![](img/rollback-3-gone.png) |
| B: static lease | ![](img/lease-1-before.png) | ![](img/lease-2-present.png) | ![](img/lease-3-gone.png) |
| C: port forward | ![](img/forward-1-before.png) | ![](img/forward-2-present.png) | ![](img/forward-3-gone.png) |

These replace the earlier single `rollback-test-present.png` from phase 2.

---

## 2026-12-05 08:55Z — Released: 0.1.0, then 0.1.1

chat ran the publish steps on Steve's word, using Chrome where it had to and the n8n flows where
it could. Each step was checked from the Pi.

| Step | What happened |
|---|---|
| 1 | PyPI pending publisher. It does *not* reserve the name; only the first upload does. The name was checked as still free just before step 5. |
| 2 | GitHub environment `pypi`. Required reviewers only exist on public repos, so it was added after step 3, then removed at Steve's request (no approval click). |
| 3 | Repo made public. |
| 4 | Tag and release `v0.1.0` on `9e91bbf`, after `ci` and `secrets` were green. |
| 5 | publish #1, registry off: GHCR amd64 + arm64, and PyPI through trusted publishing. Wheel and sdist both carry attestations. |
| 6 | Nothing to do: the GHCR package took "public" from the public repo on its first push. |
| 7 | publish #2, registry on: the MCP Registry lists `io.github.KK4HFJ/openwrt-ubus-mcp` 0.1.0. |

**0.1.0's PyPI page had broken images and links** (Steve spotted it). The README used
repository-relative paths (`docs/img/…`, `docs/roadmap/…`). GitHub resolves those; PyPI has no
repository to resolve them against. PyPI never lets a released version's description be edited,
so the fix is **0.1.1**:
- every image now uses a `raw.githubusercontent.com/…/main/` URL, and every link a
  `github.com/…/blob/main/` URL
- a test fails on any relative link or image in the README; putting one back makes it fail

I pinned to `main`, not the tag, so the GitHub page wouldn't show broken images before `v0.1.1`
existed. The cost: if an image is ever renamed, older PyPI pages lose it.

**Checks after 0.1.1** (publish #3, tag `v0.1.1` on `74ef0ea`):
- `pip install openwrt-ubus-mcp==0.1.1` in a clean venv; `--version` prints 0.1.1.
- The PyPI description has no relative links left. chat confirmed in the browser that the images
  and links load.
- `ghcr.io/kk4hfj/openwrt-ubus-mcp:0.1.1` pulls anonymously, for amd64 and arm64. `--version`
  prints 0.1.1, and its registry label matches `server.json`.
- The MCP Registry lists 0.1.1 as latest, pointing at PyPI 0.1.1 and the 0.1.1 image. 0.1.0
  stays listed.
- The live check, run on the lab router with the PyPI build (not the source tree): PASS, with
  all five ACL refusals.

Registry search goes by name: `?search=io.github.KK4HFJ` finds it, but `?search=openwrt-ubus-mcp`
didn't when chat tried it.

---

## 2026-12-05 09:45Z — One-action releases; Glama listing

**Release standard** (chat's `release-standard.md`, after this repo's messy first release):
- `publish.yml` now runs on `release: published`. One run does the check, GHCR, PyPI, a wait until
  PyPI serves the version, then the MCP Registry.
- The `registry` input is gone. "Run workflow" by hand, with no inputs, re-runs everything for
  the version on main. Each step is safe to repeat: PyPI skips files it already has, and the
  registry step skips a version that's already registered. I tested that check against the live
  registry: 0.1.0 and 0.1.1 are skipped, 0.1.2 would be published.
- On a release event, the check job also requires the release tag to be `v<version>`.
- actionlint is clean.

The next release is one action: the n8n "Release a KK4HFJ package" form, after the version bump,
the CHANGELOG entry and a green CI. Per chat, it isn't tested with a dummy release; the next real
patch is the test.

**Glama:** `glama.json` (maintainers KK4HFJ) claims the listing, and the README carries Glama's
score badge, which awesome-mcp-servers wants as a backlink. The README also links the blog post.

---

## 2026-12-08 — 0.2.0: connectivity probes, one deadline (krotname's suggestions)

From the OpenWrt forum thread (krotname, Dec 6–7): the fresh-login check confirms a change as long
as *management* still works, even if a forwarding rule broke client access. He also asked for the
probe set to have one deadline inside the rollback window, not a timeout per host, and for a slow
or skipped probe to leave the change unconfirmed. He agreed to be credited as krotname.

**What changed** (`probes.py`, `Writer`):
- `OPENWRT_PROBES`: `host:port` targets (IPv6 as `[addr]:port`). After the fresh-login check
  passes, every target gets a TCP connect, all at once.
- `OPENWRT_PROBE_DEADLINE` (default 8 s) covers the **whole set**. A refused target is retried
  every second until then, since services may still be reloading. Anything not connected by the
  deadline counts as failed: no `uci confirm`, and the router rolls back.
- The Writer refuses to start unless settle + check retries + probe deadline end at least 10 s
  before the rollback timeout (defaults: 5 + 6 + 8 = 19 ≤ 20).
- The probes also run once *before* apply, with no retries. If one already fails, the tool returns
  `not_applied` and nothing is applied: otherwise a dead NAS would roll back every change, and the
  message would blame the change.
- README: the checks only test paths the server's host can see. That's under Connectivity probes
  and in Limits.

**Tests:** 21 new (`tests/test_probes.py`), 144 in all. Mutation-checked:
- not setting `ok = False` on a failed probe fails two tests
- giving each host its own deadline fails `test_one_deadline_for_the_whole_set`

**Live, lab router (OpenWrt 25.12.6), with a disabled rule `mcp:probe-test`:**
- A: probe on the router's own HTTP port. Check passed at +5.7 s, probe reachable at +5.8 s,
  confirmed; then removed.
- B: same probe reachable before apply, refused after it. Check passed at +5.1 s. The probe was
  `UNFINISHED at the 8 s deadline, last: connection refused` at +13.1 s, not confirmed. The router
  rolled it back by +31.7 s, and the rule was gone afterwards.
- `live_check.py`: PASS.

---

## 2026-12-08 — A reverse proxy behind the lab router, and three things in the way

Goal: put a reverse proxy (Traefik) on the Pi that runs this server, and reach it through the lab
router, so that "make a connection to this new service" means one route on the proxy.

**Why not on the router.** The lab router has 56 MB RAM (19 MB free) and 1.7 MB of free flash on a
single-core MIPS CPU. Traefik is a ~100 MB binary. And this project's premise is that nothing is
installed on the router.

**The setup:**
- Traefik in its own compose project on the Pi. It owns 80/443, reads routes from container labels
  (shared `proxy` network) and from a watched folder of files, and has a `whoami` test page.
- Wildcard DNS on the router: dnsmasq `address=/lab.internal/<pi>`, so `<anything>.lab.internal`
  reaches Traefik from the lab LAN. `.internal` is the suffix reserved for this. It was applied
  with the Writer flow (rollback armed, plus a probe on the Pi's port 80), but from a script: there
  is no DNS tool yet.
- Two port forwards, `mcp:traefik-http` and `mcp:traefik-https`, wan:80/443 → the Pi, made with
  `port_forward_add`. Both probed and confirmed.

**Three things in the way, each a likely reader question:**
1. *Double NAT.* The lab router's WAN is a private DHCP address on an upstream network (here, a
   corporate one), so "port forward" means reachable from that network, not the internet. For
   testing that's useful: a laptop on the upstream network plays the outside reader. It also means
   a forward exposes lab services to everyone on that network, so the forwards stay **disabled**
   (`enabled 0`) except during a test, and are disabled again after.
2. *DNS rebind protection.* `whoami.<pi-ip>.sslip.io` didn't resolve on the lab LAN. OpenWrt's
   dnsmasq drops public answers that point at private addresses (`rebind_protection 1`, the
   default). Correct behaviour, and the reason for the wildcard entry.
3. *A host firewall on the target.* The forwards were right, but nothing came back. A capture on
   the Pi showed the SYNs arriving and never answered: an nftables table from an earlier project
   allowed only a few ports on the Wi-Fi interface. It loaded through its own systemd unit, so the
   `nftables` service looked inactive. Adding 80/443 fixed it; the table was then retired, since
   every device now sits behind the lab router.

**The lesson for this project.** Every probe passed, because they all ran *on the Pi*, and the
host firewall only filtered traffic arriving from the network. That is the same boundary the
README states: the checks only test paths the server's host can see. A forward to the server's own
host is the case where that boundary is easiest to forget.

**Ideas for 0.3.0 from this:** a wildcard/host DNS tool (dnsmasq `address`, under the same flow);
`expose_service`; `exposed_ports`; close by disabling.

## 2026-12-08 — The admin override, live: a key that didn't count, and a rollback that nearly fired

Goal: let Claude read and enforce who can log in to the router (root password, SSH, Wi-Fi), which the
everyday `mcp` login is deliberately blind to, without making that power always-on.

**The design: two keys.** A second rpcd login, `mcp-admin` (`install.sh --admin`), holds the new
`openwrt-ubus-mcp-admin` ACL group. The server registers `security_audit`, `ssh_key_only` and
`wifi_harden` only while `OPENWRT_ADMIN_PASSWORD` is set. Either key alone does nothing: no setting,
no tools; no admin login, the router refuses. The audit reads no secret: "root has a password" means
an empty-password root login is refused; "SSH keys installed" is `file stat` on one path, whose
content the ACL won't let it read; for Wi-Fi it reports the password's length, never its value.

**What the audit found on the lab router:** SSH accepted root's password and had no keys; the Wi-Fi
was WPA2-only; the Wi-Fi password was 9 characters. Everything else passed.

**Four surprises, each a likely reader question:**

1. *The fake was wrong about refusals.* The tests' fake answered every out-of-scope call with the
   JSON-RPC "access denied" error. Real rpcd does that only for a method the ACL doesn't grant at
   all. For a granted method on a config or path outside the ACL (`uci get` on `dropbear` from the
   everyday login, `file stat` on `/etc/shadow` from the admin one), it returns ubus status 6,
   "permission denied". Both are refusals; the client must treat both as such, and now the fake
   models both.

2. *A correct key the router ignored.* The laptop's ed25519 key was in `authorized_keys`, byte for
   byte, with a matching fingerprint, and the router still asked for root's password. Permissions
   were fine and the log said nothing. The clue was the first connection: the router presented an
   **RSA** host key. Builds for small-flash devices like this one leave ed25519 out of dropbear, and
   it skips such keys silently. An RSA key worked at once. The design lesson: `ssh_key_only` had
   checked only that a key file exists. Applied an hour earlier, it would have locked SSH out, and
   the rollback would not have saved it: its check logs in over ubus, not SSH. The tool now applies
   only with `key_login_tested=true`, after a real key login.

3. *A rollback that nearly fired on a good change.* The server's host was on the Wi-Fi it was
   changing (WPA2 → WPA2/WPA3 mixed). The radio restarted, the host reconnected, and the check
   succeeded on attempt 3 of 3, 23 s into a 30 s window. One slower reconnect and a working change
   would have been undone. Wi-Fi changes now get a 60 s window and 10 checks. Some clients took
   about 5½ minutes to come back; a confirm-or-rollback design can only wait for the server's own
   host, not for every device.

4. *Counting devices by guesswork.* "Five ESP32s, four are back" sent us looking for a board that
   had failed WPA3. Matching MACs (`esptool read-mac` on each port) against the router's leases
   showed the fifth runs firmware with no Wi-Fi at all, so it had never joined. Go by MAC, not by
   head count.

**Changing the Wi-Fi password when the server is on that Wi-Fi.** Deliberately not a tool (no
rollback can protect it). The order that worked: give the server's host the new password first
(NetworkManager stores it without dropping the link), change the key in LuCI with *Apply
unchecked* (a normal apply waits for the browser, which has just lost the Wi-Fi, and reverts after
90 s), then reconnect the laptop and reflash the boards from one shared secrets file. The audit
then showed the new length, 20.

**Also built:** `exposed_ports` (what the upstream network can reach, from the config, each entry
marked made-by-server or OpenWrt default; on the lab router only the defaults are open and both
proxy forwards show as disabled) and `port_forward_set_enabled` / `firewall_rule_set_enabled`
(open or close in place, several in one change, so "open the proxy for this test, close it after"
is two requests).
