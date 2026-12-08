"""A fake rpcd ``/ubus`` endpoint for tests, as an httpx MockTransport.

It models what the client relies on: ``session login``, sessions that can expire, a
per-login ACL that refuses calls with JSON-RPC -32002, and canned replies shaped like
OpenWrt 25.12's. The Wi-Fi keys below are fake and exist only to prove they never leak.
"""

from __future__ import annotations

import copy
import itertools
import json
from typing import Any

import httpx

USER = "mcp"
PASSWORD = "fake-mcp-login-pw-123"

WIFI_KEY = "Fake-WiFi-Key-Do-Not-Leak-42"
GUEST_SAE = "Fake-SAE-Guest-Passphrase-77"
WG_PRIVATE = "FAKEwgPrivateKeyAAAAAAAAAAAAAAAAAAAAAAAAAA="
ADMIN_USER = "mcp-admin"
ADMIN_PASSWORD = "fake-admin-login-pw-456"
ROOT_PASSWORD = "fake-root-pw-789"
ADMIN_HASH = "$1$fake$AdminHashDoNotLeak"
ALL_SECRETS = [WIFI_KEY, GUEST_SAE, WG_PRIVATE, PASSWORD, ADMIN_PASSWORD, ROOT_PASSWORD, ADMIN_HASH]

READ_ACL = {
    "system": {"board", "info"},
    "network.interface": {"dump", "status"},
    "network.device": {"status"},
    "iwinfo": {"devices", "info", "assoclist"},
    "luci-rpc": {"getDHCPLeases", "getHostHints", "getNetworkDevices", "getWirelessDevices"},
    "log": {"read"},
    "uci": {"configs", "get"},
}
UCI_READ = {"network", "dhcp", "firewall", "system", "wireless"}

# The write group: uci write methods, on dhcp and firewall only.
WRITE_METHODS = {"add", "set", "delete", "changes", "revert", "apply", "confirm", "rollback"}
UCI_WRITE = {"dhcp", "firewall"}
FULL_ACL = {**READ_ACL, "uci": READ_ACL["uci"] | WRITE_METHODS}

# The admin login (install.sh --admin): read + write + the admin group.
ADMIN_ACL = {**FULL_ACL, "file": {"stat"}}
ADMIN_UCI_READ = UCI_READ | {"dropbear", "rpcd"}
ADMIN_UCI_WRITE = UCI_WRITE | {"dropbear", "wireless"}
AUTHORIZED_KEYS = "/etc/dropbear/authorized_keys"


def _sec(sname: str, typ: str, idx: int, /, *, anon: bool = False, **opts: Any) -> dict[str, Any]:
    return {".anonymous": anon, ".type": typ, ".name": sname, ".index": idx, **opts}


UCI: dict[str, dict[str, Any]] = {
    "wireless": {
        "radio0": _sec("radio0", "wifi-device", 0, type="mac80211", band="2g", channel="1", htmode="HT20"),
        "default_radio0": _sec(
            "default_radio0",
            "wifi-iface",
            1,
            device="radio0",
            network="lan",
            mode="ap",
            ssid="ExampleLab",
            encryption="psk2",
            key=WIFI_KEY,
        ),
        "guest": _sec(
            "guest",
            "wifi-iface",
            2,
            device="radio0",
            network="guest",
            mode="ap",
            ssid="ExampleGuest",
            encryption="sae",
            sae_password=GUEST_SAE,
            disabled="1",
        ),
    },
    "network": {
        "loopback": _sec("loopback", "interface", 0, device="lo", proto="static", ipaddr="127.0.0.1"),
        "lan": _sec(
            "lan", "interface", 1, device="br-lan", proto="static", ipaddr="192.168.1.1", netmask="255.255.255.0"
        ),
        "wan": _sec("wan", "interface", 2, device="eth0", proto="dhcp"),
        "wg0": _sec("wg0", "interface", 3, proto="wireguard", private_key=WG_PRIVATE, addresses=["10.9.0.1/24"]),
    },
    "dhcp": {
        "lan": _sec("lan", "dhcp", 0, interface="lan", start="100", limit="150", leasetime="12h"),
        "cfg01": _sec("cfg01", "host", 1, anon=True, name="probe", mac="AA:BB:CC:00:00:01", ip="192.168.1.50"),
    },
    "firewall": {
        "cfg01": _sec("cfg01", "defaults", 0, anon=True, input="REJECT", output="ACCEPT", forward="REJECT"),
        "cfg02": _sec(
            "cfg02",
            "zone",
            1,
            anon=True,
            name="lan",
            network=["lan"],
            input="ACCEPT",
            output="ACCEPT",
            forward="ACCEPT",
        ),
        "cfg03": _sec(
            "cfg03",
            "zone",
            2,
            anon=True,
            name="wan",
            network=["wan", "wan6"],
            input="REJECT",
            output="ACCEPT",
            forward="REJECT",
            masq="1",
        ),
        "cfg04": _sec("cfg04", "forwarding", 3, anon=True, src="lan", dest="wan"),
        "cfg05": _sec(
            "cfg05",
            "rule",
            4,
            anon=True,
            name="Allow-DHCP-Renew",
            src="wan",
            proto="udp",
            dest_port="68",
            target="ACCEPT",
        ),
        "cfg06": _sec(
            "cfg06",
            "redirect",
            5,
            anon=True,
            name="mqtt-tls",
            src="wan",
            src_dport="8883",
            dest="lan",
            dest_ip="192.168.1.20",
            dest_port="8883",
            target="DNAT",
        ),
    },
    "system": {
        "cfg01": _sec("cfg01", "system", 0, anon=True, hostname="OpenWrt", timezone="UTC"),
    },
    # OpenWrt's defaults: password logins allowed, on every interface.
    "dropbear": {
        "main": _sec("main", "dropbear", 0, PasswordAuth="on", RootPasswordAuth="on", Port="22"),
    },
    "rpcd": {
        "cfg01": _sec("cfg01", "rpcd", 0, anon=True, socket="/var/run/ubus/ubus.sock", timeout="30"),
        "cfg02": _sec("cfg02", "login", 1, anon=True, username="root", password="$p$root", read=["*"], write=["*"]),
        "cfg03": _sec(
            "cfg03",
            "login",
            2,
            anon=True,
            username=USER,
            password="$1$fake$EverydayHash",
            read=["openwrt-ubus-mcp-read"],
            write=["openwrt-ubus-mcp-write"],
        ),
        "cfg04": _sec(
            "cfg04",
            "login",
            3,
            anon=True,
            username=ADMIN_USER,
            password=ADMIN_HASH,
            read=["openwrt-ubus-mcp-read", "openwrt-ubus-mcp-admin"],
            write=["openwrt-ubus-mcp-write", "openwrt-ubus-mcp-admin"],
        ),
    },
}

REPLIES: dict[tuple[str, str], Any] = {
    ("system", "board"): {
        "kernel": "6.12.0",
        "hostname": "OpenWrt",
        "model": "Example AP v1",
        "board_name": "example,ap-v1",
        "release": {"distribution": "OpenWrt", "version": "25.12.6", "target": "ath79/generic"},
    },
    ("system", "info"): {
        "localtime": 1796447000,
        "uptime": 86400,
        "load": [1000, 2000, 3000],
        "memory": {"total": 61000000, "free": 20000000, "available": 30000000},
    },
    ("network.interface", "dump"): {
        "interface": [
            {
                "interface": "lan",
                "up": True,
                "proto": "static",
                "device": "br-lan",
                "l3_device": "br-lan",
                "uptime": 86000,
                "ipv4-address": [{"address": "192.168.1.1", "mask": 24}],
                "ipv6-address": [],
                "ipv6-prefix-assignment": [],
                "route": [],
                "dns-server": [],
            },
            {
                "interface": "wan",
                "up": True,
                "proto": "dhcp",
                "device": "eth0",
                "l3_device": "eth0",
                "uptime": 86000,
                "ipv4-address": [{"address": "203.0.113.10", "mask": 24}],
                "ipv6-address": [],
                "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "203.0.113.1"}],
                "dns-server": ["203.0.113.53"],
            },
        ]
    },
    ("luci-rpc", "getDHCPLeases"): {
        "dhcp_leases": [
            {"expires": 40000, "hostname": "probe", "macaddr": "aa:bb:cc:00:00:01", "ipaddr": "192.168.1.50"},
            {"expires": 39000, "hostname": "laptop", "macaddr": "aa:bb:cc:00:00:02", "ipaddr": "192.168.1.120"},
        ],
        "dhcp6_leases": [],
    },
    ("iwinfo", "devices"): {"devices": ["phy0-ap0"]},
    ("iwinfo", "info"): {
        "phy": "phy0",
        "ssid": "ExampleLab",
        "bssid": "AA:BB:CC:FF:FF:01",
        "mode": "Master",
        "channel": 1,
        "frequency": 2412,
        "txpower": 20,
        "signal": -40,
        "noise": -95,
        "quality": 70,
        "quality_max": 70,
        "encryption": {"enabled": True, "wpa": [2], "authentication": ["psk"], "ciphers": ["ccmp"]},
    },
    ("iwinfo", "assoclist"): {
        "results": [
            {
                "mac": "AA:BB:CC:00:00:01",
                "signal": -55,
                "noise": -95,
                "inactive": 120,
                "connected_time": 3600,
                "rx": {"rate": 72200},
                "tx": {"rate": 65000},
            },
            {
                "mac": "AA:BB:CC:00:00:03",
                "signal": -70,
                "noise": -95,
                "inactive": 900,
                "connected_time": 60,
                "rx": {"rate": 0},
                "tx": {"rate": 1000},
            },
        ]
    },
    ("log", "read"): {
        "log": [
            {"msg": "kernel: boot", "id": 1, "priority": 6, "source": 0, "time": 1796400000000},
            {"msg": "hostapd: phy0-ap0: AP-ENABLED", "id": 2, "priority": 6, "source": 1, "time": 1796400001000},
            # A badly behaved daemon that logs the passphrase: the scrubber must catch it.
            {
                "msg": f"hostapd: debug: passphrase={WIFI_KEY}",
                "id": 3,
                "priority": 7,
                "source": 1,
                "time": 1796400002000,
            },
            {
                "msg": "dnsmasq-dhcp: DHCPACK(br-lan) 192.168.1.50 aa:bb:cc:00:00:01 probe",
                "id": 4,
                "priority": 6,
                "source": 1,
                "time": 1796400003000,
            },
        ]
    },
}


class FakeUbus:
    def __init__(
        self,
        acl: dict[str, set[str]] | None = None,
        uci_read: set[str] | None = None,
        uci_write: set[str] | None = None,
    ) -> None:
        self.acl = FULL_ACL if acl is None else acl
        self.uci_read = UCI_READ if uci_read is None else uci_read
        self.uci_write = UCI_WRITE if uci_write is None else uci_write
        # The separate admin login (install.sh --admin), and root (used only by the empty-password check).
        self.admin_password: str | None = ADMIN_PASSWORD
        self.root_password = ROOT_PASSWORD
        self.authorized_keys_size: int | None = None  # None: the file doesn't exist
        # The router's saved config, and each session's staged changes (rpcd keeps them per session).
        self.committed: dict[str, dict[str, Any]] = copy.deepcopy(UCI)
        self.staged: dict[str, list[tuple[Any, ...]]] = {}
        # A pending rollback: {"sid", "deadline", "snapshot"}. The clock is driven by the tests.
        self.now = 0.0
        self.pending: dict[str, Any] | None = None
        self.rollbacks_fired = 0
        self.fail: set[tuple[str, str]] = set()  # (obj, method) to fail with ubus status 9
        self._anon = itertools.count(0x100)
        self.sessions: dict[str, str] = {}  # session id -> username
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self.logins = 0
        self.requests: list[bytes] = []
        self._ids = itertools.count(1)

    # Test hooks.
    def expire_all(self) -> None:
        self.sessions.clear()

    async def sleep(self, seconds: float) -> None:
        """Stand-in for asyncio.sleep: moves the fake clock instead of waiting."""
        self.now += seconds
        self._tick()

    def clock(self) -> float:
        return self.now

    def _tick(self) -> None:
        if self.pending and self.now >= self.pending["deadline"]:
            self._roll_back()
            self.rollbacks_fired += 1

    def _roll_back(self) -> None:
        # Like rpcd: restore the saved config, and put the reverted changes back into the
        # applying session as *staged* changes (seen live on OpenWrt 25.12, 5 Dec 2026).
        assert self.pending is not None
        self.committed.update(self.pending["snapshot"])
        self.staged.setdefault(self.pending["sid"], []).extend(self.pending["ops"])
        self.pending = None

    # -- UCI model ------------------------------------------------------------------------

    def view(self, sid: str, config: str) -> dict[str, Any]:
        values = copy.deepcopy(self.committed.get(config, {}))
        for op in self.staged.get(sid, []):
            if op[1] != config:
                continue
            kind, _, section = op[:3]
            if kind == "add":
                typ, opts = op[3], op[4]
                values[section] = {
                    ".anonymous": section.startswith("cfg"),
                    ".type": typ,
                    ".name": section,
                    ".index": len(values),
                    **opts,
                }
            elif kind == "set":
                values.setdefault(section, {}).update(op[3])
            elif kind == "remove":
                values.pop(section, None)
        return values

    def _changes(self, sid: str, config: str) -> list[list[Any]]:
        out: list[list[Any]] = []
        for op in self.staged.get(sid, []):
            if op[1] != config:
                continue
            if op[0] == "add":
                # rpcd reports a *named* new section as "set <name> <type>"; "add" only for anonymous.
                out.append(["add" if op[2].startswith("cfg") else "set", op[2], op[3]])
                out += [["set", op[2], k, v] for k, v in op[4].items()]
            elif op[0] == "set":
                out += [["set", op[2], k, v] for k, v in op[3].items()]
            else:
                out.append(["remove", op[2]])
        return out

    def _perms(self, user: str) -> tuple[dict[str, set[str]], set[str], set[str]]:
        if user == ADMIN_USER:
            return ADMIN_ACL, ADMIN_UCI_READ, ADMIN_UCI_WRITE
        if user == "root":
            return {}, set(), set()
        return self.acl, self.uci_read, self.uci_write

    def _uci_write(self, rid: Any, sid: str, method: str, args: dict[str, Any]) -> httpx.Response:
        config = args.get("config")
        _, uci_read, uci_write = self._perms(self.sessions[sid])
        # A method the ACL grants, on a config it doesn't: rpcd answers ubus status 6 (permission
        # denied), not the JSON-RPC access error (seen live on OpenWrt 25.12, 8 Dec 2026).
        if method in ("add", "set", "delete", "revert") and config not in uci_write:
            return self._reply(rid, [6])
        if method == "changes":
            if config not in uci_read:
                return self._reply(rid, [6])
            return self._reply(rid, [0, {"changes": self._changes(sid, config)}])
        ops = self.staged.setdefault(sid, [])
        if method == "add":
            section = args.get("name") or f"cfg{next(self._anon):06x}"
            if section in self.view(sid, config):
                return self._reply(rid, [2])
            ops.append(("add", config, section, args["type"], dict(args.get("values", {}))))
            return self._reply(rid, [0, {"section": section}])
        if method == "set":
            if args["section"] not in self.view(sid, config):
                return self._reply(rid, [4])
            ops.append(("set", config, args["section"], dict(args.get("values", {}))))
            return self._reply(rid, [0])
        if method == "delete":
            if args["section"] not in self.view(sid, config):
                return self._reply(rid, [4])
            ops.append(("remove", config, args["section"]))
            return self._reply(rid, [0])
        if method == "revert":
            self.staged[sid] = [op for op in ops if op[1] != config]
            return self._reply(rid, [0])
        if method == "apply":
            if self.pending:
                return self._reply(rid, [9])  # a rollback is already pending
            configs = {op[1] for op in ops}
            applied_ops = list(ops)
            snapshot = {c: copy.deepcopy(self.committed.get(c, {})) for c in configs}
            for c in configs:
                self.committed[c] = self.view(sid, c)
            self.staged[sid] = []
            if args.get("rollback"):
                self.pending = {
                    "sid": sid,
                    "deadline": self.now + int(args.get("timeout", 30)),
                    "snapshot": snapshot,
                    "ops": applied_ops,
                }
            return self._reply(rid, [0])
        if method == "confirm":
            if not self.pending:
                return self._reply(rid, [5])
            if self.pending["sid"] != sid:
                return self._reply(rid, [6])
            self.pending = None
            return self._reply(rid, [0])
        if method == "rollback":
            if not self.pending or self.pending["sid"] != sid:
                return self._reply(rid, [5])
            self._roll_back()
            return self._reply(rid, [0])
        return self._reply(rid, [3])

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def _reply(self, rid: Any, result: Any = None, error: dict[str, Any] | None = None) -> httpx.Response:
        body: dict[str, Any] = {"jsonrpc": "2.0", "id": rid}
        if error is not None:
            body["error"] = error
        else:
            body["result"] = result
        return httpx.Response(200, json=body)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request.content)
        req = json.loads(request.content)
        rid = req.get("id")
        session, obj, method, args = req["params"]
        self.calls.append((obj, method, args))
        denied = {"code": -32002, "message": "Access denied"}

        if (obj, method) == ("session", "login"):
            self.logins += 1
            accounts = {USER: PASSWORD, ADMIN_USER: self.admin_password, "root": self.root_password}
            user = args.get("username")
            if user in accounts and accounts[user] is not None and args.get("password") == accounts[user]:
                sid = f"{next(self._ids):032x}"
                self.sessions[sid] = user
                return self._reply(rid, [0, {"ubus_rpc_session": sid, "timeout": 300, "expires": 300}])
            return self._reply(rid, [6])

        self._tick()
        if session not in self.sessions:
            return self._reply(rid, error=denied)
        acl, uci_read, _ = self._perms(self.sessions[session])
        if method not in acl.get(obj, set()):
            return self._reply(rid, error=denied)
        if (obj, method) in self.fail:
            return self._reply(rid, [9])
        if obj == "uci" and method == "get":
            config = args.get("config")
            if config not in uci_read:
                return self._reply(rid, [6])
            if config not in self.committed:
                return self._reply(rid, [4])
            return self._reply(rid, [0, {"values": self.view(session, config)}])
        if obj == "uci" and method in WRITE_METHODS:
            return self._uci_write(rid, session, method, args)
        if obj == "file" and method == "stat":
            if args.get("path") != AUTHORIZED_KEYS:  # the ACL grants this one path only
                return self._reply(rid, [6])
            if self.authorized_keys_size is None:
                return self._reply(rid, [4])
            size = self.authorized_keys_size
            return self._reply(rid, [0, {"path": AUTHORIZED_KEYS, "type": "file", "size": size, "mode": 33152}])
        if obj == "iwinfo" and method in ("info", "assoclist") and args.get("device") != "phy0-ap0":
            return self._reply(rid, [4])
        if obj == "log" and method == "read":
            data = copy.deepcopy(REPLIES[("log", "read")])
            data["log"] = data["log"][-int(args.get("lines", 100)) :]
            return self._reply(rid, [0, data])
        if (obj, method) in REPLIES:
            return self._reply(rid, [0, copy.deepcopy(REPLIES[(obj, method)])])
        return self._reply(rid, [3])
