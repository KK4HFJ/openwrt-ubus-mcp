"""Phase 1 tools: read-only. Each returns plain data; ``server.py`` cleans and wraps it."""

from __future__ import annotations

import asyncio
from typing import Any

from .ubus import UbusClient, UbusError

# The UCI configs uci_show may read. The router's ACL allows the same five.
UCI_CONFIGS = ("network", "dhcp", "firewall", "system", "wireless")

LOG_MAX_LINES = 1000


def _sections(values: dict[str, Any]) -> list[dict[str, Any]]:
    """UCI ``get`` values ({name: {".type", ".name", ".index", ...}}) as a list in file order."""
    secs = [dict(v) for v in values.values() if isinstance(v, dict)]
    secs.sort(key=lambda s: s.get(".index", 0))
    out = []
    for s in secs:
        sec = {"section": s.pop(".name", None), "type": s.pop(".type", None), "anonymous": s.pop(".anonymous", False)}
        s.pop(".index", None)
        sec["options"] = s
        out.append(sec)
    return out


async def router_info(c: UbusClient) -> dict[str, Any]:
    board, info = await asyncio.gather(c.call("system", "board"), c.call("system", "info"))
    return {"board": board, "info": info}


async def interfaces(c: UbusClient) -> dict[str, Any]:
    data = await c.call("network.interface", "dump")
    out = []
    for i in data.get("interface", []):
        out.append(
            {
                "interface": i.get("interface"),
                "up": i.get("up"),
                "proto": i.get("proto"),
                "device": i.get("l3_device") or i.get("device"),
                "uptime_s": i.get("uptime"),
                "ipv4": [f"{a.get('address')}/{a.get('mask')}" for a in i.get("ipv4-address", [])],
                "ipv6": [f"{a.get('address')}/{a.get('mask')}" for a in i.get("ipv6-address", [])]
                + [f"{a.get('address')}/{a.get('mask')}" for a in i.get("ipv6-prefix-assignment", [])],
                "gateway": [r.get("nexthop") for r in i.get("route", []) if r.get("target") in ("0.0.0.0", "::")],
                "dns": i.get("dns-server", []),
                "errors": i.get("errors", []),
            }
        )
    return {"interfaces": out}


async def dhcp_leases(c: UbusClient) -> dict[str, Any]:
    data = await c.call("luci-rpc", "getDHCPLeases")
    return {"dhcp_leases": data.get("dhcp_leases", []), "dhcp6_leases": data.get("dhcp6_leases", [])}


async def _wifi_devices(c: UbusClient) -> list[str]:
    data = await c.call("iwinfo", "devices")
    return list(data.get("devices", []))


async def wifi_status(c: UbusClient) -> dict[str, Any]:
    devices = await _wifi_devices(c)
    infos = await asyncio.gather(*(c.call("iwinfo", "info", {"device": d}) for d in devices))
    return {"radios": [{"device": d, **info} for d, info in zip(devices, infos, strict=True)]}


async def wifi_clients(c: UbusClient) -> dict[str, Any]:
    devices = await _wifi_devices(c)
    lists = await asyncio.gather(*(c.call("iwinfo", "assoclist", {"device": d}) for d in devices))
    # Hostnames and addresses from the DHCP leases, matched by MAC, so the list reads like LuCI's.
    try:
        leases = (await c.call("luci-rpc", "getDHCPLeases")).get("dhcp_leases", [])
    except UbusError:
        leases = []
    by_mac = {str(le.get("macaddr", "")).lower(): le for le in leases}
    clients = []
    for dev, data in zip(devices, lists, strict=True):
        for s in data.get("results", []):
            mac = str(s.get("mac", "")).lower()
            lease = by_mac.get(mac, {})
            clients.append(
                {
                    "device": dev,
                    "mac": s.get("mac"),
                    "hostname": lease.get("hostname"),
                    "ipaddr": lease.get("ipaddr"),
                    "signal_dbm": s.get("signal"),
                    "noise_dbm": s.get("noise"),
                    "inactive_ms": s.get("inactive"),
                    "connected_s": s.get("connected_time"),
                    "rx_mbps": (s.get("rx") or {}).get("rate", 0) / 1000 or None,
                    "tx_mbps": (s.get("tx") or {}).get("rate", 0) / 1000 or None,
                }
            )
    return {"count": len(clients), "clients": clients}


async def _uci_get(c: UbusClient, config: str) -> dict[str, Any]:
    data = await c.call("uci", "get", {"config": config})
    return data.get("values", {})


async def firewall_config(c: UbusClient) -> dict[str, Any]:
    secs = _sections(await _uci_get(c, "firewall"))
    groups: dict[str, list[dict[str, Any]]] = {
        "defaults": [],
        "zones": [],
        "forwardings": [],
        "rules": [],
        "redirects": [],
        "other": [],
    }
    names = {
        "defaults": "defaults",
        "zone": "zones",
        "forwarding": "forwardings",
        "rule": "rules",
        "redirect": "redirects",
    }
    for s in secs:
        groups[names.get(s["type"] or "", "other")].append(s)
    return groups


async def uci_show(c: UbusClient, config: str) -> dict[str, Any]:
    if config not in UCI_CONFIGS:
        raise ValueError(f"config must be one of: {', '.join(UCI_CONFIGS)}")
    try:
        values = await _uci_get(c, config)
    except UbusError as e:
        if e.code != 4:
            raise
        # e.g. no "wireless" config on a router without Wi-Fi: that's an empty answer, not an error
        return {"config": config, "sections": [], "note": f"this router has no {config} config"}
    return {"config": config, "sections": _sections(values)}


async def system_log(c: UbusClient, lines: int = 100, contains: str | None = None) -> dict[str, Any]:
    lines = max(1, min(int(lines), LOG_MAX_LINES))
    want = LOG_MAX_LINES if contains else lines
    data = await c.call("log", "read", {"lines": want, "stream": False, "oneshot": True})
    entries = data.get("log", [])
    if contains:
        needle = contains.lower()
        entries = [e for e in entries if needle in str(e.get("msg", "")).lower()]
    entries = entries[-lines:]
    return {
        "count": len(entries),
        "lines": [{"time": e.get("time"), "priority": e.get("priority"), "msg": e.get("msg")} for e in entries],
    }


# -- exposed_ports -----------------------------------------------------------------------------

UPSTREAM_NETWORKS = {"wan", "wan6"}
OWNED_PREFIX = "mcp_"  # writes.PREFIX: sections this server created
# Rules OpenWrt ships in /etc/config/firewall. Open by design: DHCP, ping, IPv6 housekeeping, IPsec pass-through.
OPENWRT_DEFAULT_RULES = {
    "Allow-DHCP-Renew",
    "Allow-Ping",
    "Allow-IGMP",
    "Allow-DHCPv6",
    "Allow-MLD",
    "Allow-ICMPv6-Input",
    "Allow-ICMPv6-Forward",
    "Allow-IPSec-ESP",
    "Allow-ISAKMP",
}


def _as_list(v: Any) -> list[str]:
    if v is None:
        return []
    return [str(x) for x in v] if isinstance(v, list) else str(v).split()


def _enabled(o: dict[str, Any]) -> bool:
    return str(o.get("enabled", "1")).lower() not in ("0", "off", "no", "false")


def _upstream_zones(zones: list[dict[str, Any]]) -> set[str]:
    """Zones facing the upstream network: named wan, covering the wan/wan6 interfaces, or masquerading."""
    out = set()
    for z in zones:
        o = z["options"]
        name = o.get("name")
        if name and (name == "wan" or set(_as_list(o.get("network"))) & UPSTREAM_NETWORKS or o.get("masq") == "1"):
            out.add(name)
    return out


def _rule_dest(o: dict[str, Any]) -> str:
    if not o.get("dest"):
        return "router"
    if o.get("dest_ip"):
        return f"forwarded to {o['dest_ip']}"
    return "forwarded to any zone" if o["dest"] == "*" else f"forwarded to zone {o['dest']}"


def _entry(s: dict[str, Any], kind: str, **kw: Any) -> dict[str, Any]:
    o = s["options"]
    e: dict[str, Any] = {"kind": kind, "section": s["section"], "name": o.get("name")}
    e.update({k: v for k, v in kw.items() if v is not None})
    if o.get("src_ip"):
        e["only_from"] = o["src_ip"]
    if o.get("family") and o["family"] != "any":
        e["family"] = o["family"]
    e["made_by_server"] = str(s["section"]).startswith(OWNED_PREFIX)
    return e


async def exposed_ports(c: UbusClient) -> dict[str, Any]:
    """What the upstream network can reach, according to the firewall config: port forwards, rules
    that accept from upstream, and upstream zone policies. Open entries first, then disabled ones."""
    secs = _sections(await _uci_get(c, "firewall"))
    zones = [s for s in secs if s["type"] == "zone"]
    up = _upstream_zones(zones)

    def from_up(o: dict[str, Any]) -> bool:
        return o.get("src") == "*" or o.get("src") in up

    open_, closed, findings = [], [], []
    for z in zones:
        o = z["options"]
        if o.get("name") not in up:
            continue
        if o.get("input") == "ACCEPT":
            findings.append(
                f"zone {o['name']!r} accepts all input: every service on the router is reachable from upstream"
            )
            open_.append(_entry(z, "zone_policy", proto="all", port="all", to="router"))
        if o.get("forward") == "ACCEPT":
            findings.append(f"zone {o['name']!r} forwards everything it receives")
            open_.append(_entry(z, "zone_policy", proto="all", port="all", to="forwarded"))

    for s in secs:
        o, t = s["options"], s["type"]
        if t == "forwarding" and o.get("src") in up:
            findings.append(
                f"forwarding {o['src']} → {o.get('dest')}: upstream can open connections into {o.get('dest')}"
            )
            open_.append(_entry(s, "zone_forwarding", proto="all", port="all", to=f"zone {o.get('dest')}"))
            continue
        if t == "redirect" and from_up(o) and o.get("target", "DNAT") == "DNAT":
            dest = o.get("dest_ip") or "router"
            e = _entry(
                s,
                "port_forward",
                proto=o.get("proto", "tcp udp"),
                port=o.get("src_dport") or "all",
                to=f"{dest}:{o.get('dest_port') or o.get('src_dport') or 'same'}",
            )
        elif t == "rule" and from_up(o) and o.get("target") == "ACCEPT":
            proto = o.get("proto", "tcp udp")
            e = _entry(
                s,
                "rule",
                proto=proto,
                port=o.get("dest_port") or ("all" if set(proto.split()) & {"tcp", "udp", "all"} else "—"),
                to=_rule_dest(o),
                icmp_type=o.get("icmp_type"),
            )
            if o.get("name") in OPENWRT_DEFAULT_RULES:
                e["openwrt_default"] = True
        else:
            continue
        if _enabled(o):
            open_.append(e)
            if e["kind"] == "port_forward" or (
                e["kind"] == "rule" and not e.get("openwrt_default") and e["port"] in ("all", "22", "80", "443")
            ):
                findings.append(f"{e['name'] or e['section']}: {e['proto']} {e['port']} → {e['to']}")
        else:
            closed.append(e)

    return {
        "upstream_zones": sorted(up),
        "findings": findings,
        "open": open_,
        "disabled": closed,
        "note": (
            "From the router's firewall config, not a scan from outside. Whatever sits upstream (another "
            "router's NAT and firewall) also decides what really arrives."
        ),
    }
