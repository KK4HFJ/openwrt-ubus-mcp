"""The write flow every change goes through, and the phase 2 write tools.

Flow (docs/PLAN.md):

    stage (uci add/set/delete, in this server's own session)
      → preview: return ``uci changes`` and revert          (the default: confirm=False)
      → with confirm=True: ``uci apply {rollback: true, timeout}``
      → check: a *fresh* login reads ``system board``
      → probes (optional, see probes.py): TCP connections from this host, one shared deadline
      → all pass: ``uci confirm`` (same session as the apply)
      → any fail, or a probe unfinished at the deadline: no confirm; the router restores the old
        config by itself when the timeout ends, and we watch until the config is back as it was.

Staged changes are always reverted on any error, so nothing is ever left half-staged.
Every section the server creates is a *named* section starting ``mcp_``; the remove tools
refuse anything else unless ``force`` is set.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from collections.abc import Awaitable, Callable
from typing import Any

from .probes import PROBE_DEADLINE, RETRY, Connect, Target, run_probes, tcp_connect
from .ubus import UbusClient, UbusError

PREFIX = "mcp_"
APPLY_TIMEOUT = 30  # seconds the router waits for ``uci confirm`` before it rolls back
SETTLE = 5.0  # seconds to let rpcd finish reloading services before the check

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:-]{0,39}$")
SECTION_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
PORT_RE = re.compile(r"^(\d{1,5})(-(\d{1,5}))?$")
ZONE_RE = re.compile(r"^[A-Za-z0-9_]{1,11}$")

REDIRECT_PROTOS = ("tcp", "udp", "tcp udp")
RULE_PROTOS = ("tcp", "udp", "tcp udp", "icmp", "all")
TARGETS = ("ACCEPT", "REJECT", "DROP")
FAMILIES = ("ipv4", "ipv6", "any")


class InvalidInput(ValueError):
    """The request is wrong; nothing was staged."""


# -- validation --------------------------------------------------------------------------


def norm_mac(mac: str) -> str:
    if not MAC_RE.match(mac or ""):
        raise InvalidInput(f"not a MAC address: {mac!r} (want aa:bb:cc:dd:ee:ff)")
    m = mac.replace("-", ":").upper()
    if int(m[:2], 16) & 1:
        raise InvalidInput(f"{m} is a multicast MAC, not a device")
    return m


def check_hostname(name: str) -> str:
    if not HOSTNAME_RE.match(name or ""):
        raise InvalidInput(f"not a valid hostname: {name!r} (letters, digits and hyphens; no underscores)")
    return name


def check_label(name: str) -> str:
    if not LABEL_RE.match(name or ""):
        raise InvalidInput(f"name must be 1-40 characters: letters, digits, space . _ : - (got {name!r})")
    return name


def check_ports(ports: str | int, what: str) -> str:
    s = str(ports).strip()
    m = PORT_RE.match(s)
    if not m:
        raise InvalidInput(f"{what} must be a port or a range like 8000-8010 (got {ports!r})")
    lo, hi = int(m.group(1)), int(m.group(3) or m.group(1))
    if not (1 <= lo <= 65535 and 1 <= hi <= 65535 and lo <= hi):
        raise InvalidInput(f"{what} out of range 1-65535: {ports!r}")
    return s


def check_choice(value: str, choices: tuple[str, ...], what: str) -> str:
    if value not in choices:
        raise InvalidInput(f"{what} must be one of {', '.join(choices)} (got {value!r})")
    return value


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:40] or "x"


# -- router state the validators need ------------------------------------------------------


async def lan_network(c: UbusClient, interface: str = "lan") -> tuple[ipaddress.IPv4Network, ipaddress.IPv4Address]:
    data = await c.call("network.interface", "dump")
    for i in data.get("interface", []):
        if i.get("interface") == interface:
            for a in i.get("ipv4-address", []):
                iface = ipaddress.IPv4Interface(f"{a['address']}/{a['mask']}")
                return iface.network, iface.ip
    raise InvalidInput(f"interface {interface!r} has no IPv4 address")


async def check_lan_ip(c: UbusClient, ip: str, interface: str = "lan") -> str:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        raise InvalidInput(f"not an IPv4 address: {ip!r}") from None
    net, router = await lan_network(c, interface)
    if addr not in net:
        raise InvalidInput(f"{ip} is not in the {interface} network {net}")
    if addr in (net.network_address, net.broadcast_address, router):
        raise InvalidInput(f"{ip} is the {interface} network's own, broadcast or router address")
    return str(addr)


async def uci_values(c: UbusClient, config: str, session: str | None = None) -> dict[str, dict[str, Any]]:
    if session is None:
        data = await c.call("uci", "get", {"config": config})
    else:
        data = await c.call_in(session, "uci", "get", {"config": config})
    return data.get("values", {})


def _as_list(v: Any) -> list[str]:
    if v is None:
        return []
    return [str(x) for x in v] if isinstance(v, list) else str(v).split()


async def zones(c: UbusClient) -> list[str]:
    fw = await uci_values(c, "firewall")
    return [str(s.get("name")) for s in fw.values() if s.get(".type") == "zone" and s.get("name")]


async def check_zone(c: UbusClient, zone: str, what: str, allow_any: bool = False) -> str:
    if allow_any and zone == "*":
        return zone
    if not ZONE_RE.match(zone or ""):
        raise InvalidInput(f"{what} is not a zone name: {zone!r}")
    known = await zones(c)
    if zone not in known:
        raise InvalidInput(f"{what} {zone!r} is not a firewall zone (zones: {', '.join(known)})")
    return zone


# -- the flow ----------------------------------------------------------------------------


Stage = Callable[[str], Awaitable[dict[str, Any]]]


class Writer:
    """Runs one change at a time through preview → apply with rollback → check → confirm."""

    def __init__(
        self,
        client: UbusClient,
        *,
        timeout: int = APPLY_TIMEOUT,
        check: Callable[[], Awaitable[bool]] | None = None,
        settle: float = SETTLE,
        check_attempts: int = 3,
        check_interval: float = 3.0,
        probes: list[Target] | tuple[Target, ...] = (),
        probe_deadline: float = PROBE_DEADLINE,
        probe_connect: Connect = tcp_connect,
        probe_retry: float = RETRY,
        poll_interval: float = 2.0,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.c = client
        self.timeout = timeout
        self.check = check or client.fresh_check
        self.check_attempts = check_attempts
        self.check_interval = check_interval
        self.settle = settle
        if not 0 <= settle <= 20:
            raise ValueError("the settle delay must be between 0 and 20 s")
        self.probes = list(probes)
        self.probe_deadline = probe_deadline
        self.probe_connect = probe_connect
        self.probe_retry = probe_retry
        if self.probes and not 0 < probe_deadline <= 60:
            raise ValueError("the probe deadline must be more than 0 and at most 60 s")
        # The last check, and the probes after it, must finish well inside the rollback window,
        # or confirm comes too late.
        budget = settle + (check_attempts - 1) * check_interval + (probe_deadline if self.probes else 0)
        if budget > timeout - 10:
            raise ValueError(
                f"settle, check retries and the probe deadline add up to {budget:g} s; they must end at "
                f"least 10 s before the rollback timeout ({timeout} s)"
            )
        self.poll_interval = poll_interval
        self.sleep = sleep
        self.clock = clock
        self._lock = asyncio.Lock()

    async def _revert(self, session: str, configs: tuple[str, ...]) -> None:
        for cfg in configs:
            try:
                await self.c.call_in(session, "uci", "revert", {"config": cfg})
            except UbusError:
                pass

    async def _changes(self, session: str, configs: tuple[str, ...]) -> dict[str, list[Any]]:
        out = {}
        for cfg in configs:
            data = await self.c.call_in(session, "uci", "changes", {"config": cfg})
            ch = data.get("changes", []) if isinstance(data, dict) else []
            if ch:
                out[cfg] = ch
        return out

    async def _snapshot(self, session: str, configs: tuple[str, ...]) -> dict[str, Any]:
        return {cfg: await uci_values(self.c, cfg, session) for cfg in configs}

    async def run(self, configs: tuple[str, ...], summary: str, stage: Stage, confirm: bool) -> dict[str, Any]:
        async with self._lock:
            session = await self.c.session_id()
            await self._revert(session, configs)  # start clean, whatever an earlier crash left
            try:
                before = await self._snapshot(session, configs)
                detail = await stage(session)
                changes = await self._changes(session, configs)
            except BaseException:
                await self._revert(session, configs)
                raise
            if not changes:
                await self._revert(session, configs)
                return {"status": "no_change", "summary": summary, **detail}
            if not confirm:
                await self._revert(session, configs)
                return {
                    "status": "preview",
                    "summary": summary,
                    "changes": changes,
                    **detail,
                    "next": "Nothing has changed yet. Call again with confirm=true to apply. The router "
                    f"rolls the change back by itself if it isn't confirmed within {self.timeout} s.",
                }
            if self.probes:
                # Probe before applying: a target that is already unreachable would make every change
                # roll back, for a reason that has nothing to do with the change.
                try:
                    base = await run_probes(
                        self.probes, self.probe_deadline, connect=self.probe_connect, keep_trying=False
                    )
                except BaseException:
                    await self._revert(session, configs)
                    raise
                if not base.ok:
                    await self._revert(session, configs)
                    return {
                        "status": "not_applied",
                        "summary": summary,
                        "changes": changes,
                        **detail,
                        "probes": base.lines,
                        "message": "A probe already fails before the change, so nothing was applied. Fix "
                        "that target, or take it out of OPENWRT_PROBES, then try again.",
                    }
            return await self._apply(session, configs, summary, changes, detail, before)

    async def _apply(
        self,
        session: str,
        configs: tuple[str, ...],
        summary: str,
        changes: dict[str, list[Any]],
        detail: dict[str, Any],
        before: dict[str, Any],
    ) -> dict[str, Any]:
        t0 = self.clock()
        timeline: list[str] = []

        def mark(event: str) -> None:
            timeline.append(f"+{self.clock() - t0:5.1f}s {event}")

        try:
            await self.c.call_in(session, "uci", "apply", {"rollback": True, "timeout": self.timeout})
        except UbusError as e:
            await self._revert(session, configs)
            raise UbusError(f"the router refused to apply ({e}); nothing was changed") from None
        mark(f"uci apply (rollback armed, {self.timeout} s)")
        if self.settle:
            # rpcd reloads the affected services in the background after apply. Checking at once
            # proves only that the router answers, not that the change has taken effect.
            await self.sleep(self.settle)
            mark(f"waited {self.settle:g} s for services to reload")

        ok = False
        for attempt in range(1, self.check_attempts + 1):
            if attempt > 1:
                await self.sleep(self.check_interval)
            ok = await self.check()
            mark(f"check {attempt}: {'router answers' if ok else 'FAILED'}")
            if ok:
                break

        reason = "The check after apply failed"
        if ok and self.probes:
            res = await run_probes(self.probes, self.probe_deadline, connect=self.probe_connect, retry=self.probe_retry)
            for line in res.lines:
                mark(line)
            if not res.ok:
                ok = False
                reason = "A probe failed or did not finish within its deadline"

        if ok:
            try:
                await self.c.call_in(session, "uci", "confirm", {})
                mark("uci confirm")
                return {"status": "applied", "summary": summary, "changes": changes, **detail, "timeline": timeline}
            except UbusError as e:
                mark(f"uci confirm failed: {e}")

        # Not confirmed: the router restores the previous config when the timeout ends.
        restored = await self._wait_for(before, session, configs, t0, mark)
        return {
            "status": "rolled_back" if restored else "unknown",
            "summary": summary,
            "changes": changes,
            **detail,
            "timeline": timeline,
            "message": (
                f"{reason}, so the change was not confirmed and the router restored the previous config by itself."
                if restored
                else "The change was not confirmed, and the config did not return to its previous "
                "state in the expected time. Check the router (LuCI) before trying again."
            ),
        }

    async def _wait_for(
        self,
        before: dict[str, Any],
        session: str,
        configs: tuple[str, ...],
        t0: float,
        mark: Callable[[str], None],
    ) -> bool:
        deadline = t0 + self.timeout + 30
        mark("not confirmed: waiting for the router's rollback")
        last = ""
        while self.clock() < deadline:
            await self.sleep(self.poll_interval)
            try:
                # Look through a *new* session: when rpcd rolls back, it puts the reverted changes
                # back into the applying session as staged changes, so that session still "sees"
                # them although the router's config no longer has them.
                now = await self._snapshot(await self.c.fresh_session(), configs)
            except UbusError as e:
                why = f"read failed: {e}"  # services may be restarting
            else:
                if now == before:
                    mark("config is back as before (rolled back by the router)")
                    staged = await self._changes(session, configs)
                    if staged:
                        n = sum(len(v) for v in staged.values())
                        await self._revert(session, configs)
                        mark(f"cleared {n} change(s) rpcd put back as staged in our session")
                    return True
                why = "differs: " + _diff(before, now)
            if why != last:
                mark(why)
                last = why
        mark("gave up waiting")
        return False


def _diff(before: dict[str, Any], now: dict[str, Any]) -> str:
    """A short description of how two config snapshots differ (section names and options only)."""
    out = []
    for cfg in sorted(set(before) | set(now)):
        b, n = before.get(cfg, {}), now.get(cfg, {})
        for sec in sorted(set(b) | set(n)):
            if sec not in n:
                out.append(f"{cfg}.{sec} missing")
            elif sec not in b:
                out.append(f"{cfg}.{sec} new")
            elif b[sec] != n[sec]:
                keys = sorted(k for k in set(b[sec]) | set(n[sec]) if b[sec].get(k) != n[sec].get(k))
                out.append(f"{cfg}.{sec} {','.join(keys)}")
    return "; ".join(out[:6]) or "(equal)"


# -- the tools ---------------------------------------------------------------------------


def _find(values: dict[str, dict[str, Any]], typ: str, section: str | None, name: str | None) -> str:
    if section:
        if not SECTION_RE.match(section):
            raise InvalidInput(f"not a section id: {section!r}")
        s = values.get(section)
        if not s or s.get(".type") != typ:
            raise InvalidInput(f"no {typ} section {section!r}")
        return section
    if name:
        hits = [k for k, s in values.items() if s.get(".type") == typ and s.get("name") in (name, f"mcp:{name}")]
        if not hits:
            raise InvalidInput(f"no {typ} named {name!r}")
        if len(hits) > 1:
            raise InvalidInput(f"{len(hits)} {typ} sections are named {name!r}; give the section id")
        return hits[0]
    raise InvalidInput("give section (from uci_show) or name")


def _guard(section: str, force: bool, verb: str = "remove it") -> None:
    if not section.startswith(PREFIX) and not force:
        raise InvalidInput(
            f"section {section!r} wasn't made by this server (its id doesn't start with {PREFIX!r}); "
            f"pass force=true to {verb} anyway"
        )


def _unique_section(values: dict[str, Any], base: str) -> str:
    if base in values:
        raise InvalidInput(f"section {base!r} already exists; remove it first or pick another name")
    return base


async def static_lease_add(w: Writer, mac: str, ip: str, name: str, confirm: bool = False) -> dict[str, Any]:
    c = w.c
    mac, name = norm_mac(mac), check_hostname(name)
    ip = await check_lan_ip(c, ip)
    dhcp = await uci_values(c, "dhcp")
    for k, s in dhcp.items():
        if s.get(".type") != "host":
            continue
        if mac in [m.upper() for m in _as_list(s.get("mac"))]:
            raise InvalidInput(f"{mac} already has a static lease (section {k})")
        if s.get("ip") == ip:
            raise InvalidInput(f"{ip} is already reserved (section {k})")
        if str(s.get("name", "")).lower() == name.lower():
            raise InvalidInput(f"the name {name!r} is already used by a static lease (section {k})")
    section = _unique_section(dhcp, PREFIX + "lease_" + mac.replace(":", "").lower())

    async def stage(session: str) -> dict[str, Any]:
        await c.call_in(
            session,
            "uci",
            "add",
            {"config": "dhcp", "type": "host", "name": section, "values": {"name": name, "mac": mac, "ip": ip}},
        )
        return {"section": section}

    return await w.run(("dhcp",), f"static lease {name}: {mac} -> {ip}", stage, confirm)


async def _remove(
    w: Writer, config: str, typ: str, section: str | None, name: str | None, force: bool, confirm: bool, what: str
) -> dict[str, Any]:
    c = w.c
    values = await uci_values(c, config)
    sec = _find(values, typ, section, name)
    _guard(sec, force)
    old = {k: v for k, v in values[sec].items() if not k.startswith(".")}

    async def stage(session: str) -> dict[str, Any]:
        await c.call_in(session, "uci", "delete", {"config": config, "section": sec})
        return {"section": sec, "removing": old}

    return await w.run((config,), f"remove {what} {sec}", stage, confirm)


def _is_enabled(sec: dict[str, Any]) -> bool:
    return str(sec.get("enabled", "1")).lower() not in ("0", "off", "no", "false")


async def _set_enabled(
    w: Writer,
    typ: str,
    what: str,
    section: str | None,
    name: str | None,
    names: list[str] | None,
    enabled: bool,
    force: bool,
    confirm: bool,
) -> dict[str, Any]:
    """Turn firewall sections on or off in place (the ``enabled`` option): nothing is deleted, and turning one
    back on restores it exactly. Several at once go in one apply, so they open or close together."""
    c = w.c
    values = await uci_values(c, "firewall")
    picks: list[str] = []
    if section or name:
        picks.append(_find(values, typ, section, name))
    for n in names or []:
        picks.append(_find(values, typ, n if SECTION_RE.match(n) and n in values else None, n))
    if not picks:
        raise InvalidInput("give section, name, or names")
    picks = list(dict.fromkeys(picks))
    state = "on" if enabled else "off"
    for sec in picks:
        _guard(sec, force, f"turn it {state}")
    todo = [sec for sec in picks if _is_enabled(values[sec]) != enabled]
    if not todo:
        names_ = ", ".join(str(values[sec].get("name") or sec) for sec in picks)
        return {"status": "no_change", "summary": f"{what}: already {state}: {names_}"}

    async def stage(session: str) -> dict[str, Any]:
        for sec in todo:
            await c.call_in(
                session,
                "uci",
                "set",
                {"config": "firewall", "section": sec, "values": {"enabled": "1" if enabled else "0"}},
            )
        return {"turning_" + state: {sec: values[sec].get("name") for sec in todo}}

    labels = ", ".join(str(values[sec].get("name") or sec) for sec in todo)
    return await w.run(("firewall",), f"{what} {state}: {labels}", stage, confirm)


async def port_forward_set_enabled(
    w: Writer,
    enabled: bool,
    section: str | None = None,
    name: str | None = None,
    names: list[str] | None = None,
    force: bool = False,
    confirm: bool = False,
) -> dict[str, Any]:
    return await _set_enabled(w, "redirect", "port forward", section, name, names, enabled, force, confirm)


async def firewall_rule_set_enabled(
    w: Writer,
    enabled: bool,
    section: str | None = None,
    name: str | None = None,
    names: list[str] | None = None,
    force: bool = False,
    confirm: bool = False,
) -> dict[str, Any]:
    return await _set_enabled(w, "rule", "firewall rule", section, name, names, enabled, force, confirm)


async def static_lease_remove(
    w: Writer, section: str | None = None, mac: str | None = None, force: bool = False, confirm: bool = False
) -> dict[str, Any]:
    if mac and not section:
        m = norm_mac(mac)
        dhcp = await uci_values(w.c, "dhcp")
        hits = [
            k for k, s in dhcp.items() if s.get(".type") == "host" and m in [x.upper() for x in _as_list(s.get("mac"))]
        ]
        if not hits:
            raise InvalidInput(f"no static lease for {m}")
        section = hits[0]
    return await _remove(w, "dhcp", "host", section, None, force, confirm, "static lease")


async def port_forward_add(
    w: Writer,
    name: str,
    src_dport: str,
    dest_ip: str,
    dest_port: str | None = None,
    proto: str = "tcp udp",
    src: str = "wan",
    dest: str = "lan",
    enabled: bool = True,
    confirm: bool = False,
) -> dict[str, Any]:
    c = w.c
    name = check_label(name)
    src_dport = check_ports(src_dport, "src_dport")
    dest_port = check_ports(dest_port, "dest_port") if dest_port else src_dport
    proto = check_choice(proto, REDIRECT_PROTOS, "proto")
    src = await check_zone(c, src, "src")
    dest = await check_zone(c, dest, "dest")
    dest_ip = await check_lan_ip(c, dest_ip, dest)
    fw = await uci_values(c, "firewall")
    for k, s in fw.items():
        if (
            s.get(".type") == "redirect"
            and s.get("src") == src
            and s.get("src_dport") == src_dport
            and set(_as_list(s.get("proto") or "tcp udp")) & set(proto.split())
        ):
            raise InvalidInput(f"{src} port {src_dport} is already forwarded (section {k})")
    section = _unique_section(fw, PREFIX + "fwd_" + slug(name))
    values = {
        "name": f"mcp:{name}",
        "target": "DNAT",
        "src": src,
        "dest": dest,
        "proto": proto,
        "src_dport": src_dport,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "enabled": "1" if enabled else "0",
    }

    async def stage(session: str) -> dict[str, Any]:
        await c.call_in(
            session, "uci", "add", {"config": "firewall", "type": "redirect", "name": section, "values": values}
        )
        return {"section": section}

    state = "" if enabled else " (disabled)"
    return await w.run(
        ("firewall",), f"port forward {name}: {src}:{src_dport}/{proto} -> {dest_ip}:{dest_port}{state}", stage, confirm
    )


async def port_forward_remove(
    w: Writer, section: str | None = None, name: str | None = None, force: bool = False, confirm: bool = False
) -> dict[str, Any]:
    return await _remove(w, "firewall", "redirect", section, name, force, confirm, "port forward")


async def firewall_rule_add(
    w: Writer,
    name: str,
    src: str,
    target: str = "ACCEPT",
    proto: str = "tcp udp",
    dest: str | None = None,
    dest_port: str | None = None,
    src_ip: str | None = None,
    dest_ip: str | None = None,
    family: str = "any",
    enabled: bool = True,
    confirm: bool = False,
) -> dict[str, Any]:
    c = w.c
    name = check_label(name)
    src = await check_zone(c, src, "src", allow_any=True)
    if dest is not None:
        dest = await check_zone(c, dest, "dest", allow_any=True)
    target = check_choice(target.upper(), TARGETS, "target")
    proto = check_choice(proto, RULE_PROTOS, "proto")
    family = check_choice(family, FAMILIES, "family")
    if dest_port is not None:
        if proto not in REDIRECT_PROTOS:
            raise InvalidInput("dest_port needs proto tcp, udp or 'tcp udp'")
        dest_port = check_ports(dest_port, "dest_port")
    for what, v in (("src_ip", src_ip), ("dest_ip", dest_ip)):
        if v is not None:
            try:
                ipaddress.ip_network(v, strict=False)
            except ValueError:
                raise InvalidInput(f"{what} is not an address or network: {v!r}") from None
    fw = await uci_values(c, "firewall")
    section = _unique_section(fw, PREFIX + "rule_" + slug(name))
    values: dict[str, Any] = {
        "name": f"mcp:{name}",
        "src": src,
        "proto": proto,
        "target": target,
        "enabled": "1" if enabled else "0",
    }
    for k, v in (("dest", dest), ("dest_port", dest_port), ("src_ip", src_ip), ("dest_ip", dest_ip)):
        if v is not None:
            values[k] = v
    if family != "any":
        values["family"] = family

    async def stage(session: str) -> dict[str, Any]:
        await c.call_in(
            session, "uci", "add", {"config": "firewall", "type": "rule", "name": section, "values": values}
        )
        return {"section": section}

    state = "" if enabled else " (disabled)"
    return await w.run(("firewall",), f"firewall rule {name}: {target} from {src}{state}", stage, confirm)


async def firewall_rule_remove(
    w: Writer, section: str | None = None, name: str | None = None, force: bool = False, confirm: bool = False
) -> dict[str, Any]:
    return await _remove(w, "firewall", "rule", section, name, force, confirm, "firewall rule")


async def pending_changes(w: Writer) -> dict[str, Any]:
    session = await w.c.session_id()
    changes = await w._changes(session, ("dhcp", "firewall"))
    return {
        "changes": changes,
        "note": "Staged changes belong to one login session. This lists this server's own; changes "
        "staged in LuCI (Save without Apply) are not visible here.",
    }
