"""The admin override: audit and harden router access. Only with the separate admin login.

The everyday login (``mcp``) can't read or change any of this; the router refuses. The admin tools use a
second login, ``mcp-admin`` (``install.sh --admin``), which has the ``openwrt-ubus-mcp-admin`` ACL group,
and the server offers them only when ``OPENWRT_ADMIN_PASSWORD`` is set. Two keys: the server's setting
decides whether the tools exist, and the router decides whether they work.

Nothing here reads a secret out: the audit reports whether a root password is set (by trying an empty
one), whether SSH keys exist (``file stat`` on one path, never its content), and a Wi-Fi password's
length, never its value. Every result still goes through redaction.
"""

from __future__ import annotations

from typing import Any

from .redact import SECRET_OPTIONS
from .ubus import NULL_SESSION, UbusAccessDenied, UbusClient, UbusError
from .writes import InvalidInput, Writer, uci_values

AUTHORIZED_KEYS = "/etc/dropbear/authorized_keys"
WEAK_WIFI_LEN = 12  # below this, a WPA passphrase is guessable offline from one captured handshake
HARDENED_ENC = "sae-mixed"  # WPA2 + WPA3: WPA3 where the device can, WPA2-only devices keep working
WIFI_SETTLE = 12.0  # the radio restarts; the server's host may be on that Wi-Fi
# Seen live (2026-12-08): the Pi, itself on that Wi-Fi, answered on check 3 of 3 at +23 s. More tries
# and a longer rollback window, so a slow reconnect isn't mistaken for a broken change.
WIFI_TIMEOUT = 60
WIFI_CHECKS = 10


def _on(v: Any, default: bool = True) -> bool:
    if v is None:
        return default
    return str(v).lower() in ("1", "on", "yes", "true", "enabled")


def _find(sev: str, what: str, fix: str = "") -> dict[str, str]:
    f = {"severity": sev, "finding": what}
    if fix:
        f["fix"] = fix
    return f


async def root_password_set(c: UbusClient) -> bool | None:
    """True if root has a password (an empty-password root login is refused), False if it hasn't,
    None if the router couldn't say."""
    try:
        await c._rpc(NULL_SESSION, "session", "login", {"username": "root", "password": ""})
    except UbusError as e:
        return True if e.code == 6 else None  # 6: permission denied, the login was refused
    return False


async def authorized_keys(c: UbusClient) -> bool | None:
    """Whether dropbear's authorized_keys exists and isn't empty. None if the router couldn't say."""
    try:
        st = await c.call("file", "stat", {"path": AUTHORIZED_KEYS})
    except UbusAccessDenied:
        return None
    except UbusError as e:
        return False if e.code == 4 else None  # 4: not found
    return int(st.get("size", 0)) > 0 if isinstance(st, dict) else None


async def security_audit(c: UbusClient) -> dict[str, Any]:
    findings: list[dict[str, str]] = []

    root = await root_password_set(c)
    if root is False:
        findings.append(_find("critical", "root has no password", "set one in LuCI: System → Administration"))
    elif root is None:
        findings.append(_find("info", "couldn't tell whether root has a password"))

    keys = await authorized_keys(c)
    ssh = []
    for name, s in (await uci_values(c, "dropbear")).items():
        if s.get(".type") != "dropbear":
            continue
        inst = {
            "instance": name,
            "password_login": _on(s.get("PasswordAuth")),
            "root_password_login": _on(s.get("RootPasswordAuth")),
            "interface": s.get("Interface") or "all",
            "port": s.get("Port") or "22",
            "enabled": _on(s.get("enable"), True),
        }
        ssh.append(inst)
        if inst["enabled"] and inst["password_login"]:
            if keys:
                fix = "log in with your key to prove the router takes it, then ssh_key_only"
            else:
                fix = "add your SSH key in LuCI (System → Administration → SSH-Keys), then ssh_key_only"
            findings.append(_find("warning", f"SSH {name} accepts password logins", fix))
        if inst["enabled"] and inst["interface"] == "all":
            findings.append(
                _find("info", f"SSH {name} listens on every interface (the firewall decides who reaches it)")
            )

    wifi = []
    for name, s in (await uci_values(c, "wireless")).items():
        if s.get(".type") != "wifi-iface" or s.get("mode") != "ap":
            continue
        enc = str(s.get("encryption") or "none")
        secret = s.get("key") or s.get("sae_password") or ""
        ap = {
            "interface": name,
            "ssid": s.get("ssid"),
            "encryption": enc,
            "password_length": len(str(secret)) if secret else 0,
            "wps": _on(s.get("wps_pushbutton"), False) or _on(s.get("wps_label"), False),
            "disabled": _on(s.get("disabled"), False),
        }
        wifi.append(ap)
        if ap["disabled"]:
            continue
        label = f"Wi-Fi {ap['ssid']!r}"
        if enc in ("none", "owe") or enc.startswith("wep"):
            findings.append(_find("critical", f"{label} is open or uses WEP ({enc})"))
        elif enc.startswith("psk") and "sae" not in enc:
            findings.append(_find("warning", f"{label} uses WPA2 only ({enc})", "wifi_harden: WPA2/WPA3 mixed"))
        if 0 < ap["password_length"] < WEAK_WIFI_LEN:
            findings.append(
                _find("warning", f"{label} password is {ap['password_length']} characters", "use 16 or more")
            )
        if ap["wps"]:
            findings.append(_find("warning", f"{label} has WPS on", "wifi_harden turns it off"))

    logins = []
    for s in (await uci_values(c, "rpcd")).values():
        if s.get(".type") == "login":
            read, write = s.get("read") or [], s.get("write") or []
            logins.append(
                {
                    "username": s.get("username"),
                    "read": read if isinstance(read, list) else [read],
                    "write": write if isinstance(write, list) else [write],
                }
            )

    mgmt = []
    for s in (await uci_values(c, "firewall")).values():
        if s.get(".type") != "rule" or s.get("dest") or not _on(s.get("enabled"), True):
            continue
        port = str(s.get("dest_port") or "")
        if s.get("src") == "wan" and s.get("target") == "ACCEPT" and set(port.split()) & {"22", "80", "443"}:
            findings.append(_find("critical", f"rule {s.get('name')!r} opens router management ({port}) to WAN"))
        if str(s.get("name", "")).startswith("mcp:mgmt-"):
            mgmt.append({"rule": s["name"], "src_ip": s.get("src_ip"), "port": port or None, "target": s.get("target")})
    if not mgmt:
        findings.append(_find("info", "every lab device can reach the router's login (no mgmt allow/block rules)"))

    order = {"critical": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda f: order[f["severity"]])
    return {
        "findings": findings,
        "root_password_set": root,
        "ssh_keys_installed": keys,
        **({"ssh_keys_note": KEYS_UNVERIFIED} if keys else {}),
        "ssh": ssh,
        "wifi": wifi,
        "logins": logins,
        "management_rules": mgmt,
    }


KEYS_UNVERIFIED = (
    "the audit sees only that the key file isn't empty. It can't read the keys, so it can't tell their "
    "types or whether this router's dropbear accepts them (small-flash builds skip ed25519 keys silently). "
    "Only a real key login proves a key works."
)

KEY_LOGIN_UNTESTED = (
    "log in with your key first (ssh root@<router>, no password asked), then pass key_login_tested=true. "
    "A key file existing isn't enough: the router may not take the key's type. Small-flash OpenWrt builds "
    "leave ed25519 out of dropbear and skip such keys silently; RSA works everywhere. The rollback can't "
    "catch an SSH lockout: its check logs in over ubus, not SSH."
)


async def ssh_key_only(w: Writer, confirm: bool = False, key_login_tested: bool = False) -> dict[str, Any]:
    c = w.c
    if confirm and not key_login_tested:
        raise InvalidInput(KEY_LOGIN_UNTESTED)
    keys = await authorized_keys(c)
    if not keys:
        raise InvalidInput(
            "no SSH keys are installed (or the router wouldn't say), so turning password login off would "
            "lock SSH out. Add your key in LuCI: System → Administration → SSH-Keys."
        )
    instances = [n for n, s in (await uci_values(c, "dropbear")).items() if s.get(".type") == "dropbear"]
    if not instances:
        raise InvalidInput("no dropbear (SSH) instance is configured")

    async def stage(session: str) -> dict[str, Any]:
        for n in instances:
            await c.call_in(
                session,
                "uci",
                "set",
                {"config": "dropbear", "section": n, "values": {"PasswordAuth": "off", "RootPasswordAuth": "off"}},
            )
        return {"instances": instances}

    r = await w.run(("dropbear",), "SSH: key-only (password logins off)", stage, confirm)
    if r.get("status") == "preview":
        r["note"] = (
            "To apply: confirm=true and key_login_tested=true, after a key login has just worked. "
            + (KEY_LOGIN_UNTESTED.split(". ", 1)[1])
        )
    else:
        r["note"] = (
            "The check after apply logs in over ubus, not SSH. Before closing your current SSH session, "
            "open a new one with your key to be sure it works. LuCI stays the way back in."
        )
    return r


async def wifi_harden(w: Writer, confirm: bool = False) -> dict[str, Any]:
    c = w.c
    wl = await uci_values(c, "wireless")
    plan: dict[str, dict[str, str]] = {}
    for n, s in wl.items():
        if s.get(".type") != "wifi-iface" or s.get("mode") != "ap" or _on(s.get("disabled"), False):
            continue
        enc = str(s.get("encryption") or "none")
        values: dict[str, str] = {}
        if enc.startswith("psk2") and "sae" not in enc:
            values["encryption"] = HARDENED_ENC
            values["ieee80211w"] = "1"  # management frame protection: optional, as WPA3 needs
        if _on(s.get("wps_pushbutton"), False):
            values["wps_pushbutton"] = "0"
        if values:
            plan[n] = values
    if not plan:
        return {"status": "no_change", "summary": "Wi-Fi: already WPA3-capable with WPS off (or nothing to change)"}
    for values in plan.values():
        assert not SECRET_OPTIONS & {k.lower() for k in values}  # never touches a password

    async def stage(session: str) -> dict[str, Any]:
        for n, values in plan.items():
            await c.call_in(session, "uci", "set", {"config": "wireless", "section": n, "values": values})
        return {"interfaces": list(plan)}

    r = await w.run(("wireless",), "Wi-Fi: WPA2/WPA3 mixed, WPS off", stage, confirm)
    r["note"] = (
        "The radio restarts, so every Wi-Fi device reconnects. Devices that only speak WPA2 keep working. If the "
        "machine running this server loses Wi-Fi and can't log in again, the router rolls the change back."
    )
    return r
