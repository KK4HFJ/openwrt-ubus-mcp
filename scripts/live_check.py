"""Live check against a real router. Opt-in: run by hand with OPENWRT_LIVE=1.

    OPENWRT_LIVE=1 python scripts/live_check.py          # reads OPENWRT_* from the environment / .env

It calls every tool through the MCP server, fails if any tool errors, and checks that no
secret value from the router's wireless or network config appears in any output. It prints
a short summary (counts, zone names, the redacted key), not the raw data.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from pathlib import Path

from openwrt_ubus_mcp.redact import MASK, SecretStore, redact
from openwrt_ubus_mcp.server import Settings, build_server
from openwrt_ubus_mcp.ubus import UbusAccessDenied, UbusClient, UbusError


def load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())


def structured(result) -> dict:
    if getattr(result, "is_error", False):
        raise SystemExit(f"tool error: {result.model_dump(mode='json')}")
    sc = getattr(result, "structured_content", None)
    if sc is not None:
        return sc.get("result", sc) if isinstance(sc, dict) else sc
    return json.loads(result.content[0].text)


async def main() -> int:
    if os.environ.get("OPENWRT_LIVE") != "1":
        print("skipped: set OPENWRT_LIVE=1 to run against a real router")
        return 0
    logging.getLogger("httpx").setLevel(logging.WARNING)
    load_dotenv(Path(__file__).resolve().parent.parent / ".env")
    s = Settings.from_env()

    # The reference: secret values straight from the router, never printed.
    reference = SecretStore()
    async with UbusClient(s.url, s.user, s.password, verify=s.verify_tls) as raw:
        has_wifi = True
        for config in ("wireless", "network"):
            try:
                redact(await raw.call("uci", "get", {"config": config}), reference)
            except UbusError as e:
                if not (config == "wireless" and e.code == 4):
                    raise
                has_wifi = False  # a router without Wi-Fi (e.g. a VM) has no wireless config
        refused = []
        for obj, method, args in [
            ("file", "read", {"path": "/etc/passwd"}),
            ("file", "exec", {"command": "/bin/true"}),
            # A section that doesn't exist: if the ACL ever let this through, rpcd would answer
            # "not found" and nothing would change, so the probe is safe either way.
            ("uci", "set", {"config": "system", "section": "mcp_acl_probe", "values": {"probe": "1"}}),
            ("uci", "set", {"config": "network", "section": "mcp_acl_probe", "values": {"probe": "1"}}),
            ("rc", "list", {}),
        ]:
            try:
                await raw.call(obj, method, args)
                raise SystemExit(f"ACL FAIL: {obj} {method} was allowed")
            except UbusAccessDenied:
                pass
            except UbusError as e:
                # rpcd refuses a method outside the ACL with -32002, and a config outside it with
                # ubus status 6 (the write login is allowed `uci set`, but only on dhcp and firewall).
                if e.code != 6:
                    raise SystemExit(f"ACL FAIL: {obj} {method} {args.get('config', '')} gave {e}") from None
            refused.append(f"{obj} {method} {args.get('config', '')}".strip())
    print(f"secret values learned from the router: {len(reference)}")
    print(f"refused by the ACL, as expected: {', '.join(refused)}")

    client = UbusClient(s.url, s.user, s.password, verify=s.verify_tls)
    mcp = build_server(client)
    calls = [
        ("router_info", {}),
        ("interfaces", {}),
        ("dhcp_leases", {}),
        ("wifi_status", {}),
        ("wifi_clients", {}),
        ("firewall_config", {}),
        ("system_log", {"lines": 200}),
    ]
    calls += [("uci_show", {"config": c}) for c in ("network", "dhcp", "firewall", "system", "wireless")]
    out = {}
    for name, args in calls:
        result = await mcp.call_tool(name, args)
        text = json.dumps(result.model_dump(mode="json"), default=str)
        if reference.scrub_text(text) != text:
            raise SystemExit(f"LEAK: {name} {args} returned a secret value")
        out[(name, json.dumps(args))] = structured(result)
    await client.aclose()

    info = out[("router_info", "{}")]["board"]
    print(f"router: {info.get('model')}, OpenWrt {info.get('release', {}).get('version')}")
    print(
        "interfaces:",
        ", ".join(f"{i['interface']}({'up' if i['up'] else 'down'})" for i in out[("interfaces", "{}")]["interfaces"]),
    )
    leases = out[("dhcp_leases", "{}")]
    print(f"dhcp leases: {len(leases['dhcp_leases'])} v4, {len(leases['dhcp6_leases'])} v6")
    radios = out[("wifi_status", "{}")]["radios"]
    print("radios:", ", ".join(f"{r['device']} ch {r.get('channel')}" for r in radios))
    print(f"wifi clients: {out[('wifi_clients', '{}')]['count']}")
    fw = out[("firewall_config", "{}")]
    print(
        "firewall zones:",
        ", ".join(z["options"].get("name", "?") for z in fw["zones"]),
        f"| forwardings {len(fw['forwardings'])}, rules {len(fw['rules'])}, redirects {len(fw['redirects'])}",
    )
    print(f"system log lines: {out[('system_log', json.dumps({'lines': 200}))]['count']}")
    wl = out[("uci_show", json.dumps({"config": "wireless"}))]["sections"]
    keys = [s["options"]["key"] for s in wl if "key" in s["options"]]
    print(f"wireless key options: {keys}")
    if has_wifi and (not keys or any(k != MASK for k in keys)):
        raise SystemExit("FAIL: wireless key not shown as ***")
    if not has_wifi:
        print("no wireless config on this router: the Wi-Fi key check was skipped")
    print("PASS: every tool answered, no secret value in any output")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
