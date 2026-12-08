"""exposed_ports: what the upstream network can reach, read from the firewall config."""

from __future__ import annotations

from typing import Any

import pytest
from fake_ubus import PASSWORD, USER, FakeUbus

from openwrt_ubus_mcp import tools
from openwrt_ubus_mcp.ubus import UbusClient


@pytest.fixture
def fake() -> FakeUbus:
    return FakeUbus()


@pytest.fixture
async def client(fake: FakeUbus):
    c = UbusClient("http://192.168.1.1/ubus", USER, PASSWORD, transport=fake.transport())
    yield c
    await c.aclose()


def fw(fake: FakeUbus, sid: str, typ: str, /, **opts: Any) -> None:
    fake.committed["firewall"][sid] = {
        ".type": typ,
        ".name": sid,
        ".index": len(fake.committed["firewall"]),
        ".anonymous": False,
        **opts,
    }


def by_name(entries: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {e["name"] or e["section"]: e for e in entries}


async def test_defaults(client: UbusClient) -> None:
    r = await tools.exposed_ports(client)
    assert r["upstream_zones"] == ["wan"]
    o = by_name(r["open"])
    assert o["mqtt-tls"] == {
        "kind": "port_forward",
        "section": "cfg06",
        "name": "mqtt-tls",
        "proto": "tcp udp",
        "port": "8883",
        "to": "192.168.1.20:8883",
        "made_by_server": False,
    }
    assert o["Allow-DHCP-Renew"]["openwrt_default"] is True and o["Allow-DHCP-Renew"]["to"] == "router"
    assert r["findings"] == ["mqtt-tls: tcp udp 8883 → 192.168.1.20:8883"]  # the default rule isn't a finding
    assert r["disabled"] == []
    assert "not a scan" in r["note"]


async def test_server_made_and_disabled_forwards(client: UbusClient, fake: FakeUbus) -> None:
    fw(
        fake,
        "mcp_fwd_traefik_http",
        "redirect",
        name="mcp:traefik-http",
        src="wan",
        src_dport="80",
        dest="lan",
        dest_ip="192.168.1.189",
        dest_port="80",
        proto="tcp",
        target="DNAT",
        enabled="0",
    )
    fw(
        fake,
        "mcp_fwd_ssh_pi",
        "redirect",
        name="mcp:ssh-pi",
        src="wan",
        src_dport="2222",
        dest_ip="192.168.1.189",
        dest_port="22",
        proto="tcp",
    )
    r = await tools.exposed_ports(client)
    assert by_name(r["open"])["mcp:ssh-pi"]["made_by_server"] is True
    assert by_name(r["open"])["mcp:ssh-pi"]["to"] == "192.168.1.189:22"
    [d] = r["disabled"]
    assert d["name"] == "mcp:traefik-http" and d["made_by_server"] is True
    assert not any("traefik" in f for f in r["findings"])


async def test_lan_side_rules_are_not_exposure(client: UbusClient, fake: FakeUbus) -> None:
    # The management lockdown: lan-sourced rules say nothing about what upstream can reach.
    fw(
        fake,
        "mcp_rule_mgmt_allow_pi",
        "rule",
        name="mcp:mgmt-allow-pi",
        src="lan",
        src_ip="192.168.1.189",
        proto="tcp",
        target="ACCEPT",
    )
    fw(fake, "cfgsnat", "redirect", name="snat", src="lan", dest="wan", target="SNAT", snat_ip="10.0.0.9")
    r = await tools.exposed_ports(client)
    names = {e["name"] for e in r["open"] + r["disabled"]}
    assert "mcp:mgmt-allow-pi" not in names and "snat" not in names


async def test_management_open_to_wan_is_a_finding(client: UbusClient, fake: FakeUbus) -> None:
    fw(
        fake,
        "cfgssh",
        "rule",
        name="ssh-in",
        src="wan",
        proto="tcp",
        dest_port="22",
        target="ACCEPT",
        src_ip="10.0.161.65",
    )
    fw(fake, "cfgicmp", "rule", name="ping-anyone", src="*", proto="icmp", icmp_type="echo-request", target="ACCEPT")
    fw(fake, "cfgdrop", "rule", name="drop-telnet", src="wan", proto="tcp", dest_port="23", target="DROP")
    r = await tools.exposed_ports(client)
    o = by_name(r["open"])
    assert o["ssh-in"]["only_from"] == "10.0.161.65" and o["ssh-in"]["to"] == "router"
    assert "ssh-in: tcp 22 → router" in r["findings"]
    assert o["ping-anyone"]["port"] == "—" and o["ping-anyone"]["icmp_type"] == "echo-request"
    assert "drop-telnet" not in o


@pytest.mark.parametrize(
    ("opts", "port", "to"),
    [
        ({"proto": "esp", "dest": "lan"}, "—", "forwarded to zone lan"),
        ({"proto": "igmp"}, "—", "router"),
        ({"proto": "tcp", "dest": "*"}, "all", "forwarded to any zone"),
        ({"proto": "udp", "dest": "lan", "dest_ip": "192.168.1.9"}, "all", "forwarded to 192.168.1.9"),
    ],
)
async def test_rule_port_and_destination_wording(
    client: UbusClient, fake: FakeUbus, opts: dict[str, str], port: str, to: str
) -> None:
    fw(fake, "cfgx", "rule", name="x", src="wan", target="ACCEPT", **opts)
    e = by_name((await tools.exposed_ports(client))["open"])["x"]
    assert (e["port"], e["to"]) == (port, to)


async def test_wide_open_wan_zone(client: UbusClient, fake: FakeUbus) -> None:
    fake.committed["firewall"]["cfg03"]["input"] = "ACCEPT"
    fw(fake, "cfgfwd", "forwarding", src="wan", dest="lan")
    r = await tools.exposed_ports(client)
    assert r["findings"][0].startswith("zone 'wan' accepts all input")
    assert any(f.startswith("forwarding wan → lan") for f in r["findings"])
    assert {e["kind"] for e in r["open"]} >= {"zone_policy", "zone_forwarding"}


async def test_upstream_zone_found_by_network_or_masq(client: UbusClient, fake: FakeUbus) -> None:
    fake.committed["firewall"]["cfg03"]["name"] = "upstream"
    fake.committed["firewall"]["cfg06"]["src"] = "upstream"
    r = await tools.exposed_ports(client)
    assert r["upstream_zones"] == ["upstream"] and "mqtt-tls" in by_name(r["open"])
