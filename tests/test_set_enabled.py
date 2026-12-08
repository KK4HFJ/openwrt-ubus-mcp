"""Turning port forwards and firewall rules on and off in place."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from fake_ubus import PASSWORD, USER, FakeUbus

from openwrt_ubus_mcp import writes
from openwrt_ubus_mcp.server import build_server
from openwrt_ubus_mcp.ubus import UbusClient
from openwrt_ubus_mcp.writes import InvalidInput, Writer

URL = "http://192.168.1.1/ubus"


@pytest.fixture
def fake() -> FakeUbus:
    f = FakeUbus()
    fw = f.committed["firewall"]
    for i, (sid, name, port) in enumerate(
        [("mcp_fwd_traefik_http", "mcp:traefik-http", "80"), ("mcp_fwd_traefik_https", "mcp:traefik-https", "443")]
    ):
        fw[sid] = {
            ".type": "redirect",
            ".name": sid,
            ".index": 10 + i,
            ".anonymous": False,
            "name": name,
            "src": "wan",
            "src_dport": port,
            "dest": "lan",
            "dest_ip": "192.168.1.189",
            "dest_port": port,
            "proto": "tcp",
            "target": "DNAT",
            "enabled": "0",
        }
    fw["mcp_rule_mgmt_block_ssh"] = {
        ".type": "rule",
        ".name": "mcp_rule_mgmt_block_ssh",
        ".index": 12,
        ".anonymous": False,
        "name": "mcp:mgmt-block-ssh",
        "src": "lan",
        "proto": "tcp",
        "dest_port": "22",
        "target": "REJECT",
    }
    return f


@pytest.fixture
async def client(fake: FakeUbus):
    c = UbusClient(URL, USER, PASSWORD, transport=fake.transport())
    yield c
    await c.aclose()


@pytest.fixture
def w(client: UbusClient, fake: FakeUbus) -> Writer:
    return Writer(client, sleep=fake.sleep, clock=fake.clock)


def fw(fake: FakeUbus) -> dict[str, Any]:
    return fake.committed["firewall"]


async def test_open_both_forwards_in_one_change(w: Writer, fake: FakeUbus) -> None:
    before = copy.deepcopy(fw(fake))
    r = await writes.port_forward_set_enabled(w, True, names=["traefik-http", "mcp:traefik-https"])
    assert r["status"] == "preview" and fw(fake) == before
    r = await writes.port_forward_set_enabled(w, True, names=["traefik-http", "mcp:traefik-https"], confirm=True)
    assert r["status"] == "applied", r
    assert fw(fake)["mcp_fwd_traefik_http"]["enabled"] == "1" == fw(fake)["mcp_fwd_traefik_https"]["enabled"]
    assert [m for o, m, _ in fake.calls if o == "uci"].count("apply") == 1  # one change, one rollback window
    # nothing else moved: same options apart from enabled
    for sid in ("mcp_fwd_traefik_http", "mcp_fwd_traefik_https"):
        assert {k: v for k, v in fw(fake)[sid].items() if k != "enabled"} == {
            k: v for k, v in before[sid].items() if k != "enabled"
        }


async def test_close_again_and_no_change_when_already_there(w: Writer, fake: FakeUbus) -> None:
    await writes.port_forward_set_enabled(w, True, name="traefik-http", confirm=True)
    r = await writes.port_forward_set_enabled(w, False, section="mcp_fwd_traefik_http", confirm=True)
    assert r["status"] == "applied" and fw(fake)["mcp_fwd_traefik_http"]["enabled"] == "0"
    again = await writes.port_forward_set_enabled(w, False, names=["traefik-http", "traefik-https"], confirm=True)
    assert again["status"] == "no_change"
    assert again["summary"] == "port forward: already off: mcp:traefik-http, mcp:traefik-https"


async def test_only_the_ones_not_yet_in_state_are_staged(w: Writer, fake: FakeUbus) -> None:
    fw(fake)["mcp_fwd_traefik_http"]["enabled"] = "1"
    r = await writes.port_forward_set_enabled(w, True, names=["traefik-http", "traefik-https"])
    assert r["changes"] == {"firewall": [["set", "mcp_fwd_traefik_https", "enabled", "1"]]}


async def test_luci_made_entries_need_force(w: Writer, fake: FakeUbus) -> None:
    with pytest.raises(InvalidInput, match="force=true to turn it off anyway"):
        await writes.port_forward_set_enabled(w, False, name="mqtt-tls", confirm=True)
    with pytest.raises(InvalidInput, match="force=true"):
        await writes.firewall_rule_set_enabled(w, False, name="Allow-DHCP-Renew", confirm=True)
    r = await writes.port_forward_set_enabled(w, False, name="mqtt-tls", force=True, confirm=True)
    assert r["status"] == "applied" and fw(fake)["cfg06"]["enabled"] == "0"


async def test_one_bad_name_stages_nothing(w: Writer, fake: FakeUbus) -> None:
    before = copy.deepcopy(fw(fake))
    with pytest.raises(InvalidInput, match="no redirect named"):
        await writes.port_forward_set_enabled(w, True, names=["traefik-http", "nope"], confirm=True)
    with pytest.raises(InvalidInput, match="give section, name, or names"):
        await writes.port_forward_set_enabled(w, True)
    with pytest.raises(InvalidInput, match="no redirect section"):  # a rule's section isn't a forward
        await writes.port_forward_set_enabled(w, True, section="mcp_rule_mgmt_block_ssh")
    assert fw(fake) == before and all(not ops for ops in fake.staged.values())


async def test_rule_off_and_on(w: Writer, fake: FakeUbus) -> None:
    r = await writes.firewall_rule_set_enabled(w, False, name="mgmt-block-ssh", confirm=True)
    assert r["status"] == "applied" and fw(fake)["mcp_rule_mgmt_block_ssh"]["enabled"] == "0"
    r = await writes.firewall_rule_set_enabled(w, True, name="mgmt-block-ssh", confirm=True)
    assert fw(fake)["mcp_rule_mgmt_block_ssh"]["enabled"] == "1"


async def test_rolled_back_when_the_router_stops_answering(client: UbusClient, fake: FakeUbus) -> None:
    async def lost() -> bool:
        return False

    w = Writer(client, check=lost, sleep=fake.sleep, clock=fake.clock)
    r = await writes.firewall_rule_set_enabled(w, False, name="mgmt-block-ssh", confirm=True)
    assert r["status"] == "rolled_back"
    assert "enabled" not in fw(fake)["mcp_rule_mgmt_block_ssh"]


async def test_through_the_server_and_exposed_ports_agrees(client: UbusClient, fake: FakeUbus) -> None:
    from openwrt_ubus_mcp import tools

    mcp = build_server(client, Writer(client, sleep=fake.sleep, clock=fake.clock))
    out = await mcp.call_tool("port_forward_set_enabled", {"enabled": True, "names": ["traefik-http"], "confirm": True})
    assert '"status": "applied"' in json.dumps(out.model_dump(mode="json"), default=str)
    exp = await tools.exposed_ports(client)
    assert "mcp:traefik-http" in {e["name"] for e in exp["open"]}
    assert "mcp:traefik-https" in {e["name"] for e in exp["disabled"]}
