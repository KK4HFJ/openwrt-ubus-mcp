"""Phase 2: the write flow and the write tools, against the fake router."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from fake_ubus import ALL_SECRETS, PASSWORD, USER, WIFI_KEY, FakeUbus

from openwrt_ubus_mcp import writes
from openwrt_ubus_mcp.server import build_server
from openwrt_ubus_mcp.ubus import UbusClient, UbusError
from openwrt_ubus_mcp.writes import InvalidInput, Writer

URL = "http://192.168.1.1/ubus"


@pytest.fixture
def fake() -> FakeUbus:
    return FakeUbus()


@pytest.fixture
async def client(fake: FakeUbus):
    c = UbusClient(URL, USER, PASSWORD, transport=fake.transport())
    yield c
    await c.aclose()


def make_writer(client: UbusClient, fake: FakeUbus, check_ok: bool | None = None, **kw: Any) -> Writer:
    check = None
    if check_ok is not None:

        async def check() -> bool:  # type: ignore[misc]
            return check_ok

    return Writer(client, check=check, sleep=fake.sleep, clock=fake.clock, **kw)


@pytest.fixture
def w(client: UbusClient, fake: FakeUbus) -> Writer:
    return make_writer(client, fake)


def methods(fake: FakeUbus) -> list[str]:
    return [m for o, m, _ in fake.calls if o == "uci"]


def nothing_staged(fake: FakeUbus) -> bool:
    return all(not ops for ops in fake.staged.values())


# -- the router's ACL ----------------------------------------------------------------------


@pytest.mark.parametrize("config", ["network", "wireless", "system", "rpcd"])
async def test_writes_outside_dhcp_firewall_are_refused(client: UbusClient, config: str) -> None:
    with pytest.raises(UbusError) as e:
        await client.call("uci", "set", {"config": config, "section": "lan", "values": {"proto": "dhcp"}})
    assert e.value.code == 6  # permission denied, as rpcd answers (live, 2026-12-08)


async def test_read_only_login_refuses_all_writes(fake: FakeUbus) -> None:
    from fake_ubus import READ_ACL

    ro = FakeUbus(acl=READ_ACL)
    c = UbusClient(URL, USER, PASSWORD, transport=ro.transport())
    w = Writer(c, sleep=ro.sleep, clock=ro.clock)
    with pytest.raises(UbusError):
        await writes.static_lease_add(w, "aa:bb:cc:00:00:09", "192.168.1.60", "board")
    await c.aclose()


# -- preview / confirm ---------------------------------------------------------------------


async def test_preview_changes_nothing(w: Writer, fake: FakeUbus) -> None:
    before = copy.deepcopy(fake.committed)
    r = await writes.static_lease_add(w, "aa:bb:cc:00:00:09", "192.168.1.60", "board")
    assert r["status"] == "preview"
    # Matches what a real OpenWrt 25.12 rpcd returned for a named section (live test, 5 Dec).
    assert r["changes"]["dhcp"][0] == ["set", "mcp_lease_aabbcc000009", "host"]
    assert ["set", "mcp_lease_aabbcc000009", "ip", "192.168.1.60"] in r["changes"]["dhcp"]
    assert "confirm=true" in r["next"]
    assert fake.committed == before
    assert "apply" not in methods(fake)
    assert nothing_staged(fake)


async def test_confirm_applies_checks_and_confirms(w: Writer, fake: FakeUbus) -> None:
    r = await writes.static_lease_add(w, "aa:bb:cc:00:00:09", "192.168.1.60", "board", confirm=True)
    assert r["status"] == "applied", r
    host = fake.committed["dhcp"]["mcp_lease_aabbcc000009"]
    assert (host[".type"], host["mac"], host["ip"], host["name"]) == (
        "host",
        "AA:BB:CC:00:00:09",
        "192.168.1.60",
        "board",
    )
    m = methods(fake)
    assert m.index("apply") < m.index("confirm")
    apply_args = next(a for o, mm, a in fake.calls if mm == "apply")
    assert apply_args == {"rollback": True, "timeout": 30}
    assert fake.pending is None
    assert any("uci confirm" in t for t in r["timeline"])
    assert nothing_staged(fake)


async def test_check_uses_a_fresh_login_and_confirm_the_apply_session(w: Writer, fake: FakeUbus) -> None:
    logins_before = fake.logins
    await writes.static_lease_add(w, "aa:bb:cc:00:00:09", "192.168.1.60", "board", confirm=True)
    assert fake.logins >= logins_before + 1  # the check logged in anew
    assert fake.rollbacks_fired == 0  # the confirm came from the session that applied


async def test_failed_check_is_not_confirmed_and_the_router_rolls_back(client: UbusClient, fake: FakeUbus) -> None:
    w = make_writer(client, fake, check_ok=False)
    before = copy.deepcopy(fake.committed)
    r = await writes.firewall_rule_add(w, "rollback-test", "wan", "DROP", enabled=False, confirm=True)
    assert r["status"] == "rolled_back", r
    assert "confirm" not in methods(fake)
    assert fake.rollbacks_fired == 1
    assert fake.committed == before
    assert "restored the previous config by itself" in r["message"]
    assert any("FAILED" in t for t in r["timeline"])
    assert any("back as before" in t for t in r["timeline"])
    assert fake.now >= 30  # it waited for the router's own timer
    # rpcd put the reverted change back as staged in our session; the server must clear it.
    assert any("put back as staged" in t for t in r["timeline"])
    assert nothing_staged(fake)


async def test_check_is_retried_before_giving_up(client: UbusClient, fake: FakeUbus) -> None:
    results = iter([False, True])

    async def flaky() -> bool:
        return next(results)

    w = Writer(client, check=flaky, sleep=fake.sleep, clock=fake.clock)
    r = await writes.static_lease_add(w, "aa:bb:cc:00:00:09", "192.168.1.60", "board", confirm=True)
    assert r["status"] == "applied"
    assert sum("check" in t for t in r["timeline"]) == 2


async def test_confirm_failure_waits_for_rollback(w: Writer, fake: FakeUbus) -> None:
    fake.fail.add(("uci", "confirm"))
    before = copy.deepcopy(fake.committed)
    r = await writes.static_lease_add(w, "aa:bb:cc:00:00:09", "192.168.1.60", "board", confirm=True)
    assert r["status"] == "rolled_back"
    assert fake.committed == before


async def test_rollback_that_never_comes_is_reported(client: UbusClient, fake: FakeUbus) -> None:
    w = make_writer(client, fake, check_ok=False)

    fake._tick = lambda: None  # type: ignore[method-assign]  # the router's rollback timer is stuck
    r = await writes.static_lease_add(w, "aa:bb:cc:00:00:09", "192.168.1.60", "board", confirm=True)
    assert r["status"] == "unknown"
    assert "Check the router" in r["message"]


async def test_apply_refused_reverts_and_raises(w: Writer, fake: FakeUbus) -> None:
    fake.pending = {"sid": "other", "deadline": 1e9, "snapshot": {}, "ops": []}  # someone else's rollback pending
    with pytest.raises(UbusError, match="refused to apply"):
        await writes.static_lease_add(w, "aa:bb:cc:00:00:09", "192.168.1.60", "board", confirm=True)
    assert nothing_staged(fake)
    assert "mcp_lease_aabbcc000009" not in fake.committed["dhcp"]


async def test_error_while_staging_reverts(w: Writer, fake: FakeUbus) -> None:
    fake.fail.add(("uci", "add"))
    with pytest.raises(UbusError):
        await writes.port_forward_add(w, "web", "8080", "192.168.1.50", confirm=True)
    assert nothing_staged(fake)
    assert "revert" in methods(fake)
    assert "apply" not in methods(fake)


async def test_leftovers_from_a_crash_are_cleared_first(w: Writer, client: UbusClient, fake: FakeUbus) -> None:
    sid = await client.session_id()
    await client.call_in(sid, "uci", "set", {"config": "firewall", "section": "cfg01", "values": {"input": "ACCEPT"}})
    r = await writes.port_forward_add(w, "web", "8080", "192.168.1.50")
    assert all(c[1] != "cfg01" for c in r["changes"]["firewall"])  # the stray change isn't in the preview


async def test_pending_changes_is_empty_after_every_call(w: Writer, fake: FakeUbus) -> None:
    await writes.port_forward_add(w, "web", "8080", "192.168.1.50")
    r = await writes.pending_changes(w)
    assert r["changes"] == {}
    assert "LuCI" in r["note"]


# -- validation ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("args", "msg"),
    [
        (("zz:bb:cc:00:00:09", "192.168.1.60", "board"), "not a MAC"),
        (("01:00:5e:00:00:01", "192.168.1.60", "board"), "multicast"),
        (("aa:bb:cc:00:00:09", "10.0.0.5", "board"), "not in the lan network"),
        (("aa:bb:cc:00:00:09", "192.168.1.1", "board"), "router address"),
        (("aa:bb:cc:00:00:09", "192.168.1.255", "board"), "broadcast"),
        (("aa:bb:cc:00:00:09", "192.168.1.300", "board"), "not an IPv4"),
        (("aa:bb:cc:00:00:09", "192.168.1.60", "bad_name"), "no underscores"),
        (("AA:BB:CC:00:00:01", "192.168.1.61", "board"), "already has a static lease"),
        (("aa:bb:cc:00:00:09", "192.168.1.50", "board"), "already reserved"),
        (("aa:bb:cc:00:00:09", "192.168.1.60", "probe"), "already used"),
    ],
)
async def test_lease_validation(w: Writer, fake: FakeUbus, args: tuple[str, str, str], msg: str) -> None:
    with pytest.raises(InvalidInput, match=msg):
        await writes.static_lease_add(w, *args)
    assert "add" not in methods(fake)


@pytest.mark.parametrize(
    ("kwargs", "msg"),
    [
        ({"src_dport": "0"}, "out of range"),
        ({"src_dport": "70000"}, "out of range"),
        ({"src_dport": "90-80"}, "out of range"),
        ({"src_dport": "http"}, "must be a port"),
        ({"proto": "icmp"}, "proto must be"),
        ({"src": "dmz"}, "not a firewall zone"),
        ({"dest_ip": "203.0.113.9"}, "not in the lan network"),
        ({"name": "a;rm -rf /"}, "name must be"),
        ({"src_dport": "8883"}, "already forwarded"),
    ],
)
async def test_port_forward_validation(w: Writer, kwargs: dict[str, Any], msg: str) -> None:
    args = {"name": "web", "src_dport": "8080", "dest_ip": "192.168.1.50", **kwargs}
    with pytest.raises(InvalidInput, match=msg):
        await writes.port_forward_add(w, **args)


@pytest.mark.parametrize(
    ("kwargs", "msg"),
    [
        ({"target": "MAYBE"}, "target must be"),
        ({"proto": "gre"}, "proto must be"),
        ({"proto": "icmp", "dest_port": "22"}, "dest_port needs"),
        ({"src_ip": "not-an-ip"}, "src_ip is not"),
        ({"family": "ipx"}, "family must be"),
        ({"dest": "nowhere"}, "not a firewall zone"),
    ],
)
async def test_rule_validation(w: Writer, kwargs: dict[str, Any], msg: str) -> None:
    with pytest.raises(InvalidInput, match=msg):
        await writes.firewall_rule_add(w, **{"name": "t", "src": "wan", **kwargs})


async def test_duplicate_section_is_refused(w: Writer) -> None:
    await writes.firewall_rule_add(w, "ssh in", "wan", dest_port="22", proto="tcp", confirm=True)
    with pytest.raises(InvalidInput, match="already exists"):
        await writes.firewall_rule_add(w, "SSH-in", "wan", dest_port="22", proto="tcp")


# -- remove, and the prefix guard ----------------------------------------------------------


async def test_remove_refuses_sections_it_did_not_make(w: Writer, fake: FakeUbus) -> None:
    with pytest.raises(InvalidInput, match="wasn't made by this server"):
        await writes.firewall_rule_remove(w, name="Allow-DHCP-Renew", confirm=True)
    with pytest.raises(InvalidInput, match="wasn't made by this server"):
        await writes.static_lease_remove(w, mac="aa:bb:cc:00:00:01", confirm=True)
    assert "delete" not in methods(fake)


async def test_force_removes_any_section(w: Writer, fake: FakeUbus) -> None:
    r = await writes.firewall_rule_remove(w, name="Allow-DHCP-Renew", force=True)
    assert r["status"] == "preview" and r["changes"]["firewall"] == [["remove", "cfg05"]]
    assert r["removing"]["name"] == "Allow-DHCP-Renew"


async def test_add_then_remove_leaves_config_exactly_as_before(w: Writer, fake: FakeUbus) -> None:
    before = copy.deepcopy(fake.committed["firewall"])
    r = await writes.port_forward_add(w, "test fwd", "18080", "192.168.1.77", "80", proto="tcp", confirm=True)
    assert r["status"] == "applied"
    fwd = fake.committed["firewall"]["mcp_fwd_test_fwd"]
    assert (fwd["name"], fwd["target"], fwd["src_dport"], fwd["dest_port"]) == ("mcp:test fwd", "DNAT", "18080", "80")
    r = await writes.port_forward_remove(w, name="test fwd", confirm=True)
    assert r["status"] == "applied"
    assert fake.committed["firewall"] == before


async def test_lease_add_and_remove_by_mac(w: Writer, fake: FakeUbus) -> None:
    before = copy.deepcopy(fake.committed["dhcp"])
    await writes.static_lease_add(w, "aa-bb-cc-00-00-09", "192.168.1.60", "board", confirm=True)
    r = await writes.static_lease_remove(w, mac="AA:BB:CC:00:00:09", confirm=True)
    assert r["status"] == "applied"
    assert fake.committed["dhcp"] == before


async def test_remove_unknown(w: Writer) -> None:
    with pytest.raises(InvalidInput, match="no redirect named"):
        await writes.port_forward_remove(w, name="nope")
    with pytest.raises(InvalidInput, match="give section"):
        await writes.port_forward_remove(w)
    with pytest.raises(InvalidInput, match="not a section id"):
        await writes.port_forward_remove(w, section="x; y")


async def test_disabled_rule(w: Writer, fake: FakeUbus) -> None:
    await writes.firewall_rule_add(w, "rollback-test", "wan", "DROP", enabled=False, confirm=True)
    rule = fake.committed["firewall"]["mcp_rule_rollback_test"]
    assert rule["enabled"] == "0" and rule["name"] == "mcp:rollback-test"


# -- through the MCP server ----------------------------------------------------------------


def dump(result: Any) -> str:
    return json.dumps(result.model_dump(mode="json"), default=str)


async def test_tool_preview_then_confirm(client: UbusClient, fake: FakeUbus) -> None:
    mcp = build_server(client, make_writer(client, fake))
    args = {"mac": "aa:bb:cc:00:00:09", "ip": "192.168.1.60", "name": "board"}
    first = dump(await mcp.call_tool("static_lease_add", args))
    assert '"status": "preview"' in first
    assert "mcp_lease_aabbcc000009" not in fake.committed["dhcp"]
    second = dump(await mcp.call_tool("static_lease_add", {**args, "confirm": True}))
    assert '"status": "applied"' in second
    assert "mcp_lease_aabbcc000009" in fake.committed["dhcp"]


async def test_tool_validation_error_is_shown(client: UbusClient, fake: FakeUbus) -> None:
    mcp = build_server(client, make_writer(client, fake))
    try:
        text = dump(await mcp.call_tool("static_lease_add", {"mac": "nope", "ip": "192.168.1.60", "name": "b"}))
    except Exception as e:
        text = str(e)
    assert "not a MAC" in text


@pytest.mark.parametrize("confirm", [False, True])
async def test_write_output_is_scrubbed(client: UbusClient, fake: FakeUbus, confirm: bool) -> None:
    # A name that happens to equal the Wi-Fi key (allowed characters) must still come back masked.
    mcp = build_server(client, make_writer(client, fake))
    await client.login()  # seeds the scrubber with the wireless key
    text = dump(
        await mcp.call_tool(
            "port_forward_add", {"name": WIFI_KEY, "src_dport": "18080", "dest_ip": "192.168.1.77", "confirm": confirm}
        )
    )
    for s in ALL_SECRETS:
        assert s not in text
    assert "***" in text


async def test_force_remove_through_tool_shows_what_is_removed(client: UbusClient, fake: FakeUbus) -> None:
    mcp = build_server(client, make_writer(client, fake))
    text = dump(await mcp.call_tool("firewall_rule_remove", {"name": "Allow-DHCP-Renew", "force": True}))
    assert '"status": "preview"' in text and "Allow-DHCP-Renew" in text


async def test_half_staged_change_is_reverted_on_error(w: Writer, client: UbusClient, fake: FakeUbus) -> None:
    async def stage(session: str) -> dict[str, Any]:
        await client.call_in(
            session,
            "uci",
            "add",
            {"config": "firewall", "type": "rule", "name": "mcp_rule_half", "values": {"name": "mcp:half"}},
        )
        raise UbusError("second step failed")

    with pytest.raises(UbusError, match="second step"):
        await w.run(("firewall",), "half", stage, confirm=True)
    assert nothing_staged(fake)
    assert "apply" not in methods(fake)


async def test_check_waits_for_services_to_settle(client: UbusClient, fake: FakeUbus) -> None:
    seen: list[float] = []

    async def check() -> bool:
        seen.append(fake.now)
        return True

    w = Writer(client, check=check, settle=5, sleep=fake.sleep, clock=fake.clock)
    applied_at = fake.now
    r = await writes.static_lease_add(w, "aa:bb:cc:00:00:09", "192.168.1.60", "board", confirm=True)
    assert r["status"] == "applied"
    assert seen and seen[0] - applied_at >= 5
    assert any("waited 5 s" in t for t in r["timeline"])


def test_settle_and_retries_must_fit_the_rollback_window(client: UbusClient) -> None:
    with pytest.raises(ValueError, match="before the rollback timeout"):
        Writer(client, timeout=30, settle=15, check_attempts=3, check_interval=3)
    Writer(client, timeout=30, settle=5, check_attempts=3, check_interval=3)  # 11 s: fine
    with pytest.raises(ValueError, match="between 0 and 20"):
        Writer(client, timeout=60, settle=21)
    with pytest.raises(ValueError, match="between 0 and 20"):
        Writer(client, settle=-1)
