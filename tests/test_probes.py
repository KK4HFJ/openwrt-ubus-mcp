"""Connectivity probes: one deadline for the whole set, and an unfinished probe never confirms."""

from __future__ import annotations

import asyncio
import copy
import time
from collections import Counter

import pytest
from fake_ubus import PASSWORD, USER, FakeUbus

from openwrt_ubus_mcp import writes
from openwrt_ubus_mcp.probes import ProbeConfigError, Target, parse_targets, run_probes, tcp_connect
from openwrt_ubus_mcp.server import Settings
from openwrt_ubus_mcp.ubus import UbusClient
from openwrt_ubus_mcp.writes import Writer

URL = "http://192.168.1.1/ubus"
NAS, CAM, PRN = Target("192.168.1.10", 445), Target("192.168.1.20", 554), Target("192.168.1.30", 9100)


# -- parsing ---------------------------------------------------------------------------------


def test_parse_targets() -> None:
    assert parse_targets("") == []
    assert parse_targets("192.168.1.10:445, nas.lan:22 [fd00::5]:80 nas.lan:22") == [
        Target("192.168.1.10", 445),
        Target("nas.lan", 22),
        Target("fd00::5", 80),
    ]
    assert str(Target("fd00::5", 80)) == "[fd00::5]:80"


@pytest.mark.parametrize("bad", ["nas.lan", ":22", "nas.lan:0", "nas.lan:70000", "nas.lan:x", "fd00::5:80", "[nas]:1"])
def test_parse_targets_rejects(bad: str) -> None:
    with pytest.raises(ProbeConfigError):
        parse_targets(bad)


# -- run_probes ------------------------------------------------------------------------------


def stub(behaviour: dict[Target, list[str]]):
    """A connect stub: per target, a list of outcomes ('ok', 'refuse', 'hang'); the last repeats."""
    calls: Counter[Target] = Counter()

    async def connect(t: Target, within: float) -> None:
        seq = behaviour[t]
        what = seq[min(calls[t], len(seq) - 1)]
        calls[t] += 1
        if what == "refuse":
            raise ConnectionRefusedError(111, "Connection refused")
        if what == "hang":
            await asyncio.sleep(3600)

    return connect, calls


async def test_all_reachable() -> None:
    connect, _ = stub({NAS: ["ok"], CAM: ["ok"]})
    r = await run_probes([NAS, CAM], 1.0, connect=connect)
    assert r.ok and r.lines == ["probe 192.168.1.10:445: reachable", "probe 192.168.1.20:554: reachable"]


async def test_one_deadline_for_the_whole_set() -> None:
    connect, _ = stub({NAS: ["hang"], CAM: ["hang"], PRN: ["hang"]})
    t0 = time.monotonic()
    r = await run_probes([NAS, CAM, PRN], 0.3, connect=connect)
    took = time.monotonic() - t0
    assert not r.ok
    assert all("UNFINISHED at the 0.3 s deadline" in line for line in r.lines)
    assert took < 0.6, took  # three hosts, one deadline: not 3 x 0.3 s


async def test_a_refusing_target_is_retried_until_the_deadline() -> None:
    connect, calls = stub({NAS: ["refuse", "refuse", "ok"]})
    r = await run_probes([NAS], 2.0, connect=connect, retry=0.05)
    assert r.ok and calls[NAS] == 3


async def test_a_target_that_keeps_refusing_is_unfinished_with_its_last_error() -> None:
    connect, _ = stub({NAS: ["refuse"], CAM: ["ok"]})
    r = await run_probes([NAS, CAM], 0.3, connect=connect, retry=0.05)
    assert not r.ok
    assert r.lines[0] == "probe 192.168.1.10:445: UNFINISHED at the 0.3 s deadline, last: connection refused"
    assert r.lines[1].endswith("reachable")


async def test_without_retries_one_failure_is_final() -> None:
    connect, calls = stub({NAS: ["refuse", "ok"]})
    r = await run_probes([NAS], 1.0, connect=connect, keep_trying=False)
    assert not r.ok and calls[NAS] == 1
    assert r.lines == ["probe 192.168.1.10:445: FAILED (connection refused)"]


async def test_real_tcp_connect() -> None:
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        open_t = Target("127.0.0.1", port)
        assert (await run_probes([open_t], 2.0, connect=tcp_connect)).ok
    # The server is closed: the same port now refuses.
    r = await run_probes([Target("127.0.0.1", port)], 2.0, connect=tcp_connect, keep_trying=False)
    assert not r.ok and "FAILED" in r.lines[0]


# -- the write flow --------------------------------------------------------------------------


@pytest.fixture
def fake() -> FakeUbus:
    return FakeUbus()


@pytest.fixture
async def client(fake: FakeUbus):
    c = UbusClient(URL, USER, PASSWORD, transport=fake.transport())
    yield c
    await c.aclose()


def writer(client: UbusClient, fake: FakeUbus, behaviour: dict[Target, list[str]], deadline: float = 0.3) -> Writer:
    connect, _ = stub(behaviour)
    return Writer(
        client,
        probes=list(behaviour),
        probe_deadline=deadline,
        probe_connect=connect,
        probe_retry=0.05,
        sleep=fake.sleep,
        clock=fake.clock,
    )


def uci_methods(fake: FakeUbus) -> list[str]:
    return [m for o, m, _ in fake.calls if o == "uci"]


async def test_probes_pass_and_the_change_is_confirmed(client: UbusClient, fake: FakeUbus) -> None:
    w = writer(client, fake, {NAS: ["ok"], CAM: ["ok"]})
    r = await writes.static_lease_add(w, "aa:bb:cc:00:00:09", "192.168.1.60", "board", confirm=True)
    assert r["status"] == "applied", r
    tl = r["timeline"]
    i_probe = next(i for i, t in enumerate(tl) if "probe 192.168.1.10:445: reachable" in t)
    i_check = next(i for i, t in enumerate(tl) if "check 1" in t)
    i_confirm = next(i for i, t in enumerate(tl) if "uci confirm" in t)
    assert i_check < i_probe < i_confirm


async def test_a_failing_probe_is_not_confirmed_and_rolls_back(client: UbusClient, fake: FakeUbus) -> None:
    # Management keeps working (the fresh login passes), but the rule broke a client path.
    w = writer(client, fake, {NAS: ["ok", "refuse"], CAM: ["ok"]})
    before = copy.deepcopy(fake.committed)
    r = await writes.port_forward_add(w, "nas", "8445", "192.168.1.10", "445", confirm=True)
    assert r["status"] == "rolled_back", r
    assert "confirm" not in uci_methods(fake)
    assert fake.committed == before
    assert r["message"].startswith("A probe failed or did not finish within its deadline")
    assert any("check 1: router answers" in t for t in r["timeline"])
    assert any("probe 192.168.1.10:445: UNFINISHED" in t for t in r["timeline"])


async def test_an_unfinished_probe_leaves_the_change_unconfirmed(client: UbusClient, fake: FakeUbus) -> None:
    w = writer(client, fake, {NAS: ["ok", "hang"], CAM: ["ok"]})
    before = copy.deepcopy(fake.committed)
    r = await writes.firewall_rule_add(w, "probe-test", "wan", "DROP", enabled=False, confirm=True)
    assert r["status"] == "rolled_back", r
    assert "confirm" not in uci_methods(fake)
    assert fake.committed == before


async def test_a_probe_already_failing_stops_the_change_before_apply(client: UbusClient, fake: FakeUbus) -> None:
    w = writer(client, fake, {NAS: ["refuse"], CAM: ["ok"]})
    before = copy.deepcopy(fake.committed)
    r = await writes.static_lease_add(w, "aa:bb:cc:00:00:09", "192.168.1.60", "board", confirm=True)
    assert r["status"] == "not_applied", r
    assert "apply" not in uci_methods(fake)
    assert fake.committed == before
    assert all(not ops for ops in fake.staged.values())
    assert r["probes"][0] == "probe 192.168.1.10:445: FAILED (connection refused)"


async def test_preview_runs_no_probes(client: UbusClient, fake: FakeUbus) -> None:
    connect, calls = stub({NAS: ["ok"]})
    w = Writer(client, probes=[NAS], probe_connect=connect, sleep=fake.sleep, clock=fake.clock)
    r = await writes.static_lease_add(w, "aa:bb:cc:00:00:09", "192.168.1.60", "board")
    assert r["status"] == "preview" and not calls


def test_the_probe_deadline_must_fit_the_rollback_window(client: UbusClient) -> None:
    # 5 s settle + 6 s of check retries + 8 s probes = 19 s; 30 - 10 = 20: fits.
    Writer(client, probes=[NAS], probe_deadline=8)
    with pytest.raises(ValueError, match="probe deadline"):
        Writer(client, probes=[NAS], probe_deadline=10)
    Writer(client, probe_deadline=10)  # no probes: the deadline isn't used
    Writer(client, timeout=60, probes=[NAS], probe_deadline=30)
    with pytest.raises(ValueError):
        Writer(client, probes=[NAS], probe_deadline=0)


def test_settings_read_probes() -> None:
    s = Settings.from_env({"OPENWRT_PROBES": "192.168.1.10:445", "OPENWRT_PROBE_DEADLINE": "6"})
    assert s.probes == "192.168.1.10:445" and s.probe_deadline == 6.0
    assert Settings.from_env({}).probes == "" and Settings.from_env({}).probe_deadline == 8.0
