"""The admin override: a separate login the router enforces, and the tools that only exist with it."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from fake_ubus import (
    ADMIN_HASH,
    ADMIN_PASSWORD,
    ADMIN_USER,
    ALL_SECRETS,
    PASSWORD,
    USER,
    WIFI_KEY,
    FakeUbus,
)

from openwrt_ubus_mcp import admin
from openwrt_ubus_mcp.server import Settings, admin_tools, build_server
from openwrt_ubus_mcp.ubus import UbusAccessDenied, UbusClient, UbusError
from openwrt_ubus_mcp.writes import InvalidInput, Writer

URL = "http://192.168.1.1/ubus"
ADMIN_TOOLS = {"security_audit", "ssh_key_only", "wifi_harden"}


@pytest.fixture
def fake() -> FakeUbus:
    return FakeUbus()


@pytest.fixture
async def everyday(fake: FakeUbus):
    c = UbusClient(URL, USER, PASSWORD, transport=fake.transport())
    yield c
    await c.aclose()


@pytest.fixture
async def admin_client(fake: FakeUbus, everyday: UbusClient):
    c = UbusClient(URL, ADMIN_USER, ADMIN_PASSWORD, transport=fake.transport(), secrets=everyday.secrets)
    yield c
    await c.aclose()


def writer(c: UbusClient, fake: FakeUbus, **kw: Any) -> Writer:
    return Writer(c, sleep=fake.sleep, clock=fake.clock, **kw)


@pytest.fixture
def aw(admin_client: UbusClient, fake: FakeUbus) -> Writer:
    return writer(admin_client, fake)


def dump(result: Any) -> str:
    return json.dumps(result.model_dump(mode="json"), default=str)


def uci_methods(fake: FakeUbus) -> list[str]:
    return [m for o, m, _ in fake.calls if o == "uci"]


# -- the switch --------------------------------------------------------------------------------


async def test_admin_tools_exist_only_with_the_override(everyday: UbusClient, admin_client: UbusClient, fake: FakeUbus):
    w = writer(everyday, fake)
    off = {t.name for t in await build_server(everyday, w).list_tools()}
    assert not ADMIN_TOOLS & off
    on = {t.name for t in await build_server(everyday, w, admin_tools(admin_client, w, 30, 5)).list_tools()}
    assert ADMIN_TOOLS <= on


def test_settings_read_the_admin_login() -> None:
    s = Settings.from_env({"OPENWRT_ADMIN_PASSWORD": "x" * 16})
    assert s.admin_user == "mcp-admin" and s.admin_password == "x" * 16
    assert Settings.from_env({}).admin_password == ""


@pytest.mark.parametrize("config", ["dropbear", "rpcd"])
async def test_the_everyday_login_cannot_read_admin_configs(everyday: UbusClient, config: str) -> None:
    with pytest.raises(UbusError) as e:
        await everyday.call("uci", "get", {"config": config})
    assert e.value.code == 6  # permission denied: uci get is allowed, this config isn't


async def test_the_everyday_login_cannot_use_admin_tools(everyday: UbusClient, fake: FakeUbus) -> None:
    # Even if the server offered them, the router refuses: the second key is the router's.
    w = writer(everyday, fake)
    with pytest.raises(UbusError):
        await admin.wifi_harden(w, confirm=True)
    assert "apply" not in uci_methods(fake)
    assert all(not ops for ops in fake.staged.values())
    with pytest.raises(UbusAccessDenied):
        await everyday.call("file", "stat", {"path": admin.AUTHORIZED_KEYS})


async def test_admin_file_access_is_one_path(admin_client: UbusClient) -> None:
    with pytest.raises(UbusError) as e:
        await admin_client.call("file", "stat", {"path": "/etc/shadow"})
    assert e.value.code == 6
    with pytest.raises(UbusAccessDenied):  # and no read at all, not even of the one path
        await admin_client.call("file", "read", {"path": admin.AUTHORIZED_KEYS})


async def test_switched_off_admin_login_cannot_log_in(fake: FakeUbus, admin_client: UbusClient) -> None:
    fake.admin_password = None  # uninstall.sh --user mcp-admin
    with pytest.raises(UbusError):
        await admin_client.call("uci", "get", {"config": "dropbear"})


# -- security_audit ----------------------------------------------------------------------------


async def test_audit_on_defaults(admin_client: UbusClient) -> None:
    r = await admin.security_audit(admin_client)
    assert r["root_password_set"] is True and r["ssh_keys_installed"] is False
    assert "ssh_keys_note" not in r
    assert r["ssh"] == [
        {
            "instance": "main",
            "password_login": True,
            "root_password_login": True,
            "interface": "all",
            "port": "22",
            "enabled": True,
        }
    ]
    [ap] = r["wifi"][:1]
    assert ap["encryption"] == "psk2" and ap["password_length"] == len(WIFI_KEY) and not ap["wps"]
    found = [f["finding"] for f in r["findings"]]
    assert "SSH main accepts password logins" in found
    assert any("uses WPA2 only" in f for f in found)
    assert not any("ExampleGuest" in f for f in found)  # the disabled guest AP is skipped
    assert {lg["username"] for lg in r["logins"]} == {"root", USER, ADMIN_USER}
    sev = [f["severity"] for f in r["findings"]]
    assert sev == sorted(sev, key=["critical", "warning", "info"].index)


async def test_audit_flags_root_without_password(admin_client: UbusClient, fake: FakeUbus) -> None:
    fake.root_password = ""
    r = await admin.security_audit(admin_client)
    assert r["root_password_set"] is False
    assert r["findings"][0] == {
        "severity": "critical",
        "finding": "root has no password",
        "fix": "set one in LuCI: System → Administration",
    }


async def test_audit_sees_keys_and_mgmt_rules(admin_client: UbusClient, fake: FakeUbus) -> None:
    fake.authorized_keys_size = 98
    fake.committed["firewall"]["mcp_rule_mgmt_block_ssh"] = {
        ".type": "rule",
        "name": "mcp:mgmt-block-ssh",
        "src": "lan",
        "proto": "tcp",
        "dest_port": "22",
        "target": "REJECT",
    }
    r = await admin.security_audit(admin_client)
    assert r["ssh_keys_installed"] is True
    assert "ed25519" in r["ssh_keys_note"] and "real key login" in r["ssh_keys_note"]
    assert r["management_rules"] == [{"rule": "mcp:mgmt-block-ssh", "src_ip": None, "port": "22", "target": "REJECT"}]
    assert not any("every lab device" in f["finding"] for f in r["findings"])


async def test_audit_flags_management_open_to_wan(admin_client: UbusClient, fake: FakeUbus) -> None:
    fake.committed["firewall"]["cfgbad"] = {
        ".type": "rule",
        "name": "ssh-from-anywhere",
        "src": "wan",
        "proto": "tcp",
        "dest_port": "22",
        "target": "ACCEPT",
    }
    r = await admin.security_audit(admin_client)
    assert r["findings"][0]["severity"] == "critical" and "ssh-from-anywhere" in r["findings"][0]["finding"]


async def test_audit_output_never_carries_a_secret(everyday: UbusClient, admin_client: UbusClient, fake: FakeUbus):
    w = writer(everyday, fake)
    mcp = build_server(everyday, w, admin_tools(admin_client, w, 30, 5))
    await everyday.login()  # seeds the scrubber with the Wi-Fi keys
    text = dump(await mcp.call_tool("security_audit", {}))
    for s in [*ALL_SECRETS, ADMIN_HASH]:
        assert s not in text
    assert "password_length" in text


# -- ssh_key_only ------------------------------------------------------------------------------


async def test_ssh_key_only_refuses_without_keys(aw: Writer, fake: FakeUbus) -> None:
    with pytest.raises(InvalidInput, match="lock SSH out"):
        await admin.ssh_key_only(aw, confirm=True, key_login_tested=True)
    fake.authorized_keys_size = 0  # an empty file is no better
    with pytest.raises(InvalidInput):
        await admin.ssh_key_only(aw, confirm=True, key_login_tested=True)
    assert "apply" not in uci_methods(fake)


async def test_ssh_key_only_preview_then_apply(aw: Writer, fake: FakeUbus) -> None:
    fake.authorized_keys_size = 98
    before = copy.deepcopy(fake.committed["dropbear"])
    r = await admin.ssh_key_only(aw)
    assert r["status"] == "preview" and fake.committed["dropbear"] == before
    assert "key_login_tested=true" in r["note"]
    r = await admin.ssh_key_only(aw, confirm=True, key_login_tested=True)
    assert r["status"] == "applied", r
    main = fake.committed["dropbear"]["main"]
    assert (main["PasswordAuth"], main["RootPasswordAuth"]) == ("off", "off")
    assert "new one with your key" in r["note"]


async def test_ssh_key_only_needs_a_tested_key_login(aw: Writer, fake: FakeUbus) -> None:
    # Seen live: a key file the router can't use (ed25519 on a small-flash dropbear). Existing isn't enough.
    fake.authorized_keys_size = 97
    with pytest.raises(InvalidInput, match="ed25519"):
        await admin.ssh_key_only(aw, confirm=True)
    assert "apply" not in uci_methods(fake)
    assert fake.committed["dropbear"]["main"]["PasswordAuth"] == "on"


# -- wifi_harden -------------------------------------------------------------------------------


async def test_wifi_harden_moves_to_wpa3_mixed_and_keeps_the_password(aw: Writer, fake: FakeUbus) -> None:
    fake.committed["wireless"]["default_radio0"]["wps_pushbutton"] = "1"
    r = await admin.wifi_harden(aw, confirm=True)
    assert r["status"] == "applied", r
    ap = fake.committed["wireless"]["default_radio0"]
    assert (ap["encryption"], ap["ieee80211w"], ap["wps_pushbutton"]) == ("sae-mixed", "1", "0")
    assert ap["key"] == WIFI_KEY
    assert fake.committed["wireless"]["guest"]["encryption"] == "sae"  # disabled AP left alone
    again = await admin.wifi_harden(aw, confirm=True)
    assert again["status"] == "no_change"


async def test_wifi_harden_rolls_back_if_the_server_loses_the_router(admin_client: UbusClient, fake: FakeUbus):
    async def lost() -> bool:
        return False  # the server's host dropped off the Wi-Fi

    w = Writer(admin_client, check=lost, settle=admin.WIFI_SETTLE, sleep=fake.sleep, clock=fake.clock)
    before = copy.deepcopy(fake.committed["wireless"])
    r = await admin.wifi_harden(w, confirm=True)
    assert r["status"] == "rolled_back"
    assert fake.committed["wireless"] == before


def test_the_wifi_writer_fits_the_rollback_window(admin_client: UbusClient, everyday: UbusClient) -> None:
    ao = admin_tools(admin_client, Writer(everyday), 30, 5)
    assert ao.wifi.settle == admin.WIFI_SETTLE and ao.writer.settle == 5
    assert ao.wifi.timeout == 60 and ao.wifi.check_attempts == admin.WIFI_CHECKS
    # the checks run until at least +35 s; the Pi came back at +23 s live
    assert ao.wifi.settle + (ao.wifi.check_attempts - 1) * ao.wifi.check_interval >= 35
    assert ao.writer._lock is ao.wifi._lock  # one change at a time across logins
