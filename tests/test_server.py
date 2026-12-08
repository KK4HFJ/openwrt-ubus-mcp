from __future__ import annotations

import json
import logging
from typing import Any

import httpx
import pytest
from fake_ubus import ALL_SECRETS, GUEST_SAE, PASSWORD, USER, WG_PRIVATE, WIFI_KEY, FakeUbus

from openwrt_ubus_mcp import tools
from openwrt_ubus_mcp.redact import MASK, ScrubFilter, SecretStore, clean, redact, scrub
from openwrt_ubus_mcp.server import BearerAuth, Settings, build_server, http_app
from openwrt_ubus_mcp.ubus import UbusAccessDenied, UbusClient, UbusError, UbusLoginFailed

URL = "http://192.168.1.1/ubus"
TOOL_CALLS: list[tuple[str, dict[str, Any]]] = [
    ("router_info", {}),
    ("interfaces", {}),
    ("dhcp_leases", {}),
    ("wifi_status", {}),
    ("wifi_clients", {}),
    ("firewall_config", {}),
    ("uci_show", {"config": "network"}),
    ("uci_show", {"config": "dhcp"}),
    ("uci_show", {"config": "firewall"}),
    ("uci_show", {"config": "system"}),
    ("uci_show", {"config": "wireless"}),
    ("system_log", {}),
    ("system_log", {"lines": 2}),
    ("system_log", {"contains": "hostapd"}),
]


@pytest.fixture
def fake() -> FakeUbus:
    return FakeUbus()


@pytest.fixture
async def client(fake: FakeUbus):
    c = UbusClient(URL, USER, PASSWORD, transport=fake.transport())
    yield c
    await c.aclose()


def dump(result: Any) -> str:
    """Everything a tool call hands back, as one string (content, structured content, errors)."""
    if hasattr(result, "model_dump"):
        return json.dumps(result.model_dump(mode="json"), default=str)
    return json.dumps(result, default=str)


def no_secrets(text: str) -> None:
    for s in ALL_SECRETS:
        assert s not in text, f"secret leaked: {s[:6]}..."


# -- ubus client -------------------------------------------------------------------------


async def test_login_and_call(client: UbusClient, fake: FakeUbus) -> None:
    board = await client.call("system", "board")
    assert board["release"]["version"] == "25.12.6"
    assert fake.logins == 1


async def test_login_seeds_scrubber_with_wifi_keys(client: UbusClient) -> None:
    await client.login()
    text = f"a {WIFI_KEY} b {GUEST_SAE} c {WG_PRIVATE}"
    assert client.secrets.scrub_text(text) == f"a {MASK} b {MASK} c {MASK}"


async def test_relogin_when_session_expires(client: UbusClient, fake: FakeUbus) -> None:
    await client.call("system", "board")
    fake.expire_all()
    board = await client.call("system", "board")
    assert board["model"] == "Example AP v1"
    assert fake.logins == 2


async def test_acl_refusal_relogs_once_then_raises(client: UbusClient, fake: FakeUbus) -> None:
    await client.call("system", "board")
    with pytest.raises(UbusAccessDenied):
        await client.call("file", "read", {"path": "/etc/shadow"})
    assert fake.logins == 2  # one retry, no loop


async def test_uci_config_outside_acl_is_refused(client: UbusClient) -> None:
    with pytest.raises(UbusError) as e:
        await client.call("uci", "get", {"config": "rpcd"})
    assert e.value.code == 6


async def test_wrong_password() -> None:
    fake = FakeUbus()
    c = UbusClient(URL, USER, "wrong", transport=fake.transport())
    with pytest.raises(UbusLoginFailed, match="OPENWRT_PASSWORD"):
        await c.call("system", "board")
    await c.aclose()


async def test_ubus_status_error(client: UbusClient) -> None:
    with pytest.raises(UbusError, match="not found"):
        await client.call("iwinfo", "info", {"device": "nope"})


async def test_unreachable_router() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    c = UbusClient(URL, USER, PASSWORD, transport=httpx.MockTransport(boom))
    with pytest.raises(UbusError, match="unreachable"):
        await c.call("system", "board")
    await c.aclose()


async def test_http_error_status() -> None:
    c = UbusClient(URL, USER, PASSWORD, transport=httpx.MockTransport(lambda r: httpx.Response(502)))
    with pytest.raises(UbusError, match="HTTP 502"):
        await c.call("system", "board")
    await c.aclose()


# -- redaction ---------------------------------------------------------------------------


def test_redact_masks_every_secret_name() -> None:
    names = [
        "key",
        "psk",
        "password",
        "sae_password",
        "auth_secret",
        "acct_secret",
        "priv_key",
        "private_key",
        "preshared_key",
        "KEY",
    ]
    data = {n: f"value-of-{n}" for n in names}
    data["ssid"] = "keep-me"
    out = redact(data)
    assert all(out[n] == MASK for n in names)
    assert out["ssid"] == "keep-me"


def test_redact_nested_and_lists() -> None:
    store = SecretStore()
    data = {"a": [{"key": ["listed-secret-1", "listed-secret-2"]}], "b": {"c": {"psk": "deep-secret-3"}}}
    out = redact(data, store)
    assert out == {"a": [{"key": MASK}], "b": {"c": {"psk": MASK}}}
    assert store.scrub_text("x listed-secret-2 deep-secret-3") == f"x {MASK} {MASK}"


def test_redact_keeps_non_secret_lookalikes() -> None:
    out = redact({"key_mgmt": "WPA-PSK", "encryption": "psk2", "keepalive": "25"})
    assert out == {"key_mgmt": "WPA-PSK", "encryption": "psk2", "keepalive": "25"}


def test_short_values_are_masked_but_not_scrubbed() -> None:
    store = SecretStore()
    out = clean({"key": "1", "msg": "channel 1"}, store)
    assert out == {"key": MASK, "msg": "channel 1"}


def test_scrub_catches_secret_in_any_string_and_key() -> None:
    store = SecretStore()
    store.add("hunter2-hunter2")
    out = scrub({"msg": "pw=hunter2-hunter2;", "hunter2-hunter2": 1}, store)
    assert "hunter2-hunter2" not in json.dumps(out)


def test_scrub_filter_on_log_records(caplog: pytest.LogCaptureFixture) -> None:
    store = SecretStore()
    store.add(WIFI_KEY)
    logger = logging.getLogger("test-scrub")
    caplog.handler.addFilter(ScrubFilter(store))
    with caplog.at_level(logging.INFO, logger="test-scrub"):
        logger.info("key is %s", WIFI_KEY)
    assert WIFI_KEY not in caplog.text
    assert MASK in caplog.text


# -- tools -------------------------------------------------------------------------------


async def test_router_info(client: UbusClient) -> None:
    r = await tools.router_info(client)
    assert r["board"]["model"] == "Example AP v1"
    assert r["info"]["uptime"] == 86400


async def test_interfaces(client: UbusClient) -> None:
    r = await tools.interfaces(client)
    wan = next(i for i in r["interfaces"] if i["interface"] == "wan")
    assert wan["ipv4"] == ["203.0.113.10/24"]
    assert wan["gateway"] == ["203.0.113.1"]
    assert wan["dns"] == ["203.0.113.53"]


async def test_dhcp_leases(client: UbusClient) -> None:
    r = await tools.dhcp_leases(client)
    assert [le["hostname"] for le in r["dhcp_leases"]] == ["probe", "laptop"]
    assert r["dhcp6_leases"] == []


async def test_wifi_status(client: UbusClient) -> None:
    r = await tools.wifi_status(client)
    assert r["radios"][0]["device"] == "phy0-ap0"
    assert r["radios"][0]["ssid"] == "ExampleLab"


async def test_wifi_clients_joins_dhcp_hostnames(client: UbusClient) -> None:
    r = await tools.wifi_clients(client)
    assert r["count"] == 2
    known, unknown = r["clients"]
    assert known["hostname"] == "probe" and known["ipaddr"] == "192.168.1.50"
    assert known["rx_mbps"] == 72.2
    assert unknown["hostname"] is None and unknown["rx_mbps"] is None


async def test_wifi_clients_without_lease_access() -> None:
    acl = {k: set(v) for k, v in FakeUbus().acl.items()}
    acl["luci-rpc"] = set()
    fake = FakeUbus(acl=acl)
    c = UbusClient(URL, USER, PASSWORD, transport=fake.transport())
    r = await tools.wifi_clients(c)
    assert r["count"] == 2 and r["clients"][0]["hostname"] is None
    await c.aclose()


async def test_firewall_config_groups(client: UbusClient) -> None:
    r = await tools.firewall_config(client)
    assert [z["options"]["name"] for z in r["zones"]] == ["lan", "wan"]
    assert r["forwardings"][0]["options"] == {"src": "lan", "dest": "wan"}
    assert r["rules"][0]["options"]["name"] == "Allow-DHCP-Renew"
    assert r["redirects"][0]["options"]["src_dport"] == "8883"
    assert r["defaults"][0]["options"]["input"] == "REJECT"


async def test_uci_show_order_and_shape(client: UbusClient) -> None:
    r = await tools.uci_show(client, "network")
    assert [s["section"] for s in r["sections"]] == ["loopback", "lan", "wan", "wg0"]
    assert r["sections"][1] == {
        "section": "lan",
        "type": "interface",
        "anonymous": False,
        "options": {"device": "br-lan", "proto": "static", "ipaddr": "192.168.1.1", "netmask": "255.255.255.0"},
    }


async def test_uci_show_refuses_other_configs(client: UbusClient, fake: FakeUbus) -> None:
    with pytest.raises(ValueError, match="config must be one of"):
        await tools.uci_show(client, "rpcd")
    assert not any(a.get("config") == "rpcd" for _, _, a in fake.calls)


async def test_system_log_lines_and_filter(client: UbusClient, fake: FakeUbus) -> None:
    r = await tools.system_log(client, lines=2)
    assert r["count"] == 2
    assert fake.calls[-1][2]["lines"] == 2
    r = await tools.system_log(client, contains="DHCPACK")
    assert r["count"] == 1 and "probe" in r["lines"][0]["msg"]
    r = await tools.system_log(client, lines=99999)
    assert fake.calls[-1][2]["lines"] == tools.LOG_MAX_LINES


# -- through the MCP server: what a client actually receives ---------------------------


READ_TOOLS = [
    "router_info",
    "exposed_ports",
    "interfaces",
    "dhcp_leases",
    "wifi_status",
    "wifi_clients",
    "firewall_config",
    "uci_show",
    "system_log",
    "pending_changes",
]
WRITE_TOOLS = [
    "static_lease_add",
    "static_lease_remove",
    "port_forward_add",
    "port_forward_remove",
    "firewall_rule_add",
    "firewall_rule_remove",
    "port_forward_set_enabled",
    "firewall_rule_set_enabled",
]


async def test_server_tools_and_annotations(client: UbusClient) -> None:
    mcp = build_server(client)
    listed = {t.name: t for t in await mcp.list_tools()}
    assert sorted(listed) == sorted(READ_TOOLS + WRITE_TOOLS)
    for n in READ_TOOLS:
        assert listed[n].annotations.read_only_hint, n
    for n in WRITE_TOOLS:
        a = listed[n].annotations
        assert not a.read_only_hint and a.destructive_hint, n
        assert "confirm=true" in listed[n].description, n
        assert "confirm" in listed[n].input_schema["properties"], n


@pytest.mark.parametrize(("name", "args"), TOOL_CALLS)
async def test_no_tool_output_contains_a_secret(name: str, args: dict[str, Any], fake: FakeUbus) -> None:
    # Fresh client each time, so the scrubber has only what that one call taught it.
    c = UbusClient(URL, USER, PASSWORD, transport=fake.transport())
    mcp = build_server(c)
    result = await mcp.call_tool(name, args)
    assert not getattr(result, "is_error", False), dump(result)
    no_secrets(dump(result))
    await c.aclose()


async def test_wireless_shows_masked_key(client: UbusClient) -> None:
    mcp = build_server(client)
    text = dump(await mcp.call_tool("uci_show", {"config": "wireless"}))
    assert '"key": "***"' in text
    assert '"sae_password": "***"' in text
    no_secrets(text)


async def test_log_line_with_key_is_scrubbed(client: UbusClient) -> None:
    mcp = build_server(client)
    text = dump(await mcp.call_tool("system_log", {"contains": "passphrase"}))
    assert "passphrase=***" in text
    no_secrets(text)


async def test_scrubbed_even_if_seed_read_is_refused() -> None:
    # A router whose ACL hides the wireless config: nothing to leak, and nothing breaks.
    fake = FakeUbus(uci_read={"network", "dhcp", "firewall", "system"})
    c = UbusClient(URL, USER, PASSWORD, transport=fake.transport())
    mcp = build_server(c)
    result = await mcp.call_tool("router_info", {})
    assert not getattr(result, "is_error", False)
    await c.aclose()


async def test_tool_error_is_reported_without_arguments(client: UbusClient) -> None:
    mcp = build_server(client)
    try:
        result = await mcp.call_tool("uci_show", {"config": "rpcd"})
        text = dump(result)
        assert getattr(result, "is_error", False)
    except Exception as e:  # the SDK may raise rather than return is_error
        text = str(e)
    assert "config must be one of" in text


async def test_logs_never_contain_secrets(caplog: pytest.LogCaptureFixture, fake: FakeUbus) -> None:
    caplog.set_level(logging.DEBUG)
    c = UbusClient(URL, USER, PASSWORD, transport=fake.transport())
    mcp = build_server(c)
    for name, args in TOOL_CALLS:
        await mcp.call_tool(name, args)
    fake.expire_all()
    await mcp.call_tool("router_info", {})
    await c.aclose()
    assert "ubus: call" in caplog.text  # debug logging was on
    no_secrets(caplog.text)


async def test_password_only_sent_in_login(client: UbusClient, fake: FakeUbus) -> None:
    await tools.router_info(client)
    with_pw = [r for r in fake.requests if PASSWORD.encode() in r]
    assert len(with_pw) == fake.logins
    assert all(b'"login"' in r for r in with_pw)


# -- HTTP transport ----------------------------------------------------------------------


def test_settings_from_env() -> None:
    s = Settings.from_env(
        {
            "OPENWRT_URL": "https://192.168.1.1/ubus",
            "OPENWRT_PASSWORD": "x",
            "OPENWRT_VERIFY_TLS": "false",
            "MCP_TRANSPORT": "http",
            "MCP_HTTP_PORT": "9000",
            "MCP_HTTP_ALLOWED_HOSTS": "a.example, b.example:9000",
        }
    )
    assert s.verify_tls is False and s.http_port == 9000 and s.transport == "http"
    assert s.allowed_hosts == ["a.example", "b.example:9000"]
    assert Settings.from_env({}).http_bind == "127.0.0.1"


def test_bearer_requires_token() -> None:
    with pytest.raises(ValueError):
        BearerAuth(object(), "")


INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}},
}
MCP_HEADERS = {"accept": "application/json, text/event-stream", "content-type": "application/json"}


async def _post(
    client: UbusClient, settings: Settings, headers: dict[str, str], host: str = "127.0.0.1:8765"
) -> httpx.Response:
    from asgi_lifespan import LifespanManager  # type: ignore[import-not-found]

    app = http_app(build_server(client), settings)  # a session manager runs only once: new app each time
    async with LifespanManager(app) as manager:
        transport = httpx.ASGITransport(app=manager.app)
        async with httpx.AsyncClient(transport=transport, base_url=f"http://{host}") as h:
            return await h.post("/mcp", json=INIT, headers={**MCP_HEADERS, **headers})


@pytest.fixture
def http_settings() -> Settings:
    return Settings(
        password=PASSWORD, transport="http", bearer_token="test-token-abcdef", allowed_hosts=["router-mcp.example"]
    )


async def test_http_rejects_missing_or_wrong_token(client: UbusClient, http_settings: Settings) -> None:
    pytest.importorskip("asgi_lifespan")
    assert (await _post(client, http_settings, {})).status_code == 401
    assert (await _post(client, http_settings, {"authorization": "Bearer wrong"})).status_code == 401


async def test_http_accepts_token(client: UbusClient, http_settings: Settings) -> None:
    pytest.importorskip("asgi_lifespan")
    r = await _post(client, http_settings, {"authorization": "Bearer test-token-abcdef"})
    assert r.status_code == 200, r.text
    assert "openwrt-ubus-mcp" in r.text


async def test_http_checks_host_header(client: UbusClient, http_settings: Settings) -> None:
    pytest.importorskip("asgi_lifespan")
    auth = {"authorization": "Bearer test-token-abcdef"}
    ok = await _post(client, http_settings, auth, host="router-mcp.example:8765")
    assert ok.status_code == 200
    bad = await _post(client, http_settings, auth, host="evil.example:8765")
    assert bad.status_code in (403, 421)


async def test_http_accepts_bare_allowed_host(client: UbusClient, http_settings: Settings) -> None:
    """Behind a reverse proxy on port 80/443 the Host header has no port."""
    pytest.importorskip("asgi_lifespan")
    auth = {"authorization": "Bearer test-token-abcdef"}
    assert (await _post(client, http_settings, auth, host="router-mcp.example")).status_code == 200
    bad = await _post(client, http_settings, auth, host="evil.example")
    assert bad.status_code in (403, 421)
    # an entry with an explicit port stays exact
    exact = Settings(
        password=PASSWORD, transport="http", bearer_token="test-token-abcdef", allowed_hosts=["proxy.example:8443"]
    )
    assert (await _post(client, exact, auth, host="proxy.example:8443")).status_code == 200
    assert (await _post(client, exact, auth, host="proxy.example")).status_code in (403, 421)


async def test_router_without_wifi(client: UbusClient, fake: FakeUbus) -> None:
    # OpenWrt 24.10 in a VM (no radio) has no "wireless" config at all: uci get answers "not found".
    del fake.committed["wireless"]
    r = await tools.uci_show(client, "wireless")
    assert r["sections"] == [] and "no wireless config" in r["note"]
    assert (await tools.uci_show(client, "network"))["sections"]  # login and the rest still work


def test_readme_links_work_off_github() -> None:
    """The README is PyPI's long description, where repo-relative links and images break (0.1.0 did)."""
    import re
    from pathlib import Path

    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text()
    targets = re.findall(r"\]\(([^)\s]+)\)", readme) + re.findall(r'src="([^"]+)"', readme)
    relative = [t for t in targets if not re.match(r"(https?:|#|mailto:)", t)]
    assert targets and not relative, f"use absolute URLs in README.md: {relative}"
