"""The MCP server: tool registration, transports and settings."""

from __future__ import annotations

import argparse
import hmac
import inspect
import logging
import os
import sys
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations

from . import __version__, admin, tools, writes
from .probes import PROBE_DEADLINE, parse_targets
from .redact import ScrubFilter, SecretStore, clean
from .ubus import UbusClient, UbusError

log = logging.getLogger("openwrt_ubus_mcp")

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)

CONFIRM_NOTE = (
    " Without confirm=true this only returns a preview of the UCI changes and changes nothing. "
    "With confirm=true it applies them with the router's rollback timer, checks the router still "
    "answers (and that any configured probes connect), and confirms; if a check fails, the router "
    "restores the old config by itself."
)

INSTRUCTIONS = (
    "Reads an OpenWrt router's status and configuration through ubus (rpcd), and changes DHCP "
    "static leases, port forwards and firewall rules. Secrets (Wi-Fi keys, passwords) are always "
    "shown as ***. Every change is two steps: call without confirm to get a preview, show it to "
    "the user, and only call again with confirm=true once they agree. Changes are applied with "
    "rollback, so a change that cuts the router off undoes itself."
)


@dataclass
class Settings:
    url: str = "http://192.168.1.1/ubus"
    user: str = "mcp"
    password: str = ""
    verify_tls: bool | str = True
    transport: str = "stdio"
    http_bind: str = "127.0.0.1"
    http_port: int = 8765
    bearer_token: str = ""
    allowed_hosts: list[str] = field(default_factory=list)
    rollback_timeout: int = 30
    settle: float = 5.0
    probes: str = ""
    probe_deadline: float = PROBE_DEADLINE
    admin_user: str = "mcp-admin"
    admin_password: str = ""

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Settings:
        e = os.environ if env is None else env
        verify: bool | str = e.get("OPENWRT_VERIFY_TLS", "true")
        if verify.lower() in ("0", "false", "no"):
            verify = False
        elif verify.lower() in ("1", "true", "yes"):
            verify = True
        return cls(
            url=e.get("OPENWRT_URL", cls.url),
            user=e.get("OPENWRT_USER", cls.user),
            password=e.get("OPENWRT_PASSWORD", ""),
            verify_tls=verify,
            transport=e.get("MCP_TRANSPORT", cls.transport),
            http_bind=e.get("MCP_HTTP_BIND", cls.http_bind),
            http_port=int(e.get("MCP_HTTP_PORT", cls.http_port)),
            bearer_token=e.get("MCP_BEARER_TOKEN", ""),
            allowed_hosts=[h.strip() for h in e.get("MCP_HTTP_ALLOWED_HOSTS", "").split(",") if h.strip()],
            rollback_timeout=int(e.get("OPENWRT_ROLLBACK_TIMEOUT", cls.rollback_timeout)),
            settle=float(e.get("OPENWRT_SETTLE_SECONDS", cls.settle)),
            probes=e.get("OPENWRT_PROBES", ""),
            probe_deadline=float(e.get("OPENWRT_PROBE_DEADLINE", cls.probe_deadline)),
            admin_user=e.get("OPENWRT_ADMIN_USER", cls.admin_user),
            admin_password=e.get("OPENWRT_ADMIN_PASSWORD", ""),
        )


@dataclass
class AdminTools:
    """The admin override: writers on the separate admin login. ``wifi`` waits longer after apply."""

    writer: writes.Writer
    wifi: writes.Writer


def admin_tools(client: UbusClient, everyday: writes.Writer, timeout: int, settle: float) -> AdminTools:
    w = writes.Writer(client, timeout=timeout, settle=settle)
    wifi = writes.Writer(
        client,
        timeout=max(timeout, admin.WIFI_TIMEOUT),
        settle=admin.WIFI_SETTLE,
        check_attempts=admin.WIFI_CHECKS,
    )
    # One change at a time across every login: the router keeps only one pending rollback.
    w._lock = wifi._lock = everyday._lock
    return AdminTools(w, wifi)


def build_server(
    client: UbusClient, writer: writes.Writer | None = None, admin_override: AdminTools | None = None
) -> MCPServer:
    mcp = MCPServer("openwrt-ubus-mcp", version=__version__, instructions=INSTRUCTIONS)
    w = writer or writes.Writer(client)

    async def run(fn: Callable[[], Awaitable[Any]]) -> Any:
        try:
            result = await fn()
        except (UbusError, ValueError) as e:
            # Messages carry the object/method and a status only, never call arguments.
            raise ToolError(client.secrets.scrub_text(str(e))) from None
        return clean(result, client.secrets)

    @mcp.tool(annotations=READ_ONLY)
    async def router_info() -> dict[str, Any]:
        """Router model, firmware release, kernel, uptime, load and memory (ubus system board/info)."""
        return await run(lambda: tools.router_info(client))

    @mcp.tool(annotations=READ_ONLY)
    async def interfaces() -> dict[str, Any]:
        """Logical network interfaces (lan, wan ...): up/down, protocol, device, addresses, gateway, DNS."""
        return await run(lambda: tools.interfaces(client))

    @mcp.tool(annotations=READ_ONLY)
    async def dhcp_leases() -> dict[str, Any]:
        """Active DHCPv4 and DHCPv6 leases: hostname, IP, MAC and time left (as LuCI shows them)."""
        return await run(lambda: tools.dhcp_leases(client))

    @mcp.tool(annotations=READ_ONLY)
    async def wifi_status() -> dict[str, Any]:
        """Each Wi-Fi interface: SSID, mode, channel, frequency, TX power, signal/noise, encryption type."""
        return await run(lambda: tools.wifi_status(client))

    @mcp.tool(annotations=READ_ONLY)
    async def wifi_clients() -> dict[str, Any]:
        """Associated Wi-Fi stations on every radio, with signal, rates, and hostname/IP from DHCP."""
        return await run(lambda: tools.wifi_clients(client))

    @mcp.tool(annotations=READ_ONLY)
    async def firewall_config() -> dict[str, Any]:
        """Firewall UCI config grouped as defaults, zones, forwardings, rules and redirects (port forwards)."""
        return await run(lambda: tools.firewall_config(client))

    @mcp.tool(annotations=READ_ONLY)
    async def exposed_ports() -> dict[str, Any]:
        """What the upstream (WAN) network can reach and why: port forwards, rules that accept from WAN,
        and WAN zone policies, each marked made_by_server or not (LuCI/OpenWrt defaults). Disabled
        forwards and rules are listed separately. Read from the firewall config, not scanned."""
        return await run(lambda: tools.exposed_ports(client))

    @mcp.tool(annotations=READ_ONLY)
    async def uci_show(config: str) -> dict[str, Any]:
        """One UCI config as a list of sections. config: network, dhcp, firewall, system or wireless.
        Secret options (key, password, psk ...) are shown as ***."""
        return await run(lambda: tools.uci_show(client, config))

    @mcp.tool(annotations=READ_ONLY)
    async def system_log(lines: int = 100, contains: str | None = None) -> dict[str, Any]:
        """The last `lines` lines of the system log (1-1000, default 100). With `contains`, only the
        lines containing that text (case-insensitive), searched in the last 1000."""
        return await run(lambda: tools.system_log(client, lines, contains))

    # -- writes ------------------------------------------------------------------------------

    def write_tool(fn: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
        doc = " ".join(inspect.cleandoc(fn.__doc__ or "").split())
        return mcp.tool(annotations=WRITE, description=doc + CONFIRM_NOTE)(fn)

    @write_tool
    async def static_lease_add(mac: str, ip: str, name: str, confirm: bool = False) -> dict[str, Any]:
        """Reserve an IPv4 address for a device (a DHCP static lease). mac: aa:bb:cc:dd:ee:ff;
        ip: a free address in the LAN; name: a hostname (letters, digits, hyphens)."""
        return await run(lambda: writes.static_lease_add(w, mac, ip, name, confirm))

    @write_tool
    async def static_lease_remove(
        section: str | None = None, mac: str | None = None, force: bool = False, confirm: bool = False
    ) -> dict[str, Any]:
        """Remove a static lease, by section id (see uci_show dhcp) or by MAC. Only leases this server
        created are removed unless force=true."""
        return await run(lambda: writes.static_lease_remove(w, section, mac, force, confirm))

    @write_tool
    async def port_forward_add(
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
        """Forward a port (or range like 8000-8010) from the src zone (default wan) to a LAN host.
        proto: tcp, udp or "tcp udp". dest_port defaults to src_dport."""
        return await run(
            lambda: writes.port_forward_add(w, name, src_dport, dest_ip, dest_port, proto, src, dest, enabled, confirm)
        )

    @write_tool
    async def port_forward_remove(
        section: str | None = None, name: str | None = None, force: bool = False, confirm: bool = False
    ) -> dict[str, Any]:
        """Remove a port forward, by section id or name. Only ones this server created unless force=true."""
        return await run(lambda: writes.port_forward_remove(w, section, name, force, confirm))

    @write_tool
    async def port_forward_set_enabled(
        enabled: bool,
        section: str | None = None,
        name: str | None = None,
        names: list[str] | None = None,
        force: bool = False,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Turn port forwards on or off in place, without deleting them (open for a test, close after).
        Pick by section id, name, or names (several go in one change, so they open or close together).
        Only ones this server created unless force=true (needed for LuCI-made forwards)."""
        return await run(lambda: writes.port_forward_set_enabled(w, enabled, section, name, names, force, confirm))

    @write_tool
    async def firewall_rule_set_enabled(
        enabled: bool,
        section: str | None = None,
        name: str | None = None,
        names: list[str] | None = None,
        force: bool = False,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Turn firewall rules on or off in place, without deleting them. Pick by section id, name, or
        names (one change for all). Only ones this server created unless force=true (OpenWrt's default
        rules and LuCI-made ones)."""
        return await run(lambda: writes.firewall_rule_set_enabled(w, enabled, section, name, names, force, confirm))

    @write_tool
    async def firewall_rule_add(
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
        """Add a traffic rule. src/dest: zone names or "*" (dest omitted = traffic to the router
        itself). target: ACCEPT, REJECT or DROP. proto: tcp, udp, "tcp udp", icmp or all.
        family: ipv4, ipv6 or any."""
        return await run(
            lambda: writes.firewall_rule_add(
                w, name, src, target, proto, dest, dest_port, src_ip, dest_ip, family, enabled, confirm
            )
        )

    @write_tool
    async def firewall_rule_remove(
        section: str | None = None, name: str | None = None, force: bool = False, confirm: bool = False
    ) -> dict[str, Any]:
        """Remove a firewall rule, by section id or name. Only ones this server created unless force=true."""
        return await run(lambda: writes.firewall_rule_remove(w, section, name, force, confirm))

    @mcp.tool(annotations=READ_ONLY)
    async def pending_changes() -> dict[str, Any]:
        """UCI changes this server has staged but not applied (normally none: every tool cleans up)."""
        return await run(lambda: writes.pending_changes(w))

    # -- the admin override: only with the separate admin login --------------------------------
    if admin_override is not None:
        ao = admin_override

        @mcp.tool(annotations=READ_ONLY)
        async def security_audit() -> dict[str, Any]:
            """Admin override. Who can log in to the router, and how: whether root has a password, SSH
            password logins and whether keys are installed (not their types), Wi-Fi encryption, WPS and
            password length (never the password), the router's logins and their access, and the
            management allow/block rules. Findings first, most severe first. Reads only."""
            return await run(lambda: admin.security_audit(ao.writer.c))

        @write_tool
        async def ssh_key_only(confirm: bool = False, key_login_tested: bool = False) -> dict[str, Any]:
            """Admin override. Turn SSH password logins off (key-only), for root too. Refused when no SSH
            key is installed. Applying also needs key_login_tested=true: the user has just logged in with
            a key and no password. Ask them; never assume it (the router may not accept the key's type)."""
            return await run(lambda: admin.ssh_key_only(ao.writer, confirm, key_login_tested))

        @write_tool
        async def wifi_harden(confirm: bool = False) -> dict[str, Any]:
            """Admin override. Move WPA2 access points to WPA2/WPA3 mixed (WPA2-only devices keep working)
            and turn WPS off. Never changes a Wi-Fi password. The radio restarts."""
            return await run(lambda: admin.wifi_harden(ao.wifi, confirm))

    return mcp


# -- HTTP ------------------------------------------------------------------------------------


class BearerAuth:
    """ASGI middleware: every HTTP request needs ``Authorization: Bearer <token>``."""

    def __init__(self, app: Any, token: str) -> None:
        if not token:
            raise ValueError("a bearer token is required")
        self.app = app
        self._expected = f"Bearer {token}".encode()

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            got = dict(scope.get("headers") or []).get(b"authorization", b"")
            if not hmac.compare_digest(got, self._expected):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [(b"content-type", b"text/plain"), (b"www-authenticate", b"Bearer")],
                    }
                )
                await send({"type": "http.response.body", "body": b"unauthorized\n"})
                return
        await self.app(scope, receive, send)


def http_app(mcp: MCPServer, settings: Settings) -> Any:
    hosts = [f"{settings.http_bind}:*"] if settings.http_bind not in ("0.0.0.0", "::") else []
    hosts += ["127.0.0.1:*", "localhost:*"]
    for h in settings.allowed_hosts:
        # A bare name matches with or without a port: behind a reverse proxy on 80/443 the Host
        # header carries no port, and the SDK's "name:*" pattern alone needs one.
        hosts += [h] if ":" in h else [h, f"{h}:*"]
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=hosts,
        allowed_origins=[f"{scheme}://{h}" for h in hosts for scheme in ("http", "https")],
    )
    app = mcp.streamable_http_app(transport_security=security, host=settings.http_bind)
    return BearerAuth(app, settings.bearer_token)


# -- entry point -----------------------------------------------------------------------------


def setup_logging(secrets: SecretStore, level: str) -> None:
    handler = logging.StreamHandler(sys.stderr)  # never stdout: that is the stdio transport
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler.addFilter(ScrubFilter(secrets))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    # httpx logs every request URL at INFO; keep it quiet.
    logging.getLogger("httpx").setLevel(logging.WARNING)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="openwrt-ubus-mcp", description=INSTRUCTIONS)
    p.add_argument("--transport", choices=["stdio", "http"], help="overrides MCP_TRANSPORT")
    p.add_argument("--log-level", default=os.environ.get("LOG_LEVEL", "INFO"))
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)

    s = Settings.from_env()
    if a.transport:
        s.transport = a.transport
    if not s.password:
        p.error("OPENWRT_PASSWORD is not set")
    secrets = SecretStore()
    secrets.add(s.bearer_token)
    setup_logging(secrets, a.log_level.upper())

    client = UbusClient(s.url, s.user, s.password, secrets=secrets, verify=s.verify_tls)
    try:
        writer = writes.Writer(
            client,
            timeout=s.rollback_timeout,
            settle=s.settle,
            probes=parse_targets(s.probes),
            probe_deadline=s.probe_deadline,
        )
    except ValueError as e:
        p.error(f"OPENWRT_ROLLBACK_TIMEOUT / OPENWRT_SETTLE_SECONDS / OPENWRT_PROBES / OPENWRT_PROBE_DEADLINE: {e}")
    override = None
    if s.admin_password:
        # The admin override: a second login, with its own password, sharing the secret store.
        admin_client = UbusClient(s.url, s.admin_user, s.admin_password, secrets=secrets, verify=s.verify_tls)
        override = admin_tools(admin_client, writer, s.rollback_timeout, s.settle)
        log.warning("admin override ON: security_audit, ssh_key_only and wifi_harden are offered (as %s)", s.admin_user)
    mcp = build_server(client, writer, override)

    if s.transport == "stdio":
        mcp.run("stdio")
        return 0
    if s.transport != "http":
        p.error(f"unknown transport {s.transport!r}")
    if not s.bearer_token:
        p.error("MCP_BEARER_TOKEN is required for the http transport")
    import uvicorn

    log.info("serving MCP over HTTP on %s:%d/mcp", s.http_bind, s.http_port)
    uvicorn.run(http_app(mcp, s), host=s.http_bind, port=s.http_port, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
