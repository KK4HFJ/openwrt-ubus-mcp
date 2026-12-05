"""A small async client for rpcd's ubus JSON-RPC endpoint (``http://<router>/ubus``)."""

from __future__ import annotations

import asyncio
import itertools
import logging
from typing import Any

import httpx

from .redact import SecretStore, redact

log = logging.getLogger(__name__)

NULL_SESSION = "0" * 32

# UCI configs read once after the first login to learn secret values.
SEED_CONFIGS = ("wireless", "network")

# JSON-RPC error rpcd returns both for an expired session and for a call the ACL forbids.
ACCESS_DENIED = -32002

# ubus status codes (libubus ``enum ubus_msg_status``).
UBUS_STATUS = {
    0: "ok",
    1: "invalid command",
    2: "invalid argument",
    3: "method not found",
    4: "not found",
    5: "no data",
    6: "permission denied",
    7: "timeout",
    8: "not supported",
    9: "unknown error",
    10: "connection failed",
}


class UbusError(Exception):
    """A ubus call failed. ``code`` is a ubus status or a JSON-RPC error code."""

    def __init__(self, message: str, code: int | None = None) -> None:
        super().__init__(message)
        self.code = code


class UbusAccessDenied(UbusError):
    """The router's ACL refused the call (it was still refused after a fresh login)."""


class UbusLoginFailed(UbusError):
    """The router refused the username or password."""


class UbusClient:
    def __init__(
        self,
        url: str,
        username: str,
        password: str,
        *,
        timeout: float = 10.0,
        secrets: SecretStore | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        verify: bool | str = True,
    ) -> None:
        self.url = url
        self.username = username
        self._password = password
        self.secrets = secrets if secrets is not None else SecretStore()
        self.secrets.add(password)
        self._http = httpx.AsyncClient(timeout=timeout, transport=transport, verify=verify)
        self._session: str | None = None
        self._login_lock = asyncio.Lock()
        self._ids = itertools.count(1)
        self._seeded = False

    async def aclose(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> "UbusClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    # -- JSON-RPC ------------------------------------------------------------------------

    async def _rpc(self, session: str, obj: str, method: str, args: dict[str, Any]) -> Any:
        body = {"jsonrpc": "2.0", "id": next(self._ids), "method": "call", "params": [session, obj, method, args]}
        try:
            r = await self._http.post(self.url, json=body)
        except httpx.HTTPError as e:
            raise UbusError(f"router unreachable: {type(e).__name__}") from None
        if r.status_code != 200:
            raise UbusError(f"router answered HTTP {r.status_code}")
        try:
            reply = r.json()
        except ValueError:
            raise UbusError("router sent a reply that isn't JSON") from None
        if "error" in reply:
            err = reply["error"] or {}
            code = err.get("code")
            if code == ACCESS_DENIED:
                raise UbusAccessDenied(f"access denied: {obj} {method}", code)
            raise UbusError(f"{obj} {method}: {err.get('message', 'error')}", code)
        result = reply.get("result")
        if not isinstance(result, list) or not result:
            raise UbusError(f"{obj} {method}: malformed result")
        status = result[0]
        if status != 0:
            raise UbusError(f"{obj} {method}: {UBUS_STATUS.get(status, f'status {status}')}", status)
        return result[1] if len(result) > 1 else {}

    # -- session -------------------------------------------------------------------------

    async def login(self) -> None:
        async with self._login_lock:
            await self._login_locked()

    async def _login_locked(self) -> None:
        log.debug("ubus: logging in as %s", self.username)
        try:
            data = await self._rpc(
                NULL_SESSION, "session", "login", {"username": self.username, "password": self._password}
            )
        except UbusAccessDenied:
            raise UbusLoginFailed("login refused: check OPENWRT_USER and OPENWRT_PASSWORD") from None
        except UbusError as e:
            if e.code == 6:
                raise UbusLoginFailed("login refused: check OPENWRT_USER and OPENWRT_PASSWORD") from None
            raise
        session = data.get("ubus_rpc_session") if isinstance(data, dict) else None
        if not session:
            raise UbusLoginFailed("login gave no session")
        self._session = session
        if not self._seeded:
            self._seeded = True
            await self._seed_secrets()

    async def _seed_secrets(self) -> None:
        """Learn the Wi-Fi keys (and e.g. WireGuard keys) up front, so they are scrubbed even
        where they turn up unexpectedly, such as in a log line."""
        for config in SEED_CONFIGS:
            try:
                data = await self._rpc(self._session or NULL_SESSION, "uci", "get", {"config": config})
            except UbusError:
                log.debug("ubus: could not read %s config to seed the scrubber", config)
                continue
            redact(data, self.secrets)

    async def call(self, obj: str, method: str, args: dict[str, Any] | None = None) -> Any:
        """Call ``obj method`` with ``args``. Logs in first, and once more if the session expired."""
        args = args or {}
        if self._session is None:
            await self.login()
        session = self._session
        log.debug("ubus: call %s %s", obj, method)
        try:
            return await self._rpc(session or NULL_SESSION, obj, method, args)
        except UbusAccessDenied:
            # Expired session or ACL? rpcd says the same for both. Log in again once (unless
            # another task already did) and retry; a second refusal is the ACL.
            async with self._login_lock:
                if self._session == session:
                    log.debug("ubus: access denied, logging in again")
                    await self._login_locked()
            return await self._rpc(self._session or NULL_SESSION, obj, method, args)

    # -- used by the write flow ------------------------------------------------------------

    async def session_id(self) -> str:
        """The current session, logging in (or in again, if it expired) first."""
        if self._session is None:
            await self.login()
        else:
            # Cheap call to find out whether the session is still alive.
            await self.call("uci", "changes", {"config": "dhcp"})
        assert self._session is not None
        return self._session

    async def call_in(self, session: str, obj: str, method: str, args: dict[str, Any] | None = None) -> Any:
        """Call within one given session, with no re-login. Staged UCI changes and a pending
        rollback belong to the session that made them, so the write flow must stay in one."""
        log.debug("ubus: call %s %s (fixed session)", obj, method)
        return await self._rpc(session, obj, method, args or {})

    async def fresh_session(self) -> str:
        """A new, separate session (the client's own session is left as it is)."""
        data = await self._rpc(
            NULL_SESSION, "session", "login", {"username": self.username, "password": self._password}
        )
        sid = data.get("ubus_rpc_session") if isinstance(data, dict) else None
        if not sid:
            raise UbusLoginFailed("login gave no session")
        return sid

    async def fresh_check(self) -> bool:
        """Can a brand-new login still reach the router and read ``system board``?

        Used after ``uci apply``: it proves the router still answers on this path *and* still
        accepts our login, without touching the session that has to send ``uci confirm``."""
        try:
            data = await self._rpc(
                NULL_SESSION, "session", "login", {"username": self.username, "password": self._password}
            )
            sid = data.get("ubus_rpc_session") if isinstance(data, dict) else None
            if not sid:
                return False
            board = await self._rpc(sid, "system", "board", {})
            return isinstance(board, dict) and bool(board)
        except UbusError:
            return False
