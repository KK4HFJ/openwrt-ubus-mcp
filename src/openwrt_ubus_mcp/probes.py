"""Optional connectivity probes, run after a change and before it is confirmed.

The fresh-login check proves only that the server can still reach rpcd. A forwarding or traffic
rule can break other paths while management keeps working. Probes cover some of those paths: each
is a TCP connection, made from the machine this server runs on, to a ``host:port`` the operator
names (``OPENWRT_PROBES``). They can only test paths that machine can see.

The whole probe set shares **one deadline** (``OPENWRT_PROBE_DEADLINE``), which has to end inside
the rollback window. A probe that fails, or hasn't succeeded when the deadline ends, leaves the
change unconfirmed, and the router rolls it back. Several per-host timeouts, each reasonable on its
own, could otherwise add up to the whole window before a decision was made.

The same probes run once before the change is applied. If one already fails then, the change is
not applied at all: it would only be rolled back, and for a reason that has nothing to do with it.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

PROBE_DEADLINE = 8.0  # seconds for the whole probe set, after a change
RETRY = 1.0  # seconds between attempts at one target while the deadline lasts


class ProbeConfigError(ValueError):
    """OPENWRT_PROBES or OPENWRT_PROBE_DEADLINE is wrong."""


@dataclass(frozen=True)
class Target:
    host: str
    port: int

    def __str__(self) -> str:
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"


def parse_targets(text: str) -> list[Target]:
    """``host:port`` items separated by commas or spaces; IPv6 addresses go in brackets."""
    out: list[Target] = []
    for item in text.replace(",", " ").split():
        if item.startswith("["):
            host, sep, port = item[1:].partition("]:")
            if not sep:
                raise ProbeConfigError(f"probe {item!r}: write an IPv6 target as [address]:port")
            try:
                ipaddress.IPv6Address(host)
            except ValueError:
                raise ProbeConfigError(f"probe {item!r}: {host!r} is not an IPv6 address") from None
        else:
            host, sep, port = item.rpartition(":")
            if not sep or not host or ":" in host:
                raise ProbeConfigError(f"probe {item!r}: want host:port (IPv6 as [address]:port)")
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise ProbeConfigError(f"probe {item!r}: port must be 1-65535")
        t = Target(host, int(port))
        if t not in out:
            out.append(t)
    return out


Connect = Callable[[Target, float], Awaitable[None]]  # (target, seconds left before the deadline)


async def tcp_connect(t: Target, within: float) -> None:
    """Open a TCP connection and close it at once. Raises OSError or TimeoutError on failure."""
    _, writer = await asyncio.wait_for(asyncio.open_connection(t.host, t.port), within)
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()


@dataclass
class ProbeResult:
    ok: bool
    lines: list[str]  # one per target, for the timeline


async def run_probes(
    targets: list[Target],
    deadline: float,
    *,
    connect: Connect = tcp_connect,
    retry: float = RETRY,
    keep_trying: bool = True,
) -> ProbeResult:
    """Probe every target at once, all under one deadline.

    With ``keep_trying`` a target that refuses is tried again every ``retry`` seconds until the
    deadline, since services may still be reloading after apply. Without it (the baseline before
    a change) one failed attempt is final. Either way, a target that has not succeeded when the
    deadline ends counts as failed.
    """
    if not targets:
        return ProbeResult(True, [])
    loop = asyncio.get_running_loop()
    end = loop.time() + deadline
    last_error: dict[Target, str] = {}

    async def one(t: Target) -> None:
        while True:
            left = end - loop.time()
            if left <= 0:
                raise TimeoutError
            try:
                await connect(t, left)
                return
            except (OSError, TimeoutError) as e:
                last_error[t] = _why(e)
                if not keep_trying:
                    raise
            await asyncio.sleep(min(retry, max(0.0, end - loop.time())))

    tasks = {t: asyncio.create_task(one(t)) for t in targets}
    done, pending = await asyncio.wait(tasks.values(), timeout=deadline)
    for task in pending:
        task.cancel()
    await asyncio.gather(*pending, return_exceptions=True)

    lines, ok = [], True
    for t, task in tasks.items():
        if task in done and task.exception() is None:
            lines.append(f"probe {t}: reachable")
            continue
        ok = False
        if task in pending or isinstance(task.exception(), TimeoutError):
            extra = f", last: {last_error[t]}" if t in last_error else ""
            lines.append(f"probe {t}: UNFINISHED at the {deadline:g} s deadline{extra}")
        else:
            lines.append(f"probe {t}: FAILED ({last_error.get(t) or _why(task.exception())})")
    return ProbeResult(ok, lines)


def _why(e: BaseException | None) -> str:
    if isinstance(e, TimeoutError):
        return "timed out"
    if isinstance(e, ConnectionRefusedError):
        return "connection refused"
    if isinstance(e, OSError) and e.strerror:
        return e.strerror
    return type(e).__name__ if e else "unknown"
