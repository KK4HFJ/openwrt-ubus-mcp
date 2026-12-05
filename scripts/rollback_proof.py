"""The rollback proof, against a real router. Opt-in: OPENWRT_LIVE=1.

Adds a *disabled* firewall rule ``mcp:rollback-test`` through the normal write flow, but
with the post-apply check forced to fail, so the server never sends ``uci confirm``. The
router's own rollback timer must then remove the rule. Every step is printed with a UTC time
and the rule's presence is sampled every 2 s, so the result can be shown second by second.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
import time
from pathlib import Path

from openwrt_ubus_mcp import writes
from openwrt_ubus_mcp.server import Settings
from openwrt_ubus_mcp.ubus import UbusClient

SECTION = "mcp_rule_rollback_test"


def utc() -> str:
    return time.strftime("%H:%M:%SZ", time.gmtime())


async def present(c: UbusClient) -> bool:
    return SECTION in await writes.uci_values(c, "firewall")


async def main() -> int:
    if os.environ.get("OPENWRT_LIVE") != "1":
        print("skipped: set OPENWRT_LIVE=1 to run against a real router")
        return 0
    logging.basicConfig(level=logging.WARNING)
    env = Path(__file__).resolve().parent.parent / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())
    s = Settings.from_env()

    async with (
        UbusClient(s.url, s.user, s.password, verify=s.verify_tls) as watcher,
        UbusClient(s.url, s.user, s.password, verify=s.verify_tls) as c,
    ):
        print(f"{utc()} before: rule present = {await present(watcher)}")

        async def failing_check() -> bool:
            return False

        samples: list[str] = []
        stop = asyncio.Event()

        async def sample() -> None:
            t0 = time.monotonic()
            while not stop.is_set():
                try:
                    p = await present(watcher)
                    samples.append(f"{utc()} +{time.monotonic() - t0:4.0f}s  rule {'PRESENT' if p else 'absent'}")
                except Exception as e:  # services reload during apply/rollback
                    samples.append(f"{utc()} +{time.monotonic() - t0:4.0f}s  (router busy: {type(e).__name__})")
                await asyncio.sleep(2)

        w = writes.Writer(c, check=failing_check, check_attempts=1)
        sampler = asyncio.create_task(sample())
        print(f"{utc()} apply with rollback (30 s), check forced to fail")
        result = await writes.firewall_rule_add(w, "rollback-test", "wan", "DROP", enabled=False, confirm=True)
        await asyncio.sleep(4)
        stop.set()
        await sampler

        print(f"{utc()} result: {result['status']}")
        for t in result.get("timeline", []):
            print("   ", t)
        print("samples (separate watcher login):")
        for line in samples:
            print("   ", line)
        after = await present(watcher)
        print(f"{utc()} after: rule present = {after}")
        changes = await watcher.call("uci", "changes", {"config": "firewall"})
        print(f"{utc()} uci changes (firewall): {changes.get('changes', [])}")
        return 0 if result["status"] == "rolled_back" and not after else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
