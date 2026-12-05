# openwrt-ubus-mcp

An MCP server that lets an AI assistant (Claude and others) read and change an OpenWrt
router through **ubus over HTTP** (rpcd's JSON-RPC at `/ubus`), with **no SSH and no shell**.

Status: **early, private.** Read-only tools first; write tools come next, and every change
goes through UCI's rollback timer, so a bad rule reverts itself instead of locking you out.

## Why another OpenWrt MCP server

- **ubus only.** The router enforces what the server may do, through its own rpcd ACL
  (`rpcd/acl.d/openwrt-ubus-mcp.json`). No root login, no shell, no file access.
- **Changes are safe by default.** Stage in UCI, `apply` with rollback, check the router
  still answers, then `confirm`. If the check fails, the router reverts on its own.
- **Secrets never leave the router.** Wi-Fi keys and passwords in UCI output are redacted.

## Layout

- `src/openwrt_ubus_mcp/` – the server (Python, MCP SDK)
- `rpcd/` – the ACL and the login stanza to install on the router
- `tests/` – unit tests against a fake ubus
- `docs/PLAN.md` – design and tool list

## Install (draft)

See `docs/PLAN.md` until the first release.

## License

MIT
