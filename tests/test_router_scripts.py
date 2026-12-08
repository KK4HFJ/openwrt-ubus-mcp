"""rpcd/install.sh and uninstall.sh, run under BusyBox ash (as on the router) with a stand-in uci.

The stand-in keeps UCI state in a JSON file and implements the subset the scripts use: show (with -X),
add, set, delete, add_list and commit. Running install twice must leave exactly one login.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SHELL = ["busybox", "ash"] if shutil.which("busybox") else ["sh"]

FAKE_UCI = r"""#!/usr/bin/env python3
import json, os, sys
path = os.environ["FAKE_UCI_STATE"]
st = json.load(open(path))
args = [a for a in sys.argv[1:] if a not in ("-q", "-X")]
cmd, rest = args[0], args[1:]

def save():
    json.dump(st, open(path, "w"))

def split(ref):
    cfg, _, tail = ref.partition(".")
    sec, _, opt = tail.partition(".")
    return cfg, sec, opt

if cmd == "show":
    for cfg in ([rest[0]] if rest else list(st)):
        for name, sec in st.get(cfg, {}).items():
            print(f"{cfg}.{name}={sec['.type']}")
            for k, v in sec.items():
                if k == ".type":
                    continue
                val = " ".join(f"'{x}'" for x in v) if isinstance(v, list) else f"'{v}'"
                print(f"{cfg}.{name}.{k}={val}")
elif cmd == "add":
    cfg, typ = rest
    n = st.setdefault("_n", 0) + 1
    st["_n"] = n
    name = f"cfg{n:02x}abcd"
    st.setdefault(cfg, {})[name] = {".type": typ}
    save(); print(name)
elif cmd in ("set", "add_list"):
    ref, _, val = rest[0].partition("=")
    cfg, sec, opt = split(ref)
    if cmd == "set" and not opt:
        st.setdefault(cfg, {})[sec] = {".type": val}
    elif cmd == "set":
        st[cfg][sec][opt] = val
    else:
        st[cfg][sec].setdefault(opt, []).append(val)
    save()
elif cmd == "delete":
    cfg, sec, opt = split(rest[0])
    try:
        if opt:
            del st[cfg][sec][opt]
        else:
            del st[cfg][sec]
    except KeyError:
        sys.exit(1)
    save()
elif cmd == "commit":
    st.setdefault("_commits", 0)
    st["_commits"] += 1
    save()
else:
    sys.exit(f"fake uci: {cmd} not supported")
"""


@pytest.fixture
def router(tmp_path: Path) -> dict:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "uci").write_text(FAKE_UCI)
    (bin_dir / "uhttpd").write_text('#!/bin/sh\n[ "$1" = -m ] && echo "\\$1\\$fake\\$hash-of-${#2}-chars"\n')
    (tmp_path / "rpcd-init").write_text('#!/bin/sh\necho restarted >> "$(dirname "$0")/restarts"\n')
    for f in (*bin_dir.iterdir(), tmp_path / "rpcd-init"):
        f.chmod(0o755)
    acl_dir = tmp_path / "acl.d"
    acl_dir.mkdir()
    state = tmp_path / "uci.json"
    state.write_text(
        json.dumps(
            {
                "rpcd": {
                    "cfg01": {".type": "rpcd", "socket": "/var/run/ubus/ubus.sock"},
                    "cfg02": {
                        ".type": "login",
                        "username": "root",
                        "password": "$p$root",
                        "read": ["*"],
                        "write": ["*"],
                    },
                },
                "dhcp": {},
                "firewall": {},
            }
        )
    )
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_UCI_STATE": str(state),
        "OPENWRT_MCP_ACL_DIR": str(acl_dir),
        "OPENWRT_MCP_RPCD_INIT": str(tmp_path / "rpcd-init"),
        "OPENWRT_MCP_SYSUPGRADE_CONF": str(tmp_path / "sysupgrade.conf"),
    }
    # OpenWrt's default /etc/sysupgrade.conf: comments only
    (tmp_path / "sysupgrade.conf").write_text(
        "## This file contains files and directories that should\n"
        "## be preserved during an upgrade.\n\n# /etc/example.conf\n# /etc/openvpn/\n"
    )
    return {"env": env, "state": state, "acl": acl_dir, "tmp": tmp_path, "conf": tmp_path / "sysupgrade.conf"}


def run(router: dict, script: str, *args: str, stdin: str = "") -> subprocess.CompletedProcess:
    return subprocess.run(
        [*SHELL, str(ROOT / "rpcd" / script), *args],
        input=stdin,
        env=router["env"],
        capture_output=True,
        text=True,
        timeout=30,
    )


def logins(router: dict, user: str = "mcp") -> list[dict]:
    st = json.loads(router["state"].read_text())
    return [s for s in st["rpcd"].values() if s.get(".type") == "login" and s.get("username") == user]


PW = "correct-horse-battery\n"


def test_install_read_only_then_write_then_again_keeps_one_login(router: dict) -> None:
    r = run(router, "install.sh", stdin=PW)
    assert r.returncode == 0, r.stderr
    [login] = logins(router)
    assert login["read"] == ["openwrt-ubus-mcp-read"] and "write" not in login
    assert login["password"].startswith("$1$") and "correct-horse" not in router["state"].read_text()
    assert (router["acl"] / "openwrt-ubus-mcp.json").read_text() == (
        ROOT / "rpcd/acl.d/openwrt-ubus-mcp.json"
    ).read_text()

    for _ in range(2):
        r = run(router, "install.sh", "--write", stdin=PW)
        assert r.returncode == 0, r.stderr
        assert "updated rpcd login mcp" in r.stdout
    [login] = logins(router)
    assert login["read"] == ["openwrt-ubus-mcp-read"] and login["write"] == ["openwrt-ubus-mcp-write"]
    assert (router["tmp"] / "restarts").read_text().count("restarted") == 3
    assert len(logins(router, "root")) == 1


def test_install_removes_duplicate_logins(router: dict) -> None:
    st = json.loads(router["state"].read_text())
    for n in ("cfg03", "cfg04"):
        st["rpcd"][n] = {".type": "login", "username": "mcp", "password": "$1$old", "read": ["x", "y"]}
    router["state"].write_text(json.dumps(st))
    r = run(router, "install.sh", stdin=PW)
    assert r.returncode == 0, r.stderr
    assert "removed a duplicate mcp login" in r.stderr
    [login] = logins(router)
    assert login["read"] == ["openwrt-ubus-mcp-read"] and login["password"] != "$1$old"


@pytest.mark.parametrize("stdin, why", [("short\n", "at least 12"), ("", "at least 12")])
def test_install_refuses_weak_or_missing_password(router: dict, stdin: str, why: str) -> None:
    r = run(router, "install.sh", stdin=stdin)
    assert r.returncode != 0 and why in r.stderr
    assert logins(router) == [] and not (router["tmp"] / "restarts").exists()


@pytest.mark.parametrize("args", [["--user", "mcp;reboot"], ["--user", ""], ["--bogus"]])
def test_install_refuses_bad_arguments(router: dict, args: list[str]) -> None:
    r = run(router, "install.sh", *args, stdin=PW)
    assert r.returncode == 2 and logins(router) == []


def test_uninstall_removes_logins_and_acl_and_lists_leftovers(router: dict) -> None:
    assert run(router, "install.sh", "--write", stdin=PW).returncode == 0
    st = json.loads(router["state"].read_text())
    st["rpcd"]["cfg09"] = {".type": "login", "username": "mcp", "password": "$1$dup"}
    st["dhcp"]["mcp_lease_aabbcc000009"] = {".type": "host", "name": "board"}
    st["firewall"]["mcp_fwd_web"] = {".type": "redirect", "name": "mcp:web"}
    router["state"].write_text(json.dumps(st))

    r = run(router, "uninstall.sh")
    assert r.returncode == 0, r.stderr
    assert "removed 2 rpcd login(s)" in r.stdout
    assert logins(router) == [] and len(logins(router, "root")) == 1
    assert not (router["acl"] / "openwrt-ubus-mcp.json").exists()
    assert "dhcp.mcp_lease_aabbcc000009" in r.stdout and "firewall.mcp_fwd_web" in r.stdout
    st = json.loads(router["state"].read_text())
    assert "mcp_lease_aabbcc000009" in st["dhcp"]  # the server's own entries are left alone


def run_on_tty(router: dict, *args: str, typed: list[bytes]) -> tuple[int, str]:
    """Run install.sh with a terminal as stdin, as over `ssh -t`, typing each line when prompted."""
    import pty
    import select
    import time

    pid, fd = pty.fork()
    if pid == 0:  # child
        os.execvpe(SHELL[0], [*SHELL, str(ROOT / "rpcd" / "install.sh"), *args], router["env"])
    out, pending, deadline = b"", list(typed), time.monotonic() + 20
    while time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(fd, 1024)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
            if pending and out.rstrip().endswith(b":"):
                os.write(fd, pending.pop(0))
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status), out.decode(errors="replace")


def test_install_on_a_terminal_hides_the_password_and_needs_no_stty(router: dict) -> None:
    # OpenWrt's BusyBox has no stty, so the script must not depend on it.
    assert "stty" not in "\n".join(
        line for line in (ROOT / "rpcd/install.sh").read_text().splitlines() if not line.lstrip().startswith("#")
    )
    rc, out = run_on_tty(router, "--write", typed=[b"typed-on-a-terminal\n", b"typed-on-a-terminal\n"])
    assert rc == 0, out
    assert "typed-on-a-terminal" not in out  # not echoed
    [login] = logins(router)
    assert login["write"] == ["openwrt-ubus-mcp-write"]


def test_install_on_a_terminal_refuses_mismatched_passwords(router: dict) -> None:
    rc, out = run_on_tty(router, typed=[b"first-password-here\n", b"second-password-here\n"])
    assert rc != 0 and "the passwords differ" in out
    assert logins(router) == []


def acl_line(router: dict) -> str:
    return str(router["acl"] / "openwrt-ubus-mcp.json")


def test_install_lists_the_acl_in_sysupgrade_conf_once(router: dict) -> None:
    before = router["conf"].read_text()
    for _ in range(3):
        assert run(router, "install.sh", stdin=PW).returncode == 0
    lines = router["conf"].read_text().splitlines()
    assert lines.count(acl_line(router)) == 1
    assert router["conf"].read_text().startswith(before)  # the existing content is kept as it was


def test_install_does_not_glue_onto_a_last_line_without_newline(router: dict) -> None:
    router["conf"].write_text("/etc/mine.conf")  # no trailing newline
    assert run(router, "install.sh", stdin=PW).returncode == 0
    assert router["conf"].read_text().splitlines() == ["/etc/mine.conf", acl_line(router)]


def test_install_creates_sysupgrade_conf_if_missing(router: dict) -> None:
    router["conf"].unlink()
    assert run(router, "install.sh", stdin=PW).returncode == 0
    assert router["conf"].read_text().splitlines() == [acl_line(router)]


def test_uninstall_removes_only_our_sysupgrade_line(router: dict) -> None:
    router["conf"].write_text("/etc/mine.conf\n")
    assert run(router, "install.sh", stdin=PW).returncode == 0
    router["conf"].chmod(0o640)
    r = run(router, "uninstall.sh")
    assert r.returncode == 0, r.stderr
    assert "removed the ACL from" in r.stdout
    assert router["conf"].read_text() == "/etc/mine.conf\n"
    assert router["conf"].stat().st_mode & 0o777 == 0o640  # rewritten in place
    assert not (router["tmp"] / "sysupgrade.conf.tmp").exists()
    assert run(router, "uninstall.sh").returncode == 0  # and again, with nothing to remove


# -- the admin override switch ----------------------------------------------------------------


def test_install_admin_makes_a_separate_admin_login(router: dict) -> None:
    assert run(router, "install.sh", "--write", stdin=PW).returncode == 0
    r = run(router, "install.sh", "--admin", stdin="a-different-admin-password-99\n")
    assert r.returncode == 0, r.stderr
    assert "added rpcd login mcp-admin" in r.stdout and "admin" in r.stdout
    [admin] = logins(router, "mcp-admin")
    assert admin["read"] == ["openwrt-ubus-mcp-read", "openwrt-ubus-mcp-admin"]
    assert admin["write"] == ["openwrt-ubus-mcp-write", "openwrt-ubus-mcp-admin"]
    # The everyday login is untouched, and never gets the admin group.
    [everyday] = logins(router)
    assert everyday["read"] == ["openwrt-ubus-mcp-read"] and everyday["write"] == ["openwrt-ubus-mcp-write"]
    assert everyday["password"] != admin["password"]
    # Again: still one admin login.
    assert run(router, "install.sh", "--admin", stdin="a-different-admin-password-99\n").returncode == 0
    assert len(logins(router, "mcp-admin")) == 1


def test_switching_admin_off_keeps_the_everyday_login_and_the_acl(router: dict) -> None:
    assert run(router, "install.sh", "--write", stdin=PW).returncode == 0
    assert run(router, "install.sh", "--admin", stdin=PW).returncode == 0
    r = run(router, "uninstall.sh", "--user", "mcp-admin")
    assert r.returncode == 0, r.stderr
    assert logins(router, "mcp-admin") == [] and len(logins(router)) == 1
    assert "kept the ACL" in r.stdout
    assert (router["acl"] / "openwrt-ubus-mcp.json").exists()
    assert "openwrt-ubus-mcp.json" in router["conf"].read_text()
    # Removing the last login does remove the ACL.
    r = run(router, "uninstall.sh")
    assert r.returncode == 0 and "removed the ACL" in r.stdout
    assert not (router["acl"] / "openwrt-ubus-mcp.json").exists()


def test_the_acl_admin_group_is_narrow() -> None:
    acl = json.loads((ROOT / "rpcd/acl.d/openwrt-ubus-mcp.json").read_text())
    admin = acl["openwrt-ubus-mcp-admin"]
    assert admin["read"]["ubus"]["file"] == ["stat"]  # the one file call: stat, on one path
    assert admin["read"]["file"] == {"/etc/dropbear/authorized_keys": ["list"]}
    assert set(admin["write"]["uci"]) == {"dropbear", "wireless"}
    for group in acl.values():  # no exec, no rc, no shell anywhere
        for part in ("read", "write"):
            assert not {"exec", "rc"} & set(group.get(part, {}).get("ubus", {}))
    assert "file" not in acl["openwrt-ubus-mcp-read"]["read"]["ubus"]
