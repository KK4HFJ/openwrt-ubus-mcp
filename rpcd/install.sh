#!/bin/sh
# Install the openwrt-ubus-mcp ACL and its rpcd login on an OpenWrt router. Run it ON the router (ash/BusyBox):
#
#   scp -O -r rpcd root@192.168.1.1:/tmp/
#   ssh -t root@192.168.1.1 sh /tmp/rpcd/install.sh            # read-only login
#   ssh -t root@192.168.1.1 sh /tmp/rpcd/install.sh --write    # also the write tools
#   ssh -t root@192.168.1.1 sh /tmp/rpcd/install.sh --admin    # the separate admin login (mcp-admin)
#
# --admin is the admin override switch: a second login, mcp-admin, with read, write and the admin group
# (audit and harden SSH and Wi-Fi). Give the server its password (OPENWRT_ADMIN_PASSWORD) only while you
# want the admin tools; remove the login with uninstall.sh --user mcp-admin to switch the override off.
#
# The password is asked for (or read from stdin when it isn't a terminal) and stored only as a hash made with
# uhttpd -m. Running it again updates the same login: there is always exactly one login with this username.
# Restarting rpcd logs everyone out of LuCI; log in again afterwards.
set -eu

USER_NAME=
USER_GIVEN=0
WRITE=0
ADMIN=0
ACL_NAME=openwrt-ubus-mcp.json
ACL_DIR=${OPENWRT_MCP_ACL_DIR:-/usr/share/rpcd/acl.d}
SYSUPGRADE_CONF=${OPENWRT_MCP_SYSUPGRADE_CONF:-/etc/sysupgrade.conf}

usage() { echo "usage: $0 [--write | --admin] [--user NAME]" >&2; exit 2; }
while [ $# -gt 0 ]; do
	case "$1" in
		--write) WRITE=1 ;;
		--admin) ADMIN=1; WRITE=1 ;;
		--user) [ $# -ge 2 ] || usage; USER_NAME=$2; USER_GIVEN=1; shift ;;
		-h|--help) usage ;;
		*) usage ;;
	esac
	shift
done
if [ "$USER_GIVEN" = 0 ]; then
	if [ "$ADMIN" = 1 ]; then USER_NAME=mcp-admin; else USER_NAME=mcp; fi
fi
case "$USER_NAME" in ''|*[!A-Za-z0-9_-]*) echo "the user name may only use letters, digits, - and _" >&2; exit 2 ;; esac

HERE=$(cd "$(dirname "$0")" && pwd)
[ -f "$HERE/acl.d/$ACL_NAME" ] || { echo "missing $HERE/acl.d/$ACL_NAME (copy the whole rpcd folder)" >&2; exit 1; }
command -v uhttpd >/dev/null || { echo "uhttpd not found: is LuCI (uhttpd-mod-ubus) installed?" >&2; exit 1; }

# --- the password, never echoed and never on the command line
# (read -s, not stty: OpenWrt's BusyBox is built without stty)
if [ -t 0 ]; then
	printf 'Password for rpcd login %s: ' "$USER_NAME" >&2; read -rs PW1; echo >&2
	printf 'Again: ' >&2; read -rs PW2; echo >&2
	[ "$PW1" = "$PW2" ] || { echo "the passwords differ" >&2; exit 1; }
else
	read -r PW1 || true
fi
[ ${#PW1} -ge 12 ] || { echo "use a password of at least 12 characters" >&2; exit 1; }
HASH=$(uhttpd -m "$PW1")
PW1=; PW2=
case "$HASH" in '$1$'*) ;; *) echo "uhttpd -m gave no hash" >&2; exit 1 ;; esac

# --- the ACL
cp "$HERE/acl.d/$ACL_NAME" "$ACL_DIR/$ACL_NAME"
chmod 644 "$ACL_DIR/$ACL_NAME"

# --- keep the ACL through a firmware upgrade. sysupgrade keeps /etc/config/rpcd (the login) but not files
# added under /usr/share, so without this line the login would lose its permissions after an upgrade.
touch "$SYSUPGRADE_CONF"
if ! grep -qxF "$ACL_DIR/$ACL_NAME" "$SYSUPGRADE_CONF"; then
	# don't glue our line onto a last line that has no newline
	if [ -s "$SYSUPGRADE_CONF" ] && [ -n "$(tail -c 1 "$SYSUPGRADE_CONF")" ]; then echo >> "$SYSUPGRADE_CONF"; fi
	echo "$ACL_DIR/$ACL_NAME" >> "$SYSUPGRADE_CONF"
	echo "listed the ACL in $SYSUPGRADE_CONF (kept through sysupgrade)"
fi

# --- exactly one login with this username: keep the first, delete any others (from the last, so indexes hold)
SECTIONS=$(uci -q -X show rpcd | sed -n "s/^rpcd\.\([^.]*\)\.username='$USER_NAME'\$/\1/p")
KEEP=
for s in $SECTIONS; do [ -z "$KEEP" ] && KEEP=$s; done
EXTRA=$(for s in $SECTIONS; do [ "$s" = "$KEEP" ] || echo "$s"; done | sed '1!G;h;$!d')
for s in $EXTRA; do uci delete "rpcd.$s"; echo "removed a duplicate $USER_NAME login" >&2; done
if [ -z "$KEEP" ]; then
	KEEP=$(uci add rpcd login)
	uci set "rpcd.$KEEP.username=$USER_NAME"
	echo "added rpcd login $USER_NAME"
else
	echo "updated rpcd login $USER_NAME"
fi
uci set "rpcd.$KEEP.password=$HASH"
uci -q delete "rpcd.$KEEP.read" || true
uci -q delete "rpcd.$KEEP.write" || true
uci add_list "rpcd.$KEEP.read=openwrt-ubus-mcp-read"
if [ "$ADMIN" = 1 ]; then
	uci add_list "rpcd.$KEEP.write=openwrt-ubus-mcp-write"
	uci add_list "rpcd.$KEEP.read=openwrt-ubus-mcp-admin"
	uci add_list "rpcd.$KEEP.write=openwrt-ubus-mcp-admin"
	echo "access: read, write and admin (audit and harden SSH and Wi-Fi)"
elif [ "$WRITE" = 1 ]; then
	uci add_list "rpcd.$KEEP.write=openwrt-ubus-mcp-write"
	echo "access: read and write (static leases, port forwards, firewall rules)"
else
	echo "access: read-only (run again with --write for the write tools)"
fi
uci commit rpcd
${OPENWRT_MCP_RPCD_INIT:-/etc/init.d/rpcd} restart
echo "rpcd restarted: LuCI sessions were logged out."
echo "check: uci show rpcd | grep -c \"username='$USER_NAME'\"   (should print 1)"
