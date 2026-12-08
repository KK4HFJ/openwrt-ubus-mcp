#!/bin/sh
# Remove the openwrt-ubus-mcp rpcd login(s) and ACL from an OpenWrt router. Run it ON the router:
#
#   ssh root@192.168.1.1 sh /tmp/rpcd/uninstall.sh [--user NAME]
#
# The ACL file is removed only when no remaining login uses an openwrt-ubus-mcp group, so removing the admin
# login (--user mcp-admin, the admin override's off switch) leaves the everyday login working.
# Entries the server made (sections named mcp_* in dhcp and firewall) are left alone; it lists them so you can
# remove them in LuCI or with the server's own remove tools first. Restarting rpcd logs everyone out of LuCI.
set -eu

USER_NAME=mcp
while [ $# -gt 0 ]; do
	case "$1" in
		--user) [ $# -ge 2 ] || { echo "usage: $0 [--user NAME]" >&2; exit 2; }; USER_NAME=$2; shift ;;
		*) echo "usage: $0 [--user NAME]" >&2; exit 2 ;;
	esac
	shift
done
case "$USER_NAME" in ''|*[!A-Za-z0-9_-]*) echo "the user name may only use letters, digits, - and _" >&2; exit 2 ;; esac

SECTIONS=$(uci -q -X show rpcd | sed -n "s/^rpcd\.\([^.]*\)\.username='$USER_NAME'\$/\1/p" | sed '1!G;h;$!d')
n=0
for s in $SECTIONS; do uci delete "rpcd.$s"; n=$((n + 1)); done
[ $n -gt 0 ] && uci commit rpcd
echo "removed $n rpcd login(s) named $USER_NAME"
ACL=${OPENWRT_MCP_ACL_DIR:-/usr/share/rpcd/acl.d}/openwrt-ubus-mcp.json
SYSUPGRADE_CONF=${OPENWRT_MCP_SYSUPGRADE_CONF:-/etc/sysupgrade.conf}
if uci -q -X show rpcd | grep -qE "^rpcd\.[^.]+\.(read|write)=.*'openwrt-ubus-mcp-"; then
	echo "kept the ACL: another login still uses it"
	KEEP_ACL=1
else
	rm -f "$ACL" && echo "removed the ACL"
	KEEP_ACL=0
fi
if [ "$KEEP_ACL" = 0 ] && [ -f "$SYSUPGRADE_CONF" ] && grep -qxF "$ACL" "$SYSUPGRADE_CONF"; then
	# rewrite in place (cat >, not mv) so the file keeps its owner and mode
	grep -vxF "$ACL" "$SYSUPGRADE_CONF" > "$SYSUPGRADE_CONF.tmp" || true
	cat "$SYSUPGRADE_CONF.tmp" > "$SYSUPGRADE_CONF" && rm -f "$SYSUPGRADE_CONF.tmp"
	echo "removed the ACL from $SYSUPGRADE_CONF"
fi
${OPENWRT_MCP_RPCD_INIT:-/etc/init.d/rpcd} restart
echo "rpcd restarted: LuCI sessions were logged out."

LEFT=$(uci -q -X show dhcp; uci -q -X show firewall) || true
LEFT=$(echo "$LEFT" | sed -nE 's/^(dhcp|firewall)\.(mcp_[^.=]*)=.*/\1.\2/p')
if [ -n "$LEFT" ]; then
	echo "still on the router, made by the server (not removed):"
	echo "$LEFT" | sed 's/^/  /'
fi
