#!/bin/bash
# Sets up the router poller as on a Pi, with this machine's own snmpd as the
# router: scripts/configure_router_snmp.sh finds the protocols of an SNMPv3
# user with MD5 and no privacy, as some routers take, and
# scripts/install_router.sh runs the poller as netmon, which writes rows for
# this machine's interface. Needs systemd, sudo, and Debian's snmpd on
# 127.0.0.1; it adds a user to snmpd. CI runs it.
#
#   tests/router_install_test.sh
set -eu
cd "$(dirname "$0")/.."

fail() {
  echo "FAIL: $*" >&2
  exit 1
}
user=nmci
password=nmci-password-1
start=$(mktemp) # rows written after this are the poller's
# Settings of the admin's own in the system's snmp.conf, which mustn't
# change the poller's login, or how net-snmp prints what it reads.
sys_conf=/etc/snmp/snmp.conf
saved=$(mktemp)
if [ -f $sys_conf ]; then cp $sys_conf "$saved"; fi # readable by all
trap 'sudo tee $sys_conf <"$saved" >/dev/null; rm -f "$start" "$saved"' EXIT
printf '%s\n' 'defSecurityLevel noAuthNoPriv' 'defSecurityName nobody' \
  'printValueOnly yes' 'numericTimeticks no' | sudo tee -a $sys_conf >/dev/null
sudo systemctl stop snmpd
echo "createUser $user MD5 $password" | sudo tee -a /var/lib/snmp/snmpd.conf >/dev/null
echo "rouser $user auth" | sudo tee /etc/snmp/snmpd.conf.d/netmon-test.conf >/dev/null
sudo systemctl start snmpd
sleep 2

conf=/etc/netmon-router/snmp.conf
sudo rm -f $conf # a previous run's
if printf '%s\n' "$user" wrong-password-1 \
  | scripts/configure_router_snmp.sh 127.0.0.1 >/dev/null 2>&1; then
  fail "took a wrong password"
fi
sudo test ! -e $conf || fail "saved a login the router refused"
for bad in short 'has space' 'quo"te'; do
  if printf '%s\n' "$user" "$bad" | scripts/configure_router_snmp.sh 127.0.0.1 \
    >/dev/null 2>&1; then
    fail "took the password $bad"
  fi
done
echo "ok  : refuses a wrong or unusable password"
out=$(printf '%s\n' "$user" "$password" | scripts/configure_router_snmp.sh 127.0.0.1)
case $out in
  *"answers with authentication MD5, no privacy"*) ;;
  *) fail "didn't find MD5 without privacy: $out" ;;
esac
[ "$(sudo stat -c '%U %a' /etc/netmon-router $conf)" = "netmon 700
netmon 600" ] || fail "the login is readable by others than netmon"
[ -z "$(sudo find /etc/netmon-router -name '.try*')" ] || fail "left a trial login"
echo "ok  : found MD5 without privacy, and saved it for netmon only"

if scripts/install_router.sh 127.0.0.1 'eth0=a b' 2>/dev/null; then
  fail "took PORTS with a space"
fi
if scripts/install_router.sh '127.0.0.1;x' 2>/dev/null; then
  fail "took a ROUTER systemd would mangle"
fi
echo "ok  : refuses odd arguments"
# This machine's interfaces that the poller reads by default, and are up.
iface=$(ip -o link show up | awk -F': ' '{ print $2 }' | sed 's/@.*//' \
  | grep -E '^(eth|wlan)[0-9]+$' | head -1)
[ -n "$iface" ] || fail "no eth or wlan interface here to read"
scripts/install_router.sh 127.0.0.1 "$iface=this-host"
[ "$(systemctl show -p User --value netmon-router.service)" = netmon ] \
  || fail "the poller doesn't run as netmon"
# Reads every 10 s, the first only setting where it counts from.
files=
for _ in $(seq 30); do
  curl -fs https://github.com >/dev/null || true
  # No folder until the second read writes a row.
  files=$(sudo find /var/lib/netmon-router/raw -name '*.router.jsonl' \
    -newer "$start" 2>/dev/null || true)
  [ -n "$files" ] && break
  sleep 2
done
if [ -z "$files" ]; then
  sudo journalctl -u netmon-router.service --no-pager -o cat | tail -20
  fail "no rows after a minute"
fi
row=$(sudo head -1 "$(echo "$files" | head -1)")
for want in "\"host\":\"$(hostname)\"" "\"port\":\"$iface\"" '"device":"this-host"'; do
  case $row in
    *"$want"*) ;;
    *) fail "the row lacks $want: $row" ;;
  esac
done
[ -z "$(sudo find /var/lib/netmon-router ! -user netmon)" ] \
  || fail "files not owned by netmon"
echo "ok  : rows for $iface, as netmon: $row"
scripts/install_router.sh 127.0.0.1 >/dev/null
grep -qx "PORTS=$iface=this-host" /etc/default/netmon-router \
  || fail "a re-run without PORTS dropped them"
echo "ok  : a re-run keeps PORTS"
echo PASS
