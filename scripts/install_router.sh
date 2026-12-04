#!/bin/bash
# Installs the router poller (tools/router_poll.py), which records a
# router's per-port traffic counters over SNMP every 10 s, as user netmon,
# to /var/lib/netmon-router/raw. Run scripts/configure_router_snmp.sh first.
#
#   scripts/install_router.sh ROUTER [PORTS]
#
# PORTS names the device on each port, e.g. eth1=pi-a,eth2=pi-b,eth4=nas.
# A host named as netmon names it gets its traffic checked against its port
# on the dashboard. Left out, PORTS stays as installed. The sync
# (scripts/install_sync.sh) copies the files to shared storage, where the
# converter loads them. Re-run to upgrade, or to change either.
set -eu

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
  sed -n '2,12s/^# \{0,1\}//p' "$0" >&2
  exit 2
fi
router=$1
if [ $# -eq 2 ]; then
  ports=$2
else
  ports=$(sed -n 's/^PORTS=//p' /etc/default/netmon-router 2>/dev/null || true)
fi
# Both go unquoted into the unit's command line.
name='[A-Za-z0-9._-]+'
if ! [[ $router =~ ^[A-Za-z0-9._:-]+$ ]]; then
  echo "ROUTER must be an address or host name, e.g. 192.0.2.1" >&2
  exit 2
fi
if ! [[ $ports =~ ^($name=$name(,$name=$name)*)?$ ]]; then
  echo "PORTS must be PORT=DEVICE pairs, e.g. eth1=pi-a,eth2=nas" >&2
  exit 2
fi
if ! sudo test -s /etc/netmon-router/snmp.conf; then
  echo "no router login: run scripts/configure_router_snmp.sh first" >&2
  exit 1
fi
cd "$(dirname "$0")/.."

# The system's Python and click, which apt keeps patched.
sudo apt-get install -y -qq --no-install-recommends snmp python3-click >/dev/null
scripts/add_netmon_user.sh >/dev/null
echo "== Checking that the router answers netmon"
# As the poller reads it: the login alone, and no MIBs.
if ! (cd / && sudo -u netmon env SNMPCONFPATH=/etc/netmon-router \
  snmpget -m '' -t 3 -r 1 -On -Oqv "$router" .1.3.6.1.2.1.1.5.0); then
  echo "$router doesn't answer with /etc/netmon-router/snmp.conf" >&2
  exit 1
fi

sudo install -D -m 644 tools/router_poll.py /opt/netmon/router_poll.py
printf 'ROUTER=%s\nPORTS=%s\n' "$router" "$ports" \
  | sudo tee /etc/default/netmon-router >/dev/null
sudo install -m 644 systemd/netmon-router.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable netmon-router.service
sudo systemctl restart netmon-router.service
sleep 2
sudo journalctl -u netmon-router.service -n 3 --no-pager -o cat
if [ -f /etc/systemd/system/netmon-sync.service ] \
  && ! grep -q netmon-router /etc/systemd/system/netmon-sync.service; then
  echo "The sync doesn't copy the router's files yet: re-run scripts/install_sync.sh."
fi
echo "Rows go to /var/lib/netmon-router/raw/YYYY-MM-DD/HH.router.jsonl (UTC)."
