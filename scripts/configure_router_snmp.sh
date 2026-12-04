#!/bin/bash
# Stores a router's SNMPv3 login for the router poller (tools/router_poll.py).
# Run it in a terminal on the machine that will read the router: it asks for
# the user name and password set on the router, and stores them in
# /etc/netmon-router/snmp.conf, readable only by netmon (the poller's user).
#
#   scripts/configure_router_snmp.sh [ROUTER]
#
# ROUTER defaults to this machine's default gateway. Some routers take a
# user name and one password and don't say which authentication and privacy
# protocols they use (some take only MD5, without privacy), so this tries
# the usual pairs, strongest first, with the password for both, and keeps
# the first the router answers. net-snmp's tools read the file through
# SNMPCONFPATH, so no secret is on a command line.
set -eu
cd "$(dirname "$0")/.."

router=${1:-$(ip route show default | awk '{ print $3; exit }')}
if [ -z "$router" ]; then
  echo "no default gateway; give ROUTER" >&2
  exit 2
fi
read -rp "SNMPv3 user name [netmon]: " user
user=${user:-netmon}
IFS= read -rsp "SNMPv3 password: " pass
echo
# snmp.conf takes a value up to the end of its line, unquoted.
for value in "$user" "$pass"; do
  case $value in
    "" | *[[:space:]\\\"\'#]*)
      echo "the user name and password can't be empty or hold spaces," \
        "quotes, backslashes or #" >&2
      exit 2
      ;;
  esac
done
if [ ${#pass} -lt 8 ]; then
  echo "SNMPv3 passwords have at least 8 characters" >&2
  exit 2
fi

if ! command -v snmpget >/dev/null; then
  sudo apt-get install -y -qq --no-install-recommends snmp >/dev/null
fi
scripts/add_netmon_user.sh >/dev/null
dir=/etc/netmon-router
sudo install -d -o netmon -g root -m 700 $dir
try=$(sudo -u netmon mktemp -d $dir/.try.XXXXXX)
trap 'sudo rm -rf "$try"' EXIT

# conf LEVEL AUTH [PRIV]: printf and the pipe are the shell's, so the
# password reaches the file without going on a command line.
conf() {
  {
    printf 'defVersion 3\ndefSecurityLevel %s\ndefSecurityName %s\n' "$1" "$user"
    printf 'defAuthType %s\ndefAuthPassphrase %s\n' "$2" "$pass"
    if [ -n "${3:-}" ]; then
      printf 'defPrivType %s\ndefPrivPassphrase %s\n' "$3" "$pass"
    fi
    # Nothing to remember between runs, and the poller's sandbox is read-only.
    printf 'noPersistentLoad yes\nnoPersistentSave yes\n'
  } | sudo -u netmon sh -c 'umask 077 && cat >"$1"' sh "$try/snmp.conf"
}
# sysName.0, as the poller reads: numeric, with no MIBs, and from the file
# being tried alone, so the system's snmp.conf can't change the pair.
answers() {
  (cd / && sudo -u netmon env SNMPCONFPATH="$try" \
    snmpget -m '' -t 2 -r 0 -On -Oqv "$router" .1.3.6.1.2.1.1.5.0 2>/dev/null)
}

found=
for pair in SHA-512/AES-256 SHA-256/AES-256 SHA/AES SHA/DES MD5/AES MD5/DES \
  SHA-512/ SHA-256/ SHA/ MD5/; do
  auth=${pair%/*}
  priv=${pair#*/}
  if [ -n "$priv" ]; then
    conf authPriv "$auth" "$priv"
    label="authentication $auth, privacy $priv"
  else
    conf authNoPriv "$auth"
    label="authentication $auth, no privacy"
  fi
  if name=$(answers); then
    found=$label
    break
  fi
  echo "no answer with $label"
done
unset pass
if [ -z "$found" ]; then
  echo "the router answered none: check that SNMPv3 is on there, with this user" \
    "name and password, and that it lets this machine in" >&2
  exit 1
fi
sudo -u netmon mv "$try/snmp.conf" $dir/snmp.conf
echo "OK: $router ($name) answers with $found; saved $dir/snmp.conf"
