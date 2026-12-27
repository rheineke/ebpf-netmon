#!/bin/bash
# Installs the hourly raw-to-Iceberg converter on a machine already running
# the netmon service (scripts/install_service.sh).
#
#   scripts/install_converter.sh WAREHOUSE [RAW [CATALOG]]
#
# WAREHOUSE is where the Iceberg table goes, e.g. an NFS mount on a NAS.
# RAW holds the raw files, by default this machine's /var/lib/netmon/raw; to
# load several hosts, point it at the folder scripts/install_sync.sh copies
# them to. CATALOG is a SQLAlchemy URI for the catalog (see
# scripts/install_postgres.sh), and '' is a SQLite file in WAREHOUSE. Left
# out, RAW and CATALOG stay as installed. Run one converter per warehouse.
# Re-run to upgrade or move it.
set -eu

if [ $# -lt 1 ] || [ $# -gt 3 ]; then
  sed -n '2,13s/^# \{0,1\}//p' "$0" >&2
  exit 2
fi
installed() { sed -n "s/^$1=//p" /etc/default/netmon-iceberg 2>/dev/null || true; }
# Absolute, as the units run from /. WAREHOUSE's symlinks aren't resolved:
# add_netmon_user.sh refuses one, which someone on the share could plant.
warehouse=$(realpath -m -s -- "$1")
if [ $# -ge 2 ] && [ -n "$2" ]; then
  raw=$(realpath -m "$2")
else
  raw=$(installed RAW)
  raw=${raw:-/var/lib/netmon/raw}
fi
# RequiresMountsFor= below splits on spaces and expands %.
case "$warehouse$raw" in
  *[[:space:]%]*)
    echo "WAREHOUSE and RAW can't contain spaces or %" >&2
    exit 2
    ;;
esac
if [ $# -eq 3 ]; then
  catalog=$3
else
  catalog=$(installed CATALOG)
fi
echo "== RAW=$raw CATALOG=${catalog:-(SQLite in WAREHOUSE)}"

# The converter runs as netmon, which must own WAREHOUSE (README.md). Pause
# loads and maintenance, even across a reboot, and let a run in progress
# finish, so nothing writes there as root during the handover; the timers
# start again below.
units="netmon-iceberg netmon-iceberg-maintain"
for unit in $units; do
  sudo systemctl disable --now "$unit.timer" 2>/dev/null || true
done
for unit in $units; do
  while systemctl show -p ActiveState --value "$unit.service" \
    | grep -qxE 'activating|deactivating'; do
    echo "waiting for $unit.service to finish"
    sleep 10
  done
done
"$(dirname "$0")/add_netmon_user.sh" "$warehouse"
if ! sudo -u netmon test -r "$raw" -a -x "$raw"; then
  echo "netmon (uid $(id -u netmon)) can't read $raw" >&2
  exit 1
fi
# Earlier versions ran as root, with the lock in /run and the run marker in
# /var/lib/netmon.
sudo rm -f /run/netmon-iceberg.lock
old_marker=/var/lib/netmon/iceberg-run.json
if sudo test -f $old_marker; then
  sudo install -d -o netmon -g users /var/lib/netmon-iceberg
  sudo install -o netmon -g users -m 644 $old_marker /var/lib/netmon-iceberg/
  sudo rm $old_marker
fi
cd "$(dirname "$0")/.."

uv_version=0.13.5
if ! /usr/local/bin/uv --version 2>/dev/null | grep -q "^uv $uv_version"; then
  echo "== Installing uv $uv_version to /usr/local/bin"
  tarball=uv-$(uname -m)-unknown-linux-gnu.tar.gz
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  base=https://github.com/astral-sh/uv/releases/download/$uv_version
  curl -fsSL -o "$tmp/$tarball" "$base/$tarball"
  # Pinned here, not fetched from the same release as the tarball.
  case $tarball in
    uv-aarch64-*) sha256=4bb69cf95ed13f23713bb7bc09f241896ea0c75b7c557e615a20604b82f9c403 ;;
    uv-x86_64-*) sha256=f68d291c75783122dad58ab77def0e13f3233f358731db5d6d7e8715603b928f ;;
    *)
      echo "no pinned uv for $tarball" >&2
      exit 1
      ;;
  esac
  echo "$sha256  $tmp/$tarball" | sha256sum -c --quiet
  tar -xzf "$tmp/$tarball" -C "$tmp"
  sudo install -m 755 "$tmp/${tarball%.tar.gz}/uv" /usr/local/bin/uv
fi

python=$(cat .python-version)
echo "== Installing Python $python in /opt/netmon/python"
# Debian trixie's is 3.13. apt doesn't patch this one: a re-run installs the
# newest patch release that uv_version knows. Compiled now, here and below, as
# netmon can't write the bytecode later.
sudo UV_PYTHON_INSTALL_DIR=/opt/netmon/python /usr/local/bin/uv python install \
  --upgrade --no-bin --compile-bytecode "$python"

echo "== Installing Python packages from uv.lock in /opt/netmon/venv"
sudo UV_PYTHON_INSTALL_DIR=/opt/netmon/python \
  UV_PROJECT_ENVIRONMENT=/opt/netmon/venv \
  /usr/local/bin/uv sync --locked --no-dev --no-install-project \
  --compile-bytecode --managed-python --python "$python"
sudo install -m 644 tools/to_iceberg.py /opt/netmon/to_iceberg.py

echo "== Installing the hourly and daily (maintenance) timers"
printf 'WAREHOUSE=%s\nRAW=%s\nCATALOG=%s\n' "$warehouse" "$raw" "$catalog" \
  | sudo tee /etc/default/netmon-iceberg >/dev/null
for unit in netmon-iceberg netmon-iceberg-maintain; do
  sudo install -m 644 "systemd/$unit.service" "systemd/$unit.timer" \
    /etc/systemd/system/
  # If WAREHOUSE or RAW is on a mount (a NAS), skip runs while it is
  # unmounted rather than write a second warehouse under the mount point.
  sudo mkdir -p "/etc/systemd/system/$unit.service.d"
  printf '[Unit]\nRequiresMountsFor=%s %s\n' "$warehouse" "$raw" \
    | sudo tee "/etc/systemd/system/$unit.service.d/warehouse.conf" >/dev/null
done
sudo systemctl daemon-reload
sudo systemctl enable --now netmon-iceberg.timer netmon-iceberg-maintain.timer

echo "== First run"
# A run that skipped unreadable files fails the unit, though it loaded the
# rest and the install is complete; the journal says which files.
if ! sudo systemctl start netmon-iceberg.service 2>/dev/null; then
  sudo journalctl -u netmon-iceberg.service -n 20 --no-pager -o cat
  echo "the first run failed; see above" >&2
  exit 1
fi
sudo journalctl -u netmon-iceberg.service -n 3 --no-pager -o cat
