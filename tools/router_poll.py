"""Records a router's per-port traffic counters, read over SNMP, as raw
hourly JSON-lines files beside netmon's.

  python3 tools/router_poll.py --router ADDRESS [--ports eth1=pi-a,...]

Every --interval seconds, on multiples of it, it reads IF-MIB's 64-bit
counters (ifXTable) of the router's interfaces whose names match
--interfaces, up or down: a port's counts hold while its link is down, as
when the machine on it restarts. It writes what each moved since the last read to
OUT/YYYY-MM-DD/HH.router.jsonl (UTC), a line per interface that moved
anything, as netmon writes its interfaces'. The counts are the router's: rx
is what the router received on the port, which is what the device on it
sent. --ports names the device on each port, which its rows carry as device
(null for ports it doesn't name), so a host's traffic can be checked against
its port, and traffic from devices without netmon seen.

Packets are unicast, multicast and broadcast together. An interface's first
read only sets where it counts from, and one with a counter below its last
value started again, as when the router restarts, so it counts from zero.
The interfaces are looked up again every few minutes, so one added later
appears, and at once if an index names another interface; rows go by name,
so no read is lost. A row after missed reads holds their bytes too, with
interval_s saying how long it covers. When a counter goes back and the
router says it has been up for less than that, it restarted since the last
read: every port counts from zero, over no longer than it has been up.

SNMP goes through net-snmp's snmpwalk and snmpget, which take the version,
user and passwords from snmp.conf in $SNMPCONFPATH
(scripts/configure_router_snmp.sh), so no secret is on a command line. The
settings there can change how they print what they read too, so the path
should hold only that file, not the system's /etc/snmp.
"""

import ctypes
import dataclasses
import datetime as dt
import json
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

import click

SYS_NAME = "1.3.6.1.2.1.1.5.0"
# hrSystemUptime, the router's, and sysUpTime, its agent's: hundredths of a
# second.
UPTIMES = ("1.3.6.1.2.1.25.1.1.0", "1.3.6.1.2.1.1.3.0")
IFX = "1.3.6.1.2.1.31.1.1.1"  # ifXTable's columns: .1 is ifName
# Octets, then unicast, multicast and broadcast packets, in and out.
IN, OUT = (6, 7, 8, 9), (10, 11, 12, 13)
CHUNK = 4  # interfaces per GET: 36 values, about 1.5 kB of reply
REDISCOVER_S = 300
TIME_ERROR = 5  # adjtimex(): the clock isn't synchronized
SUFFIX = ".router.jsonl"


class SnmpError(Exception):
    """snmpget or snmpwalk failed, as when the router doesn't answer."""


class Renumbered(SnmpError):
    """An interface index now names another interface."""


@dataclasses.dataclass(frozen=True)
class Counters:
    rx_bytes: int
    rx_packets: int
    tx_bytes: int
    tx_packets: int


ZERO = Counters(0, 0, 0, 0)


def parse(text):
    """snmpget/snmpwalk -On -Oq -Ox output -> {oid: value}, OIDs without the
    leading dot. -Ox gives every string in hex, quoted, 16 bytes a line, so
    no name breaks a line: they come back as text, UTF-8 or not."""
    values, oid = {}, None
    for line in text.splitlines():
        if line.startswith("."):
            oid, _, values[oid] = line.partition(" ")
        elif oid is not None:  # a long string's next line
            values[oid] += line
    return {oid.removeprefix("."): decode(v.strip()) for oid, v in values.items()}


def decode(value):
    """A hex string's text; anything else, as it is."""
    if len(value) >= 2 and value[0] == value[-1] == '"':
        try:
            return bytes.fromhex(value[1:-1]).decode("utf-8", "replace")
        except ValueError:
            return value[1:-1]
    return value


def snmp(command, router, oids):
    """Runs snmpget or snmpwalk on router; returns parse()'s {oid: value}."""
    # -m "": no MIBs, which numeric OIDs don't need. -Oe: enumerations as
    # numbers. -Ox: strings in hex, which parse() decodes. -Ot: time ticks as
    # numbers.
    args = [command, "-m", "", "-On", "-Oq", "-Oe", "-Ox", "-Ot", "-t", "2", "-r", "1"]
    args += [router, *oids]
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired as e:
        raise SnmpError(f"{command} took over {e.timeout} s") from e
    if out.returncode:
        raise SnmpError(out.stderr.strip() or f"{command} exited {out.returncode}")
    return parse(out.stdout)


def index_of(oid, column):
    """The interface index of oid in column, or None."""
    prefix, _, index = oid.rpartition(".")
    return int(index) if prefix == column and index.isdigit() else None


def number(value):
    """A counter's value, or None for anything else (No Such Instance)."""
    return int(value) if value.isdigit() else None


def discover(router, pattern, run=snmp):
    """The router's name and its interfaces to read, {index: name}: those
    whose names match pattern."""
    ports = {}
    for oid, name in run("snmpwalk", router, [f"{IFX}.1"]).items():
        if (index := index_of(oid, f"{IFX}.1")) is not None and pattern.search(name):
            ports[index] = name
    return run("snmpget", router, [SYS_NAME]).get(SYS_NAME) or router, ports


def read(router, ports, run=snmp):
    """{name: Counters} of ports, {index: name}, CHUNK interfaces a GET.
    Leaves out an interface whose octets the router didn't give. Raises
    Renumbered if an index names another interface than it did."""
    counters = {}
    items = sorted(ports.items())
    for i in range(0, len(items), CHUNK):
        chunk = items[i : i + CHUNK]
        columns = (1, *IN, *OUT)
        oids = [f"{IFX}.{c}.{index}" for index, _ in chunk for c in columns]
        values = run("snmpget", router, oids)
        for index, name in chunk:
            got = values.get(f"{IFX}.1.{index}")
            if got != name:
                raise Renumbered(f"interface {index} is {got!r} now, not {name!r}")
            # A missing packet count (No Such Instance) is none.
            count = {
                c: number(values.get(f"{IFX}.{c}.{index}", "")) for c in (*IN, *OUT)
            }
            if count[IN[0]] is None or count[OUT[0]] is None:
                continue
            counters[name] = Counters(
                count[IN[0]],
                sum(count[c] or 0 for c in IN[1:]),
                count[OUT[0]],
                sum(count[c] or 0 for c in OUT[1:]),
            )
    return counters


def uptimes(router, run=snmp):
    """Seconds since the router started and since its agent did, each None
    if it doesn't say, or doesn't answer."""
    try:
        values = run("snmpget", router, list(UPTIMES))
    except SnmpError:
        values = {}
    ticks = (number(values.get(oid, "")) for oid in UPTIMES)
    return tuple(None if t is None else t / 100 for t in ticks)


def restarted(cur, prev):
    """The interfaces with a counter below its last value: the router, or
    the interface, started again."""
    return {
        name
        for name, now in cur.items()
        if (before := prev.get(name)) is not None
        and any(
            n < b
            for n, b in zip(
                dataclasses.astuple(now), dataclasses.astuple(before), strict=True
            )
        )
    }


def deltas(cur, prev):
    """What each interface moved since prev, {name: Counters}, leaving out
    those prev lacks (a first read) and those that moved nothing. A counter
    below its last value restarted from zero."""
    moved = {}
    for name, now in cur.items():
        if (before := prev.get(name)) is None:
            continue
        diff = Counters(
            *(
                n if n < b else n - b
                for n, b in zip(
                    dataclasses.astuple(now), dataclasses.astuple(before), strict=True
                )
            )
        )
        if any(dataclasses.astuple(diff)):
            moved[name] = diff
    return moved


def raw_path(out, ts):
    """OUT/YYYY-MM-DD/HH.router.jsonl for a row at ts (UTC)."""
    t = dt.datetime.fromtimestamp(ts, dt.UTC)
    return Path(out) / f"{t:%Y-%m-%d}" / f"{t:%H}{SUFFIX}"


def row_json(ts, host, interval_s, router, port, device, counters):
    row = {"ts": ts, "host": host, "interval_s": interval_s, "router": router}
    row |= {"port": port, "device": device} | dataclasses.asdict(counters)
    return json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"


def parse_ports(text):
    """'eth1=pi-a,eth2=pi-b' -> {'eth1': 'pi-a', 'eth2': 'pi-b'}."""
    ports = {}
    for item in filter(None, (part.strip() for part in text.split(","))):
        port, sep, device = (s.strip() for s in item.partition("="))
        if not sep or not port or not device:
            raise ValueError(f"{item!r} isn't PORT=DEVICE")
        if port in ports:
            raise ValueError(f"{port} named twice")
        ports[port] = device
    return ports


def log(message):
    print(message, file=sys.stderr, flush=True)


class Poller:
    """Reads the router and writes what moved; run, now and monotonic are
    for tests."""

    def __init__(
        self,
        router,
        pattern,
        devices,
        host,
        out,
        run=snmp,
        now=time.time,
        monotonic=time.monotonic,
    ):
        self.router, self.pattern, self.devices = router, pattern, devices
        self.host, self.out, self.run = host, Path(out), run
        self.now, self.monotonic = now, monotonic
        self.name, self.ports, self.found = None, {}, None
        self.prev, self.last = {}, None  # the last read, and when
        self.uncounted = set()  # interfaces without octet counts, told once
        self.unmatched = set()  # --ports no interface has, told once

    def look_up(self, t):
        name, ports = discover(self.router, self.pattern, self.run)
        if (name, ports) != (self.name, self.ports):
            listed = ", ".join(
                f"{p} ({self.devices[p]})" if p in self.devices else p
                for p in sorted(ports.values())
            )
            log(f"reading {name} at {self.router}: {listed or 'no interfaces'}")
        unmatched = self.devices.keys() - set(ports.values())
        if unmatched and unmatched != self.unmatched:
            log(f"{name} has no interface {', '.join(sorted(unmatched))} to read")
        self.name, self.ports, self.found = name, ports, t
        self.unmatched = unmatched

    def poll(self):
        """Reads once; returns the rows written. Raises SnmpError, keeping
        the last read, so the next one counts from it."""
        t = self.monotonic()
        if self.found is None or t - self.found >= REDISCOVER_S:
            self.look_up(t)
        try:
            cur = read(self.router, self.ports, self.run)
        except Renumbered as e:
            # The last read is by name, so it still holds: look up and read.
            log(f"{e}; looking the interfaces up again")
            self.found = None
            self.look_up(t)
            cur = read(self.router, self.ports, self.run)
        uncounted = set(self.ports.values()) - cur.keys()
        if uncounted - self.uncounted:
            names = ", ".join(sorted(uncounted - self.uncounted))
            log(f"{self.name} gives no 64-bit octet counts for {names}")
        self.uncounted = uncounted
        ts = int(self.now())
        interval = max(1, round(t - self.last)) if self.last is not None else 0
        prev, capped = self.prev, {}
        if again := restarted(cur, prev):
            # Counts since it started, which may be well after the last read.
            router_up, agent_up = uptimes(self.router, self.run)
            if router_up is not None and router_up < interval:
                # The router restarted since the last read: every port, even
                # one whose counts have passed their old ones.
                again, interval = set(prev), max(1, round(router_up))
            elif router_up is None and agent_up is not None:
                # Maybe the agent alone restarted: only those that went back.
                capped = dict.fromkeys(again, max(1, min(interval, round(agent_up))))
            prev = prev | dict.fromkeys(again, ZERO)
        moved = deltas(cur, prev)
        intervals = {port: capped.get(port, interval) for port in moved}
        self.prev, self.last = cur, t
        if not moved:
            return 0
        lines = [
            row_json(
                ts,
                self.host,
                intervals[port],
                self.name,
                port,
                self.devices.get(port),
                c,
            )
            for port, c in sorted(moved.items())
        ]
        path = raw_path(self.out, ts)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a") as f:
            f.write("".join(lines))  # whole lines at once
        return len(lines)


def clock_synced():
    """Whether NTP has set the clock, as adjtimex() tells; True if it can't
    tell."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        timex = ctypes.create_string_buffer(512)  # a struct timex; modes 0 reads
        return libc.adjtimex(timex) != TIME_ERROR
    except (OSError, AttributeError):
        return True


def wait_for_clock(limit, synced=clock_synced, sleep=time.sleep):
    """Waits up to limit seconds for NTP to set the clock: a Pi has no clock
    battery, so it boots with the last shutdown's time. Returns whether it
    did."""
    waited = 0
    while not synced():
        if waited >= limit:
            log(f"the clock isn't synchronized after {limit} s; reading anyway")
            return False
        if waited == 0:
            log("waiting for NTP to set the clock")
        sleep(5)
        waited += 5
    return True


@click.command(help=__doc__.split("\n\n")[0])
@click.option(
    "--router",
    required=True,
    help="the router's address, as net-snmp takes it: 192.0.2.1, udp:HOST:PORT",
)
@click.option(
    "--out",
    default="/var/lib/netmon-router/raw",
    show_default=True,
    type=click.Path(file_okay=False, path_type=Path),
    help="where the hourly files go",
)
@click.option("--ports", default="", help="the device on each port: eth1=pi-a,eth2=nas")
@click.option(
    "--interfaces",
    default=r"^(eth|wlan)\d+$",
    show_default=True,
    help="a regular expression for the interface names to read",
)
@click.option("--interval", default=10, show_default=True, type=click.IntRange(1, 3600))
@click.option(
    "--host",
    default=socket.gethostname(),
    show_default="this machine's name",
    help="the host the rows name, as netmon's do",
)
@click.option(
    "--polls",
    default=0,
    type=click.IntRange(0),
    help="stop after this many reads (default: never)",
)
@click.option(
    "--wait-clock",
    default=300,
    show_default=True,
    type=click.IntRange(0),
    help="seconds to wait for NTP to set the clock",
)
def main(router, out, ports, interfaces, interval, host, polls, wait_clock):
    try:
        devices = parse_ports(ports)
    except ValueError as e:
        raise click.BadParameter(str(e), param_hint="--ports") from e
    try:
        pattern = re.compile(interfaces)
    except re.error as e:
        raise click.BadParameter(str(e), param_hint="--interfaces") from e
    poller = Poller(router, pattern, devices, host, out, run=snmp)
    wait_for_clock(wait_clock)
    done, failing = 0, None
    while not polls or done < polls:
        time.sleep(interval - time.time() % interval)
        try:
            poller.poll()
            if failing:
                log(f"reading {router} works again")
            failing = None
        except SnmpError as e:
            if str(e) != failing:  # once, not every read
                log(f"reading {router} failed: {e}")
            failing = str(e)
        done += 1


if __name__ == "__main__":
    main()
