"""Tests tools/router_poll.py.

  uv run tests/router_poll_test.py                       # a made-up router
  sudo .venv/bin/python tests/router_poll_test.py snmpd  # and a real agent

The first drives the poller against a made-up snmpget and snmpwalk: which
interfaces it reads, reads in chunks, what moved, restarts, renumbering,
failures, and the files it writes, whose rows the converter must take for
netmon.router. The second needs root, net-snmp's snmpd and snmp, and
python3-click or uv's environment: it makes a dummy interface and an SNMPv3
user with MD5 and no privacy, as some routers take, sends known traffic out
of the interface, and checks the poller's rows against what the kernel
counted.
"""

import contextlib
import datetime as dt
import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import astuple
from pathlib import Path
from unittest import mock

from click.testing import CliRunner

TOOLS = Path(__file__).resolve().parent.parent / "tools"
sys.path.insert(0, str(TOOLS))
import router_poll  # noqa: E402

IFX = router_poll.IFX
NO_SUCH = "No Such Instance currently exists at this OID"
PATTERN = re.compile(r"^(eth|wlan)\d+$")
# hrSystemUptime, the router's, and sysUpTime, its agent's.
HR_UPTIME, SYS_UPTIME = "1.3.6.1.2.1.25.1.1.0", "1.3.6.1.2.1.1.3.0"
T0 = dt.datetime(2026, 12, 3, 10, 59, 40, tzinfo=dt.UTC).timestamp()


def check(name, got, want):
    if got != want:
        sys.exit(f"FAIL: {name}: got {got!r}, want {want!r}")
    print(f"ok  : {name}")


class Router:
    """A made-up agent: interfaces {index: [name, up, counts]}, counts by
    ifXTable column (6-13), as snmpget and snmpwalk would give them through
    parse(). An interface that is down keeps its counts."""

    def __init__(self, interfaces, name="router-a"):
        self.interfaces, self.name = interfaces, name
        self.calls, self.fail = [], None
        self.uptimes = {}  # UPTIMES' OIDs it answers: hundredths of a second
        self.silent = set()  # OIDs a GET of which gets no answer

    def values(self):
        values = {router_poll.SYS_NAME: self.name}
        values |= {oid: str(ticks) for oid, ticks in self.uptimes.items()}
        for index, (name, _up, counts) in self.interfaces.items():
            values[f"{IFX}.1.{index}"] = name
            for column, n in counts.items():
                values[f"{IFX}.{column}.{index}"] = str(n)
        return values

    def __call__(self, command, router, oids):
        self.calls.append((command, router, list(oids)))
        if self.fail:
            raise router_poll.SnmpError(self.fail)
        if self.silent & set(oids):
            raise router_poll.SnmpError(f"Timeout: No Response from {router}.")
        values = self.values()
        if command == "snmpwalk":
            (root,) = oids
            return {o: v for o, v in values.items() if o.startswith(root + ".")}
        return {o: values.get(o, NO_SUCH) for o in oids}


def counts(rx=0, rx_packets=(0, 0, 0), tx=0, tx_packets=(0, 0, 0)):
    """ifXTable columns: octets and the three packet counts, in then out."""
    return dict(zip(router_poll.IN, (rx, *rx_packets), strict=True)) | dict(
        zip(router_poll.OUT, (tx, *tx_packets), strict=True)
    )


def check_parse():
    # snmpget -On -Oq -Ox: strings in hex, 16 bytes a line.
    text = (
        f'.{IFX}.1.4 "65 74 68 30 "\n'
        f".{IFX}.6.4 123456789012\n"
        f".{IFX}.8.4 {NO_SUCH}\n"
        f'.{router_poll.SYS_NAME} "43 61 66 C3 A9 20 22 72 6F 75 74 65 72 22 20 C3 \n'
        "BC 20 77 69 74 68 20 61 20 6C 6F 6E 67 20 6E 61 \n"
        '6D 65 FF "\n'
        f'.{IFX}.1.5 ""\n'
    )
    check(
        "parse: no leading dots, strings from hex, over lines, UTF-8 or not",
        router_poll.parse(text),
        {
            f"{IFX}.1.4": "eth0",
            f"{IFX}.6.4": "123456789012",
            f"{IFX}.8.4": NO_SUCH,
            router_poll.SYS_NAME: 'Café "router" ü with a long name\ufffd',
            f"{IFX}.1.5": "",
        },
    )
    check("index_of", router_poll.index_of(f"{IFX}.1.17", f"{IFX}.1"), 17)
    check(
        "index_of another column", router_poll.index_of(f"{IFX}.10.1", f"{IFX}.1"), None
    )
    check(
        "parse_ports",
        router_poll.parse_ports(" eth1=pi-a, eth2 = nas ,"),
        {"eth1": "pi-a", "eth2": "nas"},
    )
    check("parse_ports, none", router_poll.parse_ports(""), {})
    for bad in ("eth1", "eth1=", "=pi", "eth1=a,eth1=b"):
        try:
            router_poll.parse_ports(bad)
            sys.exit(f"FAIL: parse_ports took {bad!r}")
        except ValueError:
            pass
    print("ok  : parse_ports refuses odd pairs")


def check_discover_and_read():
    router = Router(
        {
            2: ["eth0", True, counts(1000, (10, 1, 0), 2000, (20, 0, 2))],
            3: ["eth1", True, counts(5, (1, 0, 0), 7, (1, 0, 0))],
            6: ["eth3", False, counts()],  # unplugged
            10: ["br0", True, counts(9, (9, 0, 0), 9, (9, 0, 0))],  # a bridge
            12: ["wlan000", True, counts(3, (1, 0, 0), 4, (1, 0, 0))],
        },
        name="",
    )
    name, ports = router_poll.discover("10.0.0.1", PATTERN, router)
    check(
        "discover: interfaces that match, up or down",
        ports,
        {2: "eth0", 3: "eth1", 6: "eth3", 12: "wlan000"},
    )
    check("discover: the address when the router has no name", name, "10.0.0.1")
    router.calls.clear()
    got = router_poll.read("10.0.0.1", ports, router)
    check(
        "read: octets, and packets of the three kinds together",
        got["eth0"],
        router_poll.Counters(1000, 11, 2000, 22),
    )
    check("read: one GET for four", [c[0] for c in router.calls], ["snmpget"])

    many = {i: [f"eth{i}", True, counts(i, (1, 0, 0), i, (1, 0, 0))] for i in range(9)}
    router = Router(many)
    _, ports = router_poll.discover("r", PATTERN, router)
    router.calls.clear()
    got = router_poll.read("r", ports, router)
    check("read: nine interfaces", len(got), 9)
    sizes = [len(oids) for _, _, oids in router.calls]
    check("read: four interfaces a GET", sizes, [36, 36, 9])

    # A router without the packet counters of a kind, or the octets.
    router.interfaces[0][2].pop(8)  # in multicast
    router.interfaces[1][2].pop(10)  # out octets
    got = router_poll.read("r", ports, router)
    check("read: a missing packet count is none", got["eth0"].rx_packets, 1)
    check("read: no octets, no reading", "eth1" in got, False)

    router.interfaces[2][0] = "eth9"
    try:
        router_poll.read("r", ports, router)
        sys.exit("FAIL: read missed an index that names another interface")
    except router_poll.Renumbered as e:
        print(f"ok  : read: renumbered ({e})")


def check_uptimes():
    router = Router({})
    router.uptimes = {HR_UPTIME: 1234, SYS_UPTIME: 99}
    check(
        "uptimes: the router's, its agent's",
        router_poll.uptimes("r", router),
        (12.34, 0.99),
    )
    router.uptimes = {SYS_UPTIME: 99}
    check("uptimes: one not said", router_poll.uptimes("r", router), (None, 0.99))
    router.silent = {HR_UPTIME}
    check("uptimes: no answer", router_poll.uptimes("r", router), (None, None))
    c = router_poll.Counters
    prev = {"eth0": c(9, 9, 9, 9), "eth1": c(5, 5, 5, 5)}
    cur = {"eth0": c(10, 10, 10, 10), "eth1": c(6, 4, 6, 6), "eth2": c(0, 0, 0, 0)}
    check(
        "restarted: a counter below its last",
        router_poll.restarted(cur, prev),
        {"eth1"},
    )


def check_unmatched():
    router = Router({2: ["br0", True, counts()]}, name="")  # named by its address
    p = poller(router, "/nonexistent", Clock(), {})
    with contextlib.redirect_stderr(io.StringIO()) as err:
        p.poll()
    check(
        "no interfaces to read: said", err.getvalue(), "reading r at r: no interfaces\n"
    )

    router = Router({2: ["eth0", True, counts()], 3: ["eth1", True, counts()]})
    p = poller(router, "/nonexistent", Clock(), {"eth1": "a", "eht2": "b", "x": "c"})
    with contextlib.redirect_stderr(io.StringIO()) as err:
        p.poll()
        p.look_up(0)
    check(
        "--ports no interface has: said once",
        err.getvalue().count("has no interface eht2, x to read"),
        1,
    )


def check_deltas():
    c = router_poll.Counters
    prev = {"eth0": c(100, 10, 200, 20), "eth1": c(5, 1, 5, 1), "eth2": c(9, 9, 9, 9)}
    cur = {
        "eth0": c(150, 12, 260, 23),
        "eth1": c(5, 1, 5, 1),  # moved nothing
        "eth2": c(4, 2, 30, 12),  # the router restarted: rx from zero
        "eth3": c(7, 7, 7, 7),  # first read
    }
    check(
        "deltas",
        router_poll.deltas(cur, prev),
        {"eth0": c(50, 2, 60, 3), "eth2": c(4, 2, 21, 3)},
    )


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def now(self):
        return self.t

    def monotonic(self):
        return self.t + 1000.0


def poller(router, out, clock, devices=None):
    return router_poll.Poller(
        "r",
        PATTERN,
        devices if devices is not None else {"eth1": "pi-a"},
        "pi-b",
        out,
        run=router,
        now=clock.now,
        monotonic=clock.monotonic,
    )


def rows_of(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def check_poller():
    import to_iceberg  # with the converter's dependencies (uv)

    with (
        tempfile.TemporaryDirectory() as tmp,
        contextlib.redirect_stderr(io.StringIO()),
    ):
        out = Path(tmp)
        router = Router(
            {
                2: ["eth0", True, counts(1000, (10, 0, 0), 2000, (20, 0, 0))],
                3: ["eth1", True, counts(10, (1, 0, 0), 20, (2, 0, 0))],
            }
        )
        clock = Clock()
        p = poller(router, out, clock)
        check("first read: nothing to write", p.poll(), 0)
        check("and no file", list(out.rglob("*")), [])
        clock.t += 10
        router.interfaces[3][2] = counts(1510, (5, 1, 0), 30, (3, 0, 0))
        check("second read: the interface that moved", p.poll(), 1)
        path = out / "2026-12-03" / "10.router.jsonl"
        check(
            "its row",
            rows_of(path),
            [
                {
                    "ts": int(T0) + 10,
                    "host": "pi-b",
                    "interval_s": 10,
                    "router": "router-a",
                    "port": "eth1",
                    "device": "pi-a",
                    "rx_bytes": 1500,
                    "rx_packets": 5,
                    "tx_bytes": 10,
                    "tx_packets": 1,
                }
            ],
        )

        # The next hour's file, and a port without a name.
        clock.t += 10
        router.interfaces[2][2] = counts(1100, (11, 0, 0), 2000, (20, 0, 0))
        check("a read in the next hour", p.poll(), 1)
        nxt = out / "2026-12-03" / "11.router.jsonl"
        check("goes to its file, with device null", rows_of(nxt)[0]["device"], None)

        # The converter takes the rows as netmon.router's, and only it.
        kind = to_iceberg.ROUTER
        start = dt.datetime(2026, 12, 3, 10, tzinfo=dt.UTC)
        check("the converter's hour", to_iceberg.hour_of(path, kind.suffix), start)
        check(
            "not a process or interface file",
            [
                to_iceberg.hour_of(path, k.suffix)
                for k in to_iceberg.KINDS
                if k is not kind
            ],
            [None, None],
        )
        loaded = to_iceberg.read_rows(nxt, kind) + to_iceberg.read_rows(path, kind)
        check("the converter reads every row", len(loaded), 2)

        # A failed read keeps the last, so the next counts the whole gap.
        clock.t += 10
        router.fail = "Timeout: No Response from r."
        try:
            p.poll()
            sys.exit("FAIL: a failed read raised nothing")
        except router_poll.SnmpError:
            pass
        router.fail = None
        clock.t += 10
        router.interfaces[2][2] = counts(1300, (13, 0, 0), 2000, (20, 0, 0))
        p.poll()
        row = rows_of(nxt)[-1]
        check(
            "after a failure: the gap's bytes",
            (row["rx_bytes"], row["interval_s"]),
            (200, 20),
        )

        # The router restarts, unread for a minute: every port counts from
        # zero, over no longer than it has been up, eth1 too, though quiet
        # before, so its counts have passed its old ones.
        router.fail = "Timeout: No Response from r."
        for _ in range(5):
            clock.t += 10
            with contextlib.suppress(router_poll.SnmpError):
                p.poll()
        router.fail = None
        clock.t += 10
        router.interfaces[2][2] = counts(40, (1, 0, 0), 50, (2, 0, 0))
        router.interfaces[3][2] = counts(1520, (5, 1, 0), 30, (3, 0, 0))
        router.uptimes = {HR_UPTIME: 1500, SYS_UPTIME: 900}
        lines = len(rows_of(nxt))
        p.poll()

        def written():
            return [
                (r["port"], r["rx_bytes"], r["tx_bytes"], r["interval_s"])
                for r in rows_of(nxt)[lines:]
            ]

        check(
            "after a restart: every port from zero, over the router's uptime",
            written(),
            [("eth0", 40, 50, 15), ("eth1", 1520, 30, 15)],
        )
        # With only the agent's uptime, longer than the gap: the gap.
        router.uptimes = {SYS_UPTIME: 100_000}
        clock.t += 20
        router.interfaces[2][2] = counts(30, (1, 0, 0), 60, (3, 0, 0))
        lines = len(rows_of(nxt))
        p.poll()
        check("an agent up longer than the gap", written(), [("eth0", 30, 60, 20)])
        # A port's counts going back with the router up long: only that port
        # from zero, over the gap.
        router.uptimes = {HR_UPTIME: 10**9, SYS_UPTIME: 900}
        clock.t += 10
        router.interfaces[2][2] = counts(20, (1, 0, 0), 30, (3, 0, 0))
        lines = len(rows_of(nxt))
        p.poll()
        check("a port that started again alone", written(), [("eth0", 20, 30, 10)])
        # An uptime that doesn't answer: from zero, over the gap.
        router.silent = {HR_UPTIME, SYS_UPTIME}
        clock.t += 30
        router.interfaces[2][2] = counts(10, (1, 0, 0), 20, (2, 0, 0))
        lines = len(rows_of(nxt))
        p.poll()
        check("no uptime: the gap", written(), [("eth0", 10, 20, 30)])
        router.silent = set()

        # The router renumbers its interfaces, their counts going with them:
        # looked up again at once, and the read counts from the last.
        clock.t += 10
        eth0, eth1 = router.interfaces.pop(2), router.interfaces.pop(3)
        eth1[2] = counts(1620, (6, 1, 0), 30, (3, 0, 0))
        router.interfaces |= {14: eth0, 15: eth1}
        lines = len(rows_of(nxt))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            check("renumbered: the read's row", p.poll(), 1)
        check("and says so", "looking the interfaces up again" in err.getvalue(), True)
        check(
            "by name, from the last read",
            [(r["port"], r["device"], r["rx_bytes"]) for r in rows_of(nxt)[lines:]],
            [("eth1", "pi-a", 100)],
        )
        check("the new indexes", p.ports, {14: "eth0", 15: "eth1"})

        # A port whose link is down at a lookup, as when the machine on it
        # restarts: still read, so what it moves when it's back counts.
        router.interfaces[15][1] = False
        clock.t += router_poll.REDISCOVER_S
        check("a port down at a lookup: nothing moved", p.poll(), 0)
        router.interfaces[15][1] = True
        router.interfaces[15][2] = counts(1720, (7, 1, 0), 30, (3, 0, 0))
        clock.t += 10
        p.poll()
        row = rows_of(nxt)[-1]
        check("then what it moved", (row["port"], row["rx_bytes"]), ("eth1", 100))

        # An interface added is read from the next lookup on.
        router.interfaces[16] = ["eth2", True, counts(5, (1, 0, 0), 5, (1, 0, 0))]
        clock.t += 10
        p.poll()
        check(
            "an interface added since the lookup: not read yet", "eth2" in p.prev, False
        )
        clock.t += router_poll.REDISCOVER_S
        p.poll()
        check("read after the next lookup", "eth2" in p.prev, True)

        # One without octet counts is left out, and the log says so once.
        router.interfaces[16][2].pop(6)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            for _ in range(2):
                clock.t += 10
                p.poll()
        check(
            "no octet counts: said once",
            err.getvalue().count("no 64-bit octet counts for eth2"),
            1,
        )
        check("and not read", "eth2" in p.prev, False)


def check_clock():
    sleeps = []
    check(
        "clock synced: no wait",
        router_poll.wait_for_clock(300, lambda: True, sleeps.append),
        True,
    )
    with contextlib.redirect_stderr(io.StringIO()) as err:
        got = router_poll.wait_for_clock(10, lambda: False, sleeps.append)
    check("never synced: gives up", (got, sleeps), (False, [5, 5]))
    check("and says so", "isn't synchronized" in err.getvalue(), True)
    states = iter([False, False, True])
    sleeps.clear()
    with contextlib.redirect_stderr(io.StringIO()):
        got = router_poll.wait_for_clock(300, lambda: next(states), sleeps.append)
    check("synced after a wait", (got, sleeps), (True, [5, 5]))
    check("adjtimex answers", type(router_poll.clock_synced()), bool)


def check_cli():
    runner = CliRunner()
    for args in (["--ports", "eth1"], ["--interfaces", "("], ["--interval", "0"]):
        result = runner.invoke(router_poll.main, ["--router", "r", *args])
        check(f"refuses {args}", result.exit_code, 2)
    with tempfile.TemporaryDirectory() as tmp:
        router = Router({2: ["eth0", True, counts(1, (1, 0, 0), 1, (1, 0, 0))]})
        reads = iter(range(1, 100))

        def moving(command, address, oids):
            if command == "snmpget" and oids[0].startswith(IFX):  # each read, more
                n = next(reads)
                router.interfaces[2][2] = counts(n * 100, (n, 0, 0), n * 50, (n, 0, 0))
            return router(command, address, oids)

        with mock.patch.object(router_poll, "snmp", moving):
            args = ["--router", "r", "--out", tmp, "--ports", "eth0=up", "--host", "h"]
            args += ["--interval", "1", "--polls", "3", "--wait-clock", "0"]
            result = runner.invoke(router_poll.main, args)
        check("runs", (result.exit_code, result.exception), (0, None))
        rows = [r for path in Path(tmp).rglob("*.router.jsonl") for r in rows_of(path)]
        check(
            "three reads, two rows",
            [(r["port"], r["device"], r["host"]) for r in rows],
            [("eth0", "up", "h")] * 2,
        )
        check("a second apart", {r["interval_s"] for r in rows}, {1})


# The real agent: a dummy interface only this test sends on.
# A name that reads as hex, which -Ox keeps from being taken for it.
DEV, PORT = "cafe00", 16161
USER, PASSWORD = "nmtest", "nmtest-password"
# Past 16 bytes, which net-snmp prints over lines, and not ASCII.
SYS_NAME = "Café router ü, a test"


def proc_counters(dev):
    for line in Path("/proc/net/dev").read_text().splitlines():
        name, _, rest = line.partition(":")
        if name.strip() == dev:
            f = [int(v) for v in rest.split()]
            return router_poll.Counters(f[0], f[1], f[8], f[9])
    sys.exit(f"FAIL: no {dev} in /proc/net/dev")


def check_snmpd():
    if os.geteuid():
        sys.exit("snmpd: run as root")
    sh = lambda *args: subprocess.run(args, check=True)  # noqa: E731
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        tmp = Path(tmp)
        subprocess.run(["ip", "link", "del", DEV], capture_output=True)
        sh("ip", "link", "add", DEV, "type", "dummy")
        stack.callback(subprocess.run, ["ip", "link", "del", DEV])
        # No IPv6, so nothing but the test sends on it (no MLD or DAD).
        sh("sysctl", "-qw", f"net.ipv6.conf.{DEV}.disable_ipv6=1")
        sh("ip", "addr", "add", "10.213.0.1/24", "dev", DEV)
        sh("ip", "link", "set", DEV, "up")
        conf = tmp / "snmpd.conf"
        conf.write_text(
            f"createUser {USER} MD5 {PASSWORD}\nrouser {USER} auth\n"
            f"sysName {SYS_NAME}\n"
        )
        persist = tmp / "persist"
        persist.mkdir()
        agent = subprocess.Popen(
            ["snmpd", "-f", "-C", "-c", str(conf), "-Lo", f"udp:127.0.0.1:{PORT}"],
            env=os.environ | {"SNMP_PERSISTENT_DIR": str(persist)},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        stack.callback(agent.wait)
        stack.callback(agent.terminate)
        client = tmp / "client"
        client.mkdir()
        (client / "snmp.conf").write_text(
            "defVersion 3\ndefSecurityLevel authNoPriv\n"
            f"defSecurityName {USER}\ndefAuthType MD5\ndefAuthPassphrase {PASSWORD}\n"
            "noPersistentLoad yes\nnoPersistentSave yes\nmibs :\n"
        )
        os.environ["SNMPCONFPATH"] = str(client)
        router = f"udp:127.0.0.1:{PORT}"
        for _ in range(50):  # the agent starting
            try:
                router_poll.snmp("snmpget", router, [router_poll.SYS_NAME])
                break
            except router_poll.SnmpError:
                time.sleep(0.2)
        out = tmp / "raw"
        p = router_poll.Poller(
            router, re.compile(f"^{DEV}$"), {DEV: "pi-test"}, "h", out
        )
        check("real agent: the first read writes nothing", p.poll(), 0)
        check("and found the interface", list(p.ports.values()), [DEV])
        # net-snmp's hrSystemUptime is the machine's, its sysUpTime the agent's.
        machine = float(Path("/proc/uptime").read_text().split()[0])
        router_up, agent_up = router_poll.uptimes(router)
        check(
            "the agent's uptimes: the machine's, then the agent's",
            (
                router_up is not None and abs(router_up - machine) < 5,
                agent_up is not None and agent_up < 60,
            ),
            (True, True),
        )
        before = proc_counters(DEV)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for i in range(200):
                s.sendto(b"x" * (100 + i), ("10.213.0.2", 9))
        after = proc_counters(DEV)
        sent = router_poll.Counters(
            *(a - b for a, b in zip(astuple(after), astuple(before), strict=True))
        )
        check("the kernel counted the test's packets", sent.tx_packets, 200)
        time.sleep(8)  # snmpd keeps its interface table a few seconds
        check("the next read writes a row", p.poll(), 1)
        (path,) = out.rglob("*.router.jsonl")
        (row,) = rows_of(path)
        got = router_poll.Counters(
            row["rx_bytes"], row["rx_packets"], row["tx_bytes"], row["tx_packets"]
        )
        check("its counts are the kernel's", got, sent)
        check(
            "its names",
            (row["router"], row["port"], row["device"], row["host"]),
            (SYS_NAME, DEV, "pi-test", "h"),
        )
        check("its interval", 7 <= row["interval_s"] <= 12, True)

        (client / "snmp.conf").write_text(
            (client / "snmp.conf").read_text().replace(PASSWORD, "wrong-password")
        )
        try:
            router_poll.snmp("snmpget", router, [router_poll.SYS_NAME])
            sys.exit("FAIL: a wrong password got an answer")
        except router_poll.SnmpError as e:
            print(f"ok  : a wrong password fails ({e})")
        started = time.monotonic()
        try:
            router_poll.snmp("snmpget", "udp:127.0.0.1:9", [router_poll.SYS_NAME])
            sys.exit("FAIL: a port with no agent answered")
        except router_poll.SnmpError as e:
            print(f"ok  : no agent fails, in {time.monotonic() - started:.0f} s ({e})")
    print("PASS")


def main():
    if sys.argv[1:] == ["snmpd"]:
        check_snmpd()
        return
    if sys.argv[1:]:
        sys.exit(__doc__)
    check_parse()
    check_discover_and_read()
    check_uptimes()
    check_unmatched()
    check_deltas()
    check_poller()
    check_clock()
    check_cli()
    print("PASS")


if __name__ == "__main__":
    main()
