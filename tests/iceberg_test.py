"""Unit test for tools/to_iceberg.py. Needs no root.

uv run tests/iceberg_test.py

Partway through, it moves the table from the default SQLite catalog to
$NETMON_TEST_CATALOG (a SQLAlchemy URI), or to a second SQLite file.
"""

import contextlib
import datetime as dt
import fcntl
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

import pyarrow as pa
from pyiceberg.exceptions import NoSuchTableError
from pyiceberg.schema import Schema

TOOLS = Path(__file__).resolve().parent.parent / "tools"
sys.path.insert(0, str(TOOLS))
import to_iceberg  # noqa: E402

DAY = 86400
NOW = dt.datetime(2026, 10, 22, 12, 30, tzinfo=dt.UTC)


def write_hour(
    raw, host, start, rows, extra="", fetched=None, sent=None, nfs_tcp=None, moved=None
):
    path = raw / host / start.strftime("%Y-%m-%d") / start.strftime("%H.jsonl")
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        for i in range(rows):
            ts = int(start.timestamp()) + 10 * i
            row = {
                "ts": ts,
                "host": host,
                "interval_s": 10,
                "pid": 100 + i,
                "uid": 0,
                "comm": "proc",
                "tcp_tx": 1,
                "tcp_rx": 2,
                "udp_tx": 3,
                "udp_rx": 4,
                "nfs_read": 5,
                "nfs_write": 6,
                "scale": 1,
            }
            if fetched is not None:  # netmon writes it since nfs_fetched
                row["nfs_fetched"] = fetched
            if sent is not None:  # and this since nfs_sent
                row["nfs_sent"] = sent
            if nfs_tcp is not None:  # and these since nfs_tcp_tx and nfs_tcp_rx
                row["nfs_tcp_tx"], row["nfs_tcp_rx"] = nfs_tcp
            if moved is not None:  # and these since nfs_moved_tx and nfs_moved_rx
                row["nfs_moved_tx"], row["nfs_moved_rx"] = moved
            f.write(json.dumps(row) + "\n")
        f.write(extra)


def write_interfaces(raw, host, start, reports, extra=""):
    """Writes reports of lo and eth0, each moving 1000/10 in, 500/5 out."""
    name = start.strftime("%H.interfaces.jsonl")
    path = raw / host / start.strftime("%Y-%m-%d") / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        for i in range(reports):
            for interface in ("lo", "eth0"):
                row = {"ts": int(start.timestamp()) + 10 * (i + 1), "host": host}
                row |= {"interval_s": 10, "interface": interface}
                row |= {"rx_bytes": 1000, "rx_packets": 10}
                row |= {"tx_bytes": 500, "tx_packets": 5}
                f.write(json.dumps(row) + "\n")
        f.write(extra)
    return path


def write_router(raw, host, start, reads, extra=""):
    """Writes reads of a router's eth1 (named pi-a) and wlan0 (unnamed),
    each moving 2000/20 in and 1000/10 out."""
    path = raw / host / start.strftime("%Y-%m-%d") / start.strftime("%H.router.jsonl")
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        for i in range(reads):
            for port, device in (("eth1", "pi-a"), ("wlan0", None)):
                row = {"ts": int(start.timestamp()) + 10 * (i + 1), "host": host}
                row |= {"interval_s": 10, "router": "router-a", "port": port}
                row |= {"device": device, "rx_bytes": 2000, "rx_packets": 20}
                row |= {"tx_bytes": 1000, "tx_packets": 10}
                f.write(json.dumps(row) + "\n")
        f.write(extra)
    return path


def readable(table):
    """Whether every snapshot's files are all there."""
    try:
        for snapshot in table.snapshots():
            table.scan(snapshot_id=snapshot.snapshot_id).to_arrow()
    except FileNotFoundError:
        return False
    return True


def mark_run(marker, warehouse, start):
    """Leaves a run marker as main() does, as of a minute ago."""
    run = {"warehouse": str(Path(warehouse).resolve()), "start": str(start)}
    marker.write_text(json.dumps(run | {"started": time.time() - 60}))


# Runs main() with convert() failing after the run marker is written.
STOPS = (
    "import sys, to_iceberg; sys.argv[0] = 'to_iceberg';"
    " to_iceberg.convert = lambda *args, **kwargs: sys.exit(3); to_iceberg.main()"
)

# The same, but only for netmon.interfaces, which runs second.
STOPS_ON_INTERFACES = (
    "import sys, to_iceberg; sys.argv[0] = 'to_iceberg'; convert = to_iceberg.convert\n"
    "def stop(*args, kind, **kwargs):\n"
    "    if kind is to_iceberg.INTERFACES:\n"
    "        sys.exit(3)\n"
    "    return convert(*args, kind=kind, **kwargs)\n"
    "to_iceberg.convert = stop; to_iceberg.main()"
)

# Runs main() and dies, as in a power cut, right after its Nth commit writes
# its metadata file and before the catalog points at it. N is $CRASH_AT.
CRASHES = """
import os, sys, to_iceberg
from pyiceberg.catalog import MetastoreCatalog
write, calls = MetastoreCatalog._write_metadata, []
def write_then_die(*args, **kwargs):
    write(*args, **kwargs)
    calls.append(1)
    if len(calls) == int(os.environ["CRASH_AT"]):
        os._exit(9)
MetastoreCatalog._write_metadata = staticmethod(write_then_die)
sys.argv[0] = "to_iceberg"
to_iceberg.main()
"""


def refuses(f, *args):
    try:
        f(*args)
    except SystemExit:
        return True
    return False


def check(name, got, want):
    if got != want:
        sys.exit(f"FAIL: {name}: got {got}, want {want}")
    print(f"ok  : {name}")


def unit_settings(name):
    """The settings of systemd/NAME.service, as {key: [values]}."""
    settings = {}
    path = TOOLS.parent / "systemd" / f"{name}.service"
    for line in path.read_text().splitlines():
        key, sep, value = line.partition("=")
        if sep and not line.startswith("#"):
            settings.setdefault(key, []).append(value)
    return settings


def check_units():
    """The services run as netmon, in the directories the converter expects."""
    for name in ("netmon-sync", "netmon-iceberg", "netmon-iceberg-maintain"):
        check(f"{name} runs as netmon", unit_settings(name)["User"], ["netmon"])
    for name in ("netmon-iceberg", "netmon-iceberg-maintain"):
        unit = unit_settings(name)
        check(
            f"{name} owns the lock's directory, and keeps it between runs",
            (unit["RuntimeDirectory"], unit["RuntimeDirectoryPreserve"]),
            ([Path(to_iceberg.LOCK).parent.name], ["yes"]),
        )
        check(
            f"{name} owns the run marker's directory",
            unit["StateDirectory"],
            [Path(to_iceberg.MARKER).parent.name],
        )
    check("the lock is in /run", Path(to_iceberg.LOCK).parent.parent, Path("/run"))
    check(
        "the run marker is in /var/lib",
        Path(to_iceberg.MARKER).parent.parent,
        Path("/var/lib"),
    )


def check_retention():
    """Maintenance keeps two days of snapshots by default, from the command
    line too, and its timer runs at least that often, so no query reads the
    metadata of more than a few days' loads."""
    with tempfile.TemporaryDirectory() as tmp:
        raw, warehouse = Path(tmp) / "raw", Path(tmp) / "warehouse"
        for days in (3, 2, 1):
            write_hour(raw, "pi-a", NOW - dt.timedelta(days=days), 2)
        to_iceberg.convert(raw, warehouse, NOW)  # a snapshot per day, now
        now = dt.datetime.now(dt.UTC)
        done = to_iceberg.maintain(warehouse, now + dt.timedelta(days=1))
        check("a day on, every snapshot is kept", done["snapshots expired"], 0)
        done = to_iceberg.maintain(warehouse, now + dt.timedelta(days=3))
        check("three days on, all but the current expire", done["snapshots expired"], 2)
        check("one left", len(to_iceberg.open_table(warehouse).snapshots()), 1)

        kept = []
        maintain = to_iceberg.maintain

        def spy(*args, **kwargs):
            kept.append(kwargs["keep_days"])
            return maintain(*args, **kwargs)

        argv = ["to_iceberg.py", "--maintain", "--warehouse", str(warehouse)]
        argv += ["--lock", f"{tmp}/lock", "--marker", f"{tmp}/run.json"]
        with (
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(to_iceberg, "maintain", spy),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            to_iceberg.main()
        check(
            "--keep-days defaults to 2 for each table",
            kept,
            [2] * len(to_iceberg.KINDS),
        )

    # After days with no commit (the Pi was off), the first run compacts a
    # day whose snapshot, current until then, is older than --keep-days. A
    # query that planned from it a moment before must still find its files.
    with tempfile.TemporaryDirectory() as tmp:
        raw, warehouse = Path(tmp) / "raw", Path(tmp) / "warehouse"
        with contextlib.redirect_stdout(io.StringIO()):
            for hours in (26, 25):  # two loads, two files in one day
                write_hour(raw, "pi-a", NOW - dt.timedelta(hours=hours), 3)
                to_iceberg.convert(raw, warehouse, NOW)
        table = to_iceberg.open_table(warehouse)
        planned = [
            to_iceberg.local_path(t.file.file_path) for t in table.scan().plan_files()
        ]
        later = dt.datetime.now(dt.UTC) + dt.timedelta(days=3)
        done = to_iceberg.maintain(warehouse, later)
        check("days later, maintenance compacts the day", done["days compacted"], 1)
        check(
            "and keeps the files of the snapshot that was current",
            [path for path in planned if not path.exists()],
            [],
        )
        check("which still reads whole", table.scan().to_arrow().num_rows, 6)

    timer = TOOLS.parent / "systemd" / "netmon-iceberg-maintain.timer"
    calendar = [
        line.removeprefix("OnCalendar=")
        for line in timer.read_text().splitlines()
        if line.startswith("OnCalendar=")
    ]
    check("the maintenance timer has one OnCalendar", len(calendar), 1)
    if not shutil.which("systemd-analyze"):
        print("skip: systemd-analyze not found, so the timer's period isn't checked")
        return
    out = subprocess.run(
        ["systemd-analyze", "calendar", "--iterations=8", calendar[0]],
        env=os.environ | {"TZ": "UTC"},
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    # "Next elapse: Sun 2026-11-29 03:30:00 UTC", "Iteration #2: Mon ...".
    runs = [
        dt.datetime.strptime(line.split(": ", 1)[1].strip(), "%a %Y-%m-%d %H:%M:%S UTC")
        for line in out.splitlines()
        if line.strip().startswith("Next elapse:") or re.search(r"#\d+:", line)
    ]
    check("the timer's next eight runs", len(runs), 8)
    gaps = {b - a for a, b in zip(runs, runs[1:], strict=False)}
    check("a day at most between runs", max(gaps) <= dt.timedelta(days=1), True)


def check_backlog_and_clock():
    """A backlog commits a day at a time, a file that arrives too late to load
    is reported, and a clock behind the last commit commits nothing."""
    with tempfile.TemporaryDirectory() as tmp:
        raw, warehouse = Path(tmp) / "raw", Path(tmp) / "warehouse"
        five = NOW.replace(hour=5, minute=0)
        for days in (3, 2, 1):
            write_hour(raw, "pi-a", five - dt.timedelta(days=days), 2)
        write_hour(raw, "pi-a", five - dt.timedelta(days=9), 2)  # just arrived
        err, commits = io.StringIO(), []

        def committed(table):
            commits.append(table.metadata_location)

        with contextlib.redirect_stderr(err):
            added = to_iceberg.convert(raw, warehouse, NOW, on_commit=committed)
        table = to_iceberg.open_table(warehouse)
        check("a 3-day backlog loads", added, 6)
        check("in a commit per day", len(table.snapshots()), 3)
        check("each reported, for the run marker", len(set(commits)), 3)
        check(
            "a file too late to load is reported", "with --days" in err.getvalue(), True
        )

        write_hour(raw, "pi-a", five - dt.timedelta(days=1, hours=1), 2)
        behind = table.metadata.last_updated_ms / 1000 - 120
        with mock.patch("time.time", return_value=behind):
            refused = refuses(to_iceberg.convert, raw, warehouse, NOW)
            check("a clock behind the last commit refuses", refused, True)
            refused = refuses(to_iceberg.maintain, warehouse, NOW)
            check("and so does maintenance", refused, True)
        check(
            "committing nothing", len(to_iceberg.open_table(warehouse).snapshots()), 3
        )
        check(
            "then loads with the clock right",
            to_iceberg.convert(raw, warehouse, NOW),
            2,
        )


def check_skips():
    """A raw file of the window that can't be read is reported and skipped,
    doesn't stop the others loading, and fails the run. One outside the
    window isn't reported. Only recent arrivals count as late."""
    with tempfile.TemporaryDirectory() as tmp:
        raw, warehouse = Path(tmp) / "raw", Path(tmp) / "warehouse"
        five = NOW.replace(hour=5, minute=0)
        write_hour(raw, "pi-a", five, 3)
        for day in ("2026-10-22", "2026-10-01"):  # in the window, and long gone
            dangling = raw / "pi-c" / day / "05.jsonl"
            dangling.parent.mkdir(parents=True)
            dangling.symlink_to(Path(tmp) / "missing")
        unreadable = os.geteuid() != 0  # root reads anything
        if unreadable:
            write_hour(raw, "pi-b", five, 2)
            (raw / "pi-b" / "2026-10-22" / "05.jsonl").chmod(0)
        err, skips = io.StringIO(), []
        with contextlib.redirect_stderr(err):
            added = to_iceberg.convert(raw, warehouse, NOW, on_skip=skips.append)
        check("the readable files load", added, 3)
        check("the window's others are reported", len(skips), 1 + unreadable)
        check("each once", err.getvalue().count(": skipped: "), len(skips))
        skipped = [
            line for line in err.getvalue().splitlines() if ": skipped: " in line
        ]
        check("not the old link", any("2026-10-01" in line for line in skipped), False)

        table, skips = to_iceberg.open_table(warehouse), []
        gone = raw / "pi-a" / "2026-10-22" / "06.jsonl"  # since the listing
        with contextlib.redirect_stderr(io.StringIO()):
            added = to_iceberg.load_day(
                table, [(gone, five + dt.timedelta(hours=1))], {}, skips.append
            )
        check("a file gone before its load is skipped", (added, skips), (0, [gone]))

        # main() loads the rest, then fails, so that the unit shows it.
        day = dt.datetime.now(dt.UTC).replace(minute=0, second=0, microsecond=0)
        day -= dt.timedelta(days=1)
        write_hour(raw, "pi-a", day, 2)
        (raw / "pi-c" / day.strftime("%Y-%m-%d")).mkdir(exist_ok=True)
        (raw / "pi-c" / day.strftime("%Y-%m-%d") / "00.jsonl").symlink_to(gone)
        run = [sys.executable, str(TOOLS / "to_iceberg.py"), "--raw", str(raw)]
        run += ["--warehouse", str(warehouse), "--lock", str(Path(tmp) / "lock")]
        run += ["--marker", str(Path(tmp) / "marker.json")]
        done = subprocess.run(run, capture_output=True, text=True)
        check(
            "a run that skipped files loads the rest, then fails",
            (done.returncode, "added 2 rows" in done.stdout),
            (66, True),  # EX_NOINPUT, as README.md says
        )
    t = time.time()
    check(
        "a file that arrived hours ago isn't late",
        to_iceberg.late_files({"old": t - 3 * 3600, "new": t}, t),
        ["new"],
    )


def check_interfaces():
    """Interface files load into netmon.interfaces and process files into
    netmon.traffic, each table ignoring the other's files; main() runs both,
    each with a run marker of its own."""
    traffic, interfaces = to_iceberg.TRAFFIC, to_iceberg.INTERFACES
    day = Path("raw/pi/2026-10-22")
    check(
        "hours of each kind's files",
        [
            to_iceberg.hour_of(day / name, kind.suffix)
            for kind in (traffic, interfaces)
            for name in ("11.jsonl", "11.interfaces.jsonl")
        ],
        [NOW.replace(hour=11, minute=0), None, None, NOW.replace(hour=11, minute=0)],
    )
    check(
        "run markers",
        [to_iceberg.marker_for("/var/lib/x/run.json", k) for k in to_iceberg.KINDS],
        [
            "/var/lib/x/run.json",
            "/var/lib/x/run-interfaces.json",
            "/var/lib/x/run-router.json",
        ],
    )
    with tempfile.TemporaryDirectory() as tmp:
        raw, warehouse = Path(tmp) / "raw", Path(tmp) / "warehouse"
        h10 = NOW.replace(hour=10, minute=0)
        write_hour(raw, "pi-a", h10, 5)
        bad = [
            {"interface": None},
            {"rx_bytes": 2**64 - 1},  # past a long
            {"tx_packets": "5"},
            {"ts": int(h10.timestamp()) + 3600},  # outside the file's hour
        ]
        path = write_interfaces(raw, "pi-a", h10, 3)
        good = json.loads(path.read_text().splitlines()[0])
        with open(path, "a") as f:
            for row in bad:
                f.write(json.dumps(good | row) + "\n")
            f.write(json.dumps({k: v for k, v in good.items() if k != "tx_bytes"}))
            f.write("\n" + json.dumps(good)[:30])  # cut off by a crash
        write_interfaces(raw, "pi-b", h10 + dt.timedelta(hours=1), 2)
        write_interfaces(raw, "pi-b", h10 + dt.timedelta(hours=2), 4)  # this hour

        def load(kind, now=NOW):
            return to_iceberg.convert(raw, warehouse, now, kind=kind)

        check("process rows load alone", load(traffic), 5)
        check("interface rows load, odd lines skipped", load(interfaces), 6 + 4)
        check("then nothing", (load(traffic), load(interfaces)), (0, 0))
        table = to_iceberg.open_table(warehouse, kind=interfaces)
        rows = table.scan().to_arrow()
        check("the interfaces table", table.name(), ("netmon", "interfaces"))
        check(
            "its columns",
            rows.schema.names,
            ["ts", "host", "interval_s", "interface"] + to_iceberg.IFACE_COUNTERS,
        )
        check(
            "its totals",
            [sum(rows[c].to_pylist()) for c in to_iceberg.IFACE_COUNTERS],
            [10_000, 100, 5_000, 50],
        )
        check(
            "process rows left alone",
            to_iceberg.open_table(warehouse).scan().to_arrow().num_rows,
            5,
        )
        check(
            "each table's own folder",
            sorted({p.parts[-4] for p in warehouse.rglob("*.parquet")}),
            ["interfaces", "traffic"],
        )

        # main() loads both, the next hour now finished, and leaves no
        # marker for either.
        marker = Path(tmp) / "run.json"
        run = [sys.executable, str(TOOLS / "to_iceberg.py"), "--raw", str(raw)]
        run += ["--warehouse", str(warehouse), "--lock", str(Path(tmp) / "lock")]
        run += ["--marker", str(marker), "--days", "100000"]
        out = subprocess.run(run, capture_output=True, text=True)
        check(
            "main() runs both tables",
            [line for line in out.stdout.splitlines() if line.startswith("added")],
            [
                "added 0 rows to netmon.traffic",
                "added 8 rows to netmon.interfaces",
                "added 0 rows to netmon.router",
            ],
        )
        check("and leaves no markers", sorted(Path(tmp).glob("run*.json")), [])
        stopped = subprocess.run(
            [sys.executable, "-c", STOPS_ON_INTERFACES, *run[2:]],
            env=os.environ | {"PYTHONPATH": str(TOOLS)},
            capture_output=True,
        )
        check(
            "a run stopped on interfaces leaves only their marker",
            (stopped.returncode, sorted(p.name for p in Path(tmp).glob("run*.json"))),
            (3, ["run-interfaces.json"]),
        )
        check(
            "the next run recovers it",
            (subprocess.run(run, capture_output=True).returncode, marker.exists()),
            (0, False),
        )

        month = NOW + dt.timedelta(days=30)
        write_interfaces(raw, "pi-a", h10 - dt.timedelta(days=1), 1)
        check("a day later", load(interfaces, month - dt.timedelta(days=29)), 2)
        before = to_iceberg.open_table(warehouse, kind=interfaces).scan().to_arrow()
        done = to_iceberg.maintain(warehouse, month, kind=interfaces)
        check(
            "maintenance compacts the interfaces' day of 3 files",
            done["days compacted"],
            1,
        )
        after = to_iceberg.open_table(warehouse, kind=interfaces).scan().to_arrow()
        check(
            "and keeps their rows",
            sorted(after.to_pylist(), key=str),
            sorted(before.to_pylist(), key=str),
        )


def check_router():
    """Router files (tools/router_poll.py) load into netmon.router, and only
    there, with device null for ports without a name."""
    router = to_iceberg.ROUTER
    day = Path("raw/pi/2026-10-22")
    check(
        "each kind takes only its own files",
        [
            to_iceberg.hour_of(day / name, kind.suffix)
            for kind in to_iceberg.KINDS
            for name in ("11.router.jsonl",)
        ],
        [None, None, NOW.replace(hour=11, minute=0)],
    )
    with tempfile.TemporaryDirectory() as tmp:
        raw, warehouse = Path(tmp) / "raw", Path(tmp) / "warehouse"
        h10 = NOW.replace(hour=10, minute=0)
        write_hour(raw, "pi-b", h10, 2)
        write_interfaces(raw, "pi-b", h10, 2)
        path = write_router(raw, "pi-b", h10, 3)
        good = json.loads(path.read_text().splitlines()[0])
        with open(path, "a") as f:
            for row in ({"port": None}, {"device": 5}, {"rx_bytes": "1"}):
                f.write(json.dumps(good | row) + "\n")
            f.write(json.dumps({k: v for k, v in good.items() if k != "device"}) + "\n")
        write_router(raw, "pi-b", h10 + dt.timedelta(hours=2), 4)  # this hour
        check(
            "router rows load, odd ones skipped, a missing device null",
            to_iceberg.convert(raw, warehouse, NOW, kind=router),
            6 + 1,
        )
        table = to_iceberg.open_table(warehouse, kind=router)
        rows = table.scan().to_arrow()
        check("the router table", table.name(), ("netmon", "router"))
        check(
            "its columns",
            rows.schema.names,
            ["ts", "host", "interval_s", "router", "port", "device"]
            + to_iceberg.IFACE_COUNTERS,
        )
        check(
            "devices",
            sorted(rows["device"].to_pylist(), key=str),
            [None] * 4 + ["pi-a"] * 3,
        )
        check(
            "its totals",
            [sum(rows[c].to_pylist()) for c in to_iceberg.IFACE_COUNTERS],
            [14_000, 140, 7_000, 70],
        )
        check(
            "the other tables take none of its rows",
            [
                to_iceberg.convert(raw, warehouse, NOW, kind=kind)
                for kind in (to_iceberg.TRAFFIC, to_iceberg.INTERFACES)
            ],
            [2, 4],
        )
        check(
            "then nothing",
            to_iceberg.convert(raw, warehouse, NOW, kind=router),
            0,
        )
        month = NOW + dt.timedelta(days=30)
        write_router(raw, "pi-b", h10 + dt.timedelta(hours=1), 1)
        check(
            "an hour on: that hour and the one being written before",
            to_iceberg.convert(
                raw, warehouse, NOW + dt.timedelta(hours=1), kind=router
            ),
            2 + 8,
        )
        before = to_iceberg.open_table(warehouse, kind=router).scan().to_arrow()
        done = to_iceberg.maintain(warehouse, month, kind=router)
        check("maintenance compacts the router's day", done["days compacted"], 1)
        after = to_iceberg.open_table(warehouse, kind=router).scan().to_arrow()
        check(
            "and keeps its rows",
            sorted(after.to_pylist(), key=str),
            sorted(before.to_pylist(), key=str),
        )


def check_new_column():
    """A table made before the later counters (nfs_fetched to nfs_moved_rx)
    gets the columns at the next run, load or maintenance, as optional ones
    with the schema's ids, null for rows that lack them, but not with the
    clock behind."""
    later = set(to_iceberg.LATER_COUNTERS)
    old = Schema(*(f for f in to_iceberg.SCHEMA.fields if f.name not in later))
    old_arrow = pa.schema([f for f in to_iceberg.ARROW_SCHEMA if f.name not in later])
    uri = os.environ.get("NETMON_TEST_CATALOG")  # else SQLite in the warehouse
    with tempfile.TemporaryDirectory() as tmp:
        raw, warehouse = Path(tmp) / "raw", Path(tmp) / "warehouse"
        warehouse.mkdir()
        catalog = to_iceberg.open_catalog(warehouse.resolve(), uri)
        try:  # a previous run's table; its files are gone
            catalog.drop_table(to_iceberg.TABLE)
        except NoSuchTableError:
            pass
        table = catalog.create_table(
            to_iceberg.TABLE, schema=old, partition_spec=to_iceberg.SPEC
        )
        # Two data files without the column, in a day maintenance compacts.
        yesterday = NOW.replace(minute=0) - dt.timedelta(days=1)
        for hour in (yesterday, yesterday + dt.timedelta(hours=1)):
            write_hour(raw, "pi-a", hour, 2)
            path = raw / "pi-a" / hour.strftime("%Y-%m-%d/%H.jsonl")
            rows = to_iceberg.read_rows(path)
            table.append(pa.Table.from_pylist(rows, schema=old_arrow))

        def columns():
            table = to_iceberg.open_table(warehouse, uri)
            return [f.name for f in table.schema().fields]

        # add_columns reports its commit, for the run marker. On a copy of
        # the old table, so maintenance below still finds the column missing.
        copy = catalog.create_table(
            "netmon.traffic_copy", schema=old, partition_spec=to_iceberg.SPEC
        )
        commits = []
        to_iceberg.add_columns(copy, on_commit=commits.append)
        check("the new column's commit is reported", commits, [copy])
        catalog.drop_table("netmon.traffic_copy")

        behind = table.metadata.last_updated_ms / 1000 - 120
        with mock.patch("time.time", return_value=behind):
            refused = refuses(to_iceberg.add_columns, table)
        check("no new column with the clock behind", refused, True)
        check("  so none was added", "nfs_fetched" in columns(), False)

        commits = []
        to_iceberg.maintain(warehouse, NOW, catalog_uri=uri, on_commit=commits.append)
        check("maintenance adds the columns first", later <= set(columns()), True)
        table = to_iceberg.open_table(warehouse, uri)
        fields = [table.schema().find_field(name) for name in to_iceberg.LATER_COUNTERS]
        check(
            "  with the schema's ids, optional",
            [(f.name, f.field_id, f.required) for f in fields],
            [
                ("nfs_fetched", 14, False),
                ("nfs_sent", 15, False),
                ("nfs_tcp_tx", 16, False),
                ("nfs_tcp_rx", 17, False),
                ("nfs_moved_tx", 18, False),
                ("nfs_moved_rx", 19, False),
            ],
        )
        check("  and compacts the old files", len(table.inspect.files()), 1)

        write_hour(
            raw,
            "pi-a",
            NOW.replace(hour=10, minute=0),
            3,
            fetched=7,
            sent=8,
            nfs_tcp=(1, 2),
            moved=(1, 0),
        )
        write_hour(raw, "pi-b", NOW.replace(hour=10, minute=0), 4)  # an older netmon
        added = to_iceberg.convert(raw, warehouse, NOW, catalog_uri=uri)
        check("rows added to the evolved table", added, 7)
        got = to_iceberg.open_table(warehouse, uri).scan().to_arrow()
        got = got.sort_by([("host", "ascending"), ("ts", "ascending")])
        check(
            "nfs_fetched: null when not measured",
            list(
                zip(
                    got["host"].to_pylist(), got["nfs_fetched"].to_pylist(), strict=True
                )
            ),
            [("pi-a", None)] * 4 + [("pi-a", 7)] * 3 + [("pi-b", None)] * 4,
        )
        check(
            "nfs_sent: null when not measured",
            got["nfs_sent"].to_pylist(),
            [None] * 4 + [8] * 3 + [None] * 4,
        )
        check(
            "nfs_tcp_tx and nfs_tcp_rx: null when not measured",
            list(
                zip(
                    got["nfs_tcp_tx"].to_pylist(),
                    got["nfs_tcp_rx"].to_pylist(),
                    strict=True,
                )
            ),
            [(None, None)] * 4 + [(1, 2)] * 3 + [(None, None)] * 4,
        )
        check(
            "nfs_moved_tx and nfs_moved_rx: null when not measured",
            list(
                zip(
                    got["nfs_moved_tx"].to_pylist(),
                    got["nfs_moved_rx"].to_pylist(),
                    strict=True,
                )
            ),
            [(None, None)] * 4 + [(1, 0)] * 3 + [(None, None)] * 4,
        )
        table = to_iceberg.open_table(warehouse, uri)
        check(
            "a table with every column isn't changed",
            to_iceberg.add_columns(table),
            False,
        )
        if uri:
            to_iceberg.open_catalog(warehouse.resolve(), uri).drop_table(
                to_iceberg.TABLE
            )


def check_crash_recovery():
    """A run that dies mid-commit, after more commits than the table keeps
    metadata files of, is cleaned up by the next one: main() moves its run
    marker on with each commit."""
    with tempfile.TemporaryDirectory() as tmp:
        raw, warehouse = Path(tmp) / "raw", Path(tmp) / "warehouse"
        now = dt.datetime.now(dt.UTC).replace(hour=3, minute=0, second=0, microsecond=0)
        for days in range(1, 6):
            write_hour(raw, "pi-a", now - dt.timedelta(days=days), 1)
        table = to_iceberg.open_table(warehouse)
        with table.transaction() as tx:
            tx.set_properties({"write.metadata.previous-versions-max": "2"})
        run = [sys.executable, "-c", CRASHES, "--raw", str(raw)]
        run += ["--warehouse", str(warehouse), "--lock", str(Path(tmp) / "lock")]
        run += ["--marker", str(Path(tmp) / "marker.json")]
        env = os.environ | {"PYTHONPATH": str(TOOLS), "CRASH_AT": "4"}
        quiet = {"env": env, "stdout": subprocess.DEVNULL}
        check(
            "a run dies on its 4th commit", subprocess.run(run, **quiet).returncode, 9
        )
        env["CRASH_AT"] = "0"
        check("the next run recovers", subprocess.run(run, **quiet).returncode, 0)
        rows = to_iceberg.open_table(warehouse).scan().to_arrow().num_rows
        check("and loads the rest", rows, 5)


def main():
    check_units()
    check_retention()
    check_backlog_and_clock()
    check_skips()
    check_interfaces()
    check_router()
    check_new_column()
    check_crash_recovery()
    with tempfile.TemporaryDirectory() as tmp:
        raw, warehouse = Path(tmp) / "raw", Path(tmp) / "warehouse"
        h10 = NOW.replace(hour=10, minute=0)
        h11 = NOW.replace(hour=11, minute=0)
        h12 = NOW.replace(hour=12, minute=0)
        write_hour(raw, "pi-a", h10, 5)
        write_hour(raw, "pi-a", h11, 7, extra='{"ts": 17926')  # cut off
        write_hour(raw, "pi-b", h11, 3)
        write_hour(raw, "pi-a", h12, 4)  # current hour: not yet
        write_hour(raw, "pi-a", h10 - dt.timedelta(days=8), 9)  # older than --days

        check(
            "first run appends finished hours",
            to_iceberg.convert(raw, warehouse, NOW),
            15,
        )
        check("second run appends nothing", to_iceberg.convert(raw, warehouse, NOW), 0)

        later = NOW + dt.timedelta(hours=1)
        check("next hour appends only it", to_iceberg.convert(raw, warehouse, later), 4)

        table = to_iceberg.open_table(warehouse).scan().to_arrow()
        check("rows in table", table.num_rows, 19)
        check("hosts", sorted(set(table["host"].to_pylist())), ["pi-a", "pi-b"])
        check("nfs_write total", sum(table["nfs_write"].to_pylist()), 6 * 19)
        check("ts is UTC", str(table.schema.field("ts").type), "timestamp[us, tz=UTC]")
        metadata = len(list(warehouse.rglob("*.metadata.json")))
        to_iceberg.convert(raw, warehouse, later)
        check(
            "a run with nothing to add writes no metadata",
            len(list(warehouse.rglob("*.metadata.json"))),
            metadata,
        )

        # Moving to another catalog adopts the newest metadata.
        uri = os.environ.get("NETMON_TEST_CATALOG") or f"sqlite:///{tmp}/moved.db"
        catalog = to_iceberg.open_catalog(warehouse, uri)
        try:  # a previous run's table; its files are gone
            catalog.drop_table(to_iceberg.TABLE)
        except NoSuchTableError:
            pass
        moved = to_iceberg.open_table(warehouse, uri).scan().to_arrow()
        check("moved catalog has the rows", moved.num_rows, 19)

        def load(now):
            return to_iceberg.convert(raw, warehouse, now, catalog_uri=uri)

        # A NAS copy of pi-c's 10:00 file stopped partway through, then the
        # rest arrived, along with a late hour.
        write_hour(raw, "pi-c", h10, 3)
        check("partial hour loads", load(later), 3)
        # The SQLite catalog, now stale.
        check(
            "the old catalog refuses to run",
            refuses(to_iceberg.open_table, warehouse),
            True,
        )

        # A run that stops partway can leave newer metadata files the
        # catalog never took: cut off, without their manifest list, or
        # complete (the catalog update failed).
        current = to_iceberg.newest_metadata(warehouse)
        version = int(current.name.split("-")[0])
        tie = current.with_name(f"{version:05d}-tie.metadata.json")
        tie.write_text(current.read_text())
        cut = current.with_name(f"{version + 1:05d}-cut.metadata.json")
        cut.write_text(current.read_text()[:100])
        unlisted = current.with_name(f"{version + 1:05d}-unlisted.metadata.json")
        unlisted.write_text(current.read_text().replace("/snap-", "/gone-"))
        odd = current.with_name("odd.metadata.json")
        odd.write_text("{}")
        check(
            "same-version, cut-off, unlisted or odd files don't stop runs",
            refuses(to_iceberg.open_table, warehouse, uri),
            False,
        )
        failed = current.with_name(f"{version + 2:05d}-failed.metadata.json")
        failed.write_text(current.read_text())
        check(
            "a complete newer file does",
            refuses(to_iceberg.open_table, warehouse, uri),
            True,
        )
        marker = Path(tmp) / "run.json"
        for name, other, start in (
            ("another warehouse's run marker", Path(tmp) / "other", current),
            ("the marker of a run from metadata this catalog lacks", warehouse, "/x"),
        ):
            mark_run(marker, other, start)
            to_iceberg.recover(warehouse, uri, marker)
            check(
                f"{name} is left alone",
                (failed.exists(), marker.exists()),
                (True, True),
            )
        early = current.with_name(f"{version + 3:05d}-early.metadata.json")
        early.write_text(current.read_text())
        mark_run(marker, warehouse, current)
        os.utime(early, (time.time() - 120,) * 2)
        to_iceberg.recover(warehouse, uri, marker)
        check(
            "after a run stopped, the newer files it wrote go",
            [f.exists() for f in (tie, cut, unlisted, failed, early, odd, marker)],
            [True, False, False, False, True, True, False],
        )
        for path in (tie, early, odd):
            path.unlink()
        check(
            "a warehouse path with a space is refused",
            refuses(to_iceberg.open_table, Path(tmp) / "a b"),
            True,
        )
        write_hour(raw, "pi-c", h10, 8)
        write_hour(raw, "pi-c", h10 - dt.timedelta(hours=1), 2)
        check(
            "completed hour replaced, late hour added",
            load(later),
            5 + 2,
        )
        check("then nothing", load(later), 0)

        # pi-d was renamed pi-e partway through its 10:00 hour.
        write_hour(raw, "pi-d", h10, 4)
        path = raw / "pi-d" / h10.strftime("%Y-%m-%d") / h10.strftime("%H.jsonl")
        with open(path, "a") as f:
            for line in path.read_text().splitlines():
                row = json.loads(line) | {"host": "pi-e"}
                f.write(json.dumps(row | {"ts": row["ts"] + 1800}) + "\n")
        check("renamed mid-hour loads", load(later), 8)
        check("and stays loaded", load(later), 0)

        # Copies of pi-f's 10:00 file: whole in a backup folder and in
        # Synology's #recycle, and its first lines in an old folder.
        write_hour(raw, "pi-f", h10, 5)
        path = raw / "pi-f" / h10.strftime("%Y-%m-%d") / h10.strftime("%H.jsonl")
        hidden = ("#recycle/pi-f", "@eaDir/pi-f", ".snapshot/pi-f")
        for folder in ("pi-f.bak", "pi-f-old", *hidden):
            copy = raw / folder / path.relative_to(raw / "pi-f")
            copy.parent.mkdir(parents=True)
            lines = path.read_text().splitlines(keepends=True)
            copy.write_text("".join(lines[:3] if folder == "pi-f-old" else lines))
        # The folders to skip also have a row the real file doesn't.
        for folder in hidden:
            row = json.loads(lines[0]) | {"pid": 999}
            with open(raw / folder / path.relative_to(raw / "pi-f"), "a") as f:
                f.write(json.dumps(row) + "\n")
        check("rows in copies of an hour load once", load(later), 5)
        check("and stay so", load(later), 0)

        # Odd raw files and lines are skipped.
        write_hour(raw, "pi-g", h10, 2, extra="null\n[1]\n5\n")
        path = raw / "pi-g" / h10.strftime("%Y-%m-%d") / h10.strftime("%H.jsonl")
        path.write_text("null\n" + path.read_text())
        (path.parent / "24.jsonl").write_text("x\n")
        (path.parent / "-1.jsonl").write_text("x\n")
        good = json.loads(path.read_text().splitlines()[1])
        with open(path, "ab") as f:
            for bad in (
                {"pid": "x"},
                {"comm": None},
                {"interval_s": 2**40},
                {"scale": 2**63},
                {"ts": good["ts"] + 7200},  # outside the file's hour
            ):
                f.write(json.dumps(good | bad).encode() + b"\n")
            del good["scale"]
            f.write(json.dumps(good).encode() + b"\n")
            # A process name the kernel cut mid-character loads.
            cut = json.dumps(good | {"pid": 7, "comm": "calfX", "scale": 1})
            f.write(cut.encode().replace(b"calfX", b"calf\xc3") + b"\n")
        check("odd files and lines are skipped", load(later), 3)
        check("and stay skipped", load(later), 0)

        table = to_iceberg.open_table(warehouse, uri).scan().to_arrow()
        hosts = table["host"].to_pylist()
        check("pi-d and pi-e rows", (hosts.count("pi-d"), hosts.count("pi-e")), (4, 4))
        check("pi-c rows, no duplicates", hosts.count("pi-c"), 8 + 2)
        keys = [
            (h, t, p)
            for h, t, p in zip(
                hosts, table["ts"].to_pylist(), table["pid"].to_pylist(), strict=True
            )
        ]
        check("rows unique", len(set(keys)), len(keys))
        check("pi-a and pi-b untouched", hosts.count("pi-a") + hosts.count("pi-b"), 19)
        check(
            "the moved catalog commits the newest metadata",
            to_iceberg.open_table(warehouse, uri).metadata_location,
            to_iceberg.newest_metadata(warehouse).as_uri(),
        )
        files = list(warehouse.rglob("*.parquet"))
        check(
            "parquet partitioned by day",
            all("day=2026-10-22" in str(p) for p in files),
            True,
        )

        # A day in another file, a stray file and a snapshot per load so far.
        write_hour(raw, "pi-a", h10 - dt.timedelta(days=1), 2)
        check("previous day loads", load(later), 2)
        (warehouse / "netmon" / "traffic" / "metadata" / "stray.avro").touch()
        before = to_iceberg.open_table(warehouse, uri).scan().to_arrow()
        check(
            "today's day isn't compacted",
            to_iceberg.maintain(warehouse, NOW, catalog_uri=uri)["days compacted"],
            0,
        )
        to_iceberg.COMPACT_MAX_ROWS = 5
        check(
            "days over COMPACT_MAX_ROWS aren't compacted",
            to_iceberg.maintain(warehouse, catalog_uri=uri)["days compacted"],
            0,
        )
        to_iceberg.COMPACT_MAX_ROWS = 1_000_000
        check(
            "maintain now compacts 2026-10-22 only and keeps recent snapshots",
            to_iceberg.maintain(warehouse, catalog_uri=uri),
            {"days compacted": 1, "snapshots expired": 0, "files deleted": 0},
        )
        table = to_iceberg.open_table(warehouse, uri)
        check("snapshots kept", len(table.snapshots()) > 1, True)
        metadata = warehouse / "netmon" / "traffic" / "metadata"
        check(
            "fresh unused files are kept",
            to_iceberg.delete_unreferenced(
                table, dt.datetime.now(dt.UTC) - dt.timedelta(days=1)
            ),
            0,
        )
        # Our clock 2 days behind the storage's: its file from 1.5 days ago
        # is past the 1-day grace, and its new one isn't.
        stamp = time.time()
        old = metadata / "old.avro"
        old.touch()
        os.utime(old, (stamp - 1.5 * DAY, stamp - 1.5 * DAY))
        clock = time.time
        time.time = lambda: clock() - 2 * DAY
        try:
            local_now = dt.datetime.fromtimestamp(stamp - 2 * DAY, dt.UTC)
            deleted = to_iceberg.delete_unreferenced(
                table, local_now - dt.timedelta(days=1)
            )
        finally:
            time.time = clock
        check(
            "the grace period follows the storage's clock",
            (deleted, old.exists(), (metadata / "stray.avro").exists()),
            (1, False, True),
        )
        far = dt.datetime.now(dt.UTC) + dt.timedelta(days=30)
        to_iceberg.delete_unreferenced(table, far)
        check("kept snapshots still read whole", readable(table), True)

        # A month on, everything is past --keep-days and the grace period.
        month = dt.datetime.now(dt.UTC) + dt.timedelta(days=30)
        done = to_iceberg.maintain(warehouse, month, catalog_uri=uri)
        check("a month on, nothing to compact", done["days compacted"], 0)
        table = to_iceberg.open_table(warehouse, uri)
        after = table.scan().to_arrow()
        check("same rows after compacting", after.num_rows, before.num_rows)
        check(
            "same totals after compacting",
            [sum(after[c].to_pylist()) for c in to_iceberg.COUNTERS],
            [sum(before[c].to_pylist()) for c in to_iceberg.COUNTERS],
        )
        check("one data file per day", len(list(table.scan().plan_files())), 2)
        check("only the current snapshot is left", len(table.snapshots()), 1)
        check("stray file deleted", any(warehouse.rglob("stray.avro")), False)
        check(
            "only the current files are left",
            sorted(p.name for p in warehouse.rglob("*.parquet")),
            sorted(Path(t.file.file_path).name for t in table.scan().plan_files()),
        )
        check(
            "and nothing more next time",
            to_iceberg.maintain(warehouse, month, catalog_uri=uri),
            {"days compacted": 0, "snapshots expired": 0, "files deleted": 0},
        )
        check("still loads", load(later + dt.timedelta(hours=1)), 0)

        # main() waits for a run holding the lock, then recovers from the
        # last run, which stopped partway, and loads.
        current = to_iceberg.newest_metadata(warehouse)
        version = int(current.name.split("-")[0])
        mark_run(marker, warehouse, current)
        failed = current.with_name(f"{version + 1:05d}-failed.metadata.json")
        failed.write_text(current.read_text())
        lock = Path(tmp) / "lock"
        run = ["--raw", str(raw), "--warehouse", str(warehouse)]
        run += ["--lock", str(lock), "--marker", str(marker)]
        main = [sys.executable, str(TOOLS / "to_iceberg.py"), *run]
        with open(lock, "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            proc = subprocess.Popen(
                [*main, "--catalog", uri],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            check(
                "a run waits for the lock",
                proc.stderr.readline().strip(),
                "waiting for another run to finish",
            )
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass
            check(
                "and does nothing meanwhile",
                (proc.poll(), failed.exists(), marker.exists()),
                (None, True, True),
            )
        check("then runs", proc.wait(timeout=120), 0)
        check("having deleted the uncommitted file", failed.exists(), False)
        check("and leaves no run marker", marker.exists(), False)

        env = os.environ | {"PYTHONPATH": str(TOOLS)}
        new_lock = Path(tmp) / "run" / "lock"  # a directory not made yet
        stopped = subprocess.run(
            [sys.executable, "-c", STOPS, *run, "--catalog", uri]
            + ["--lock", str(new_lock)],
            env=env,
            capture_output=True,
        )
        check(
            "a run that stops partway leaves its marker",
            (stopped.returncode, marker.exists()),
            (3, True),
        )
        check("a run makes its lock's directory", new_lock.exists(), True)
        current = to_iceberg.newest_metadata(warehouse)
        failed.write_text(current.read_text())  # as if its commit failed
        check(
            "the next run cleans up after it",
            (subprocess.run([*main, "--catalog", uri]).returncode, failed.exists()),
            (0, False),
        )
        stale = subprocess.run(main, capture_output=True)  # the SQLite catalog
        check(
            "a stale catalog's refused run leaves no marker",
            (stale.returncode != 0, marker.exists()),
            (True, False),
        )

        table = to_iceberg.open_table(warehouse, uri)
        data = next(iter(table.scan().plan_files())).file.file_path
        to_iceberg.local_path(data).unlink()
        (metadata / "stray.avro").touch()
        check(
            "cleanup deletes nothing when a referenced file is missing",
            (
                refuses(to_iceberg.delete_unreferenced, table, far),
                any(metadata.glob("stray.avro")),
            ),
            (True, True),
        )
    print("PASS")


if __name__ == "__main__":
    main()
