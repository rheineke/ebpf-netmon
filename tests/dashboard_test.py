"""Checks the Grafana dashboard's queries against ClickHouse.

  uv run tests/dashboard_test.py load DIR      # as root, or with write access
  scripts/install_clickhouse.sh DIR/warehouse DIR/raw
  python3 tests/dashboard_test.py check DIR
  uv run tests/dashboard_test.py convert DIR   # then check again
  uv run tests/dashboard_test.py maintain DIR  # and again
  uv run tests/dashboard_test.py stray DIR     # REST catalog only; again

load writes four hours of known traffic from two hosts, ending in the
last finished hour, with their interfaces' counters and pi-a's reads of
the router they are plugged into, to DIR/raw, and
converts the first three into DIR/warehouse. It adds pi-a's first hour
again, ten days earlier, in Iceberg only, and then spoils one of the
converted raw files, as a host's and in RAW/DAY, and the unconverted
fourth hour a folder deeper than RAW/HOST/DAY, which the live views must
not open. Last, it adds an hour of yesterday's, out of the dashboard's
range, in RAW/DAY with no host folder. The converter's own next run would
load it and the fourth.
check runs every panel of grafana/dashboards/netmon.json through
clickhouse-client, as Grafana's user, with Grafana's macros filled in, and
checks the totals, so the live view must add the last hour from the raw
files. It also runs every alert rule's query, and the high-traffic rule's
over rows made for its window too, which needs the dev dependencies (uv
sync), and checks that a time range reaches the Iceberg tables through the
views, which then open only its days. convert loads that hour too, and
maintain compacts the table and expires its old snapshots, as a month
later; the totals must not change. stray adds a copy of the table's first
metadata file, numbered after the rest, which only a catalog read ignores.

With $NETMON_TEST_CATALOG (a SQLAlchemy URI), the table is in that catalog,
and check also expects ClickHouse to read it through the REST catalog
(scripts/install_rest_catalog.sh).
"""

import datetime as dt
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOURS, ROWS = 4, 6  # per host, rows per hour
COUNTERS = {"tcp_tx": 3, "tcp_rx": 4, "udp_tx": 1, "udp_rx": 2, "nfs_read": 5}
COUNTERS["nfs_write"] = 6
COUNTERS["nfs_fetched"] = 7  # but in OLD_HOURS
COUNTERS["nfs_sent"] = 8  # nor this
# NFS's own TCP, part of tcp_tx and tcp_rx, and the share of it that the
# file bytes stand for; nor these, nor in MID_HOURS.
COUNTERS["nfs_tcp_tx"] = 2
COUNTERS["nfs_tcp_rx"] = 3
COUNTERS["nfs_moved_tx"] = 1
COUNTERS["nfs_moved_rx"] = 2
# Hours a netmon before nfs_fetched and nfs_sent wrote: one loaded into the
# table before it had the columns (load), one raw only until convert.
OLD_HOURS = {("pi-b", 0), ("pi-b", HOURS - 1)}
# And hours one with them, but before nfs_tcp_tx and nfs_moved_tx, wrote.
MID_HOURS = {("pi-a", 0), ("pi-a", HOURS - 1)}
IFACE_COUNTERS = ("rx_bytes", "rx_packets", "tx_bytes", "tx_packets")
SCALE = 2.0
# Each report's interface rows: (interface, rx_bytes, rx_packets, tx_bytes,
# tx_packets). Less the headers' 66 bytes a packet, pi-a's interfaces carry
# the 12 bytes received and 8 sent of its processes' rows (with SCALE), 4
# each way over loopback, and pi-b's twice that. A veth pair's bytes, which
# also crossed a physical interface, don't count.
INTERFACES = {
    "pi-a": [("eth0", 66 * 3 + 8, 3, 66 * 2 + 4, 2), ("lo", 66 + 4, 1, 66 + 4, 1)],
    "pi-b": [("eth0", 66 * 3 + 24, 3, 66 * 2 + 16, 2), ("lo", 66, 1, 66, 1)],
}
for counts in INTERFACES.values():
    counts.append(("veth1a2b3c", 10_000, 9, 10_000, 9))
COVERAGE = {"pi-a": 1.0, "pi-b": 0.5}
# Each read of the router pi-a polls (tools/router_poll.py): (port, device,
# rx_bytes, rx_packets, tx_bytes, tx_packets), as the router counts them.
# Less 70 bytes a packet (headers and checksum), it sends pi-a the 12 bytes
# its processes received less the 4 over loopback, and receives the 8 they
# sent less 4, so COVERAGE holds here too, and pi-b's twice that. The NAS
# and the Wi-Fi run no netmon.
ROUTER = [
    ("eth1", "pi-a", 70 * 2 + 4, 2, 70 * 3 + 8, 3),
    ("eth2", "pi-b", 70 * 2 + 16, 2, 70 * 3 + 24, 3),
    ("eth4", "nas", 5_000, 5, 7_000, 7),
    ("wlan100", None, 300, 3, 400, 4),
]
OLD_DAYS = 10  # old_hour's offset: outside the live views' last two days
FLAT_ROWS = 2  # yesterday_flat's, per table
START = None  # the first hour; load picks it, the others read it from DIR
SUFFIXES = (".jsonl", ".interfaces.jsonl", ".router.jsonl")  # raw files' kinds
CATALOG = os.environ.get("NETMON_TEST_CATALOG")


def convert(test_dir, hours):
    sys.path.insert(0, str(ROOT / "tools"))
    import to_iceberg

    now = START + dt.timedelta(hours=hours)
    warehouse = test_dir / "warehouse"
    for kind in to_iceberg.KINDS:
        n = to_iceberg.convert(
            test_dir / "raw", warehouse, now, days=2, catalog_uri=CATALOG, kind=kind
        )
        print(f"loaded {n} rows to {kind.table}")
        table = to_iceberg.open_table(warehouse, CATALOG, kind)
        rows = len(table.scan().to_arrow())
        (test_dir / f"iceberg_rows.{kind.name}").write_text(str(rows))


def maintain(test_dir):
    sys.path.insert(0, str(ROOT / "tools"))
    import to_iceberg

    month = dt.datetime.now(dt.UTC) + dt.timedelta(days=30)
    for kind in to_iceberg.KINDS:
        done = to_iceberg.maintain(
            test_dir / "warehouse", month, catalog_uri=CATALOG, kind=kind
        )
        print(kind.table, done)


def old_table(test_dir, start):
    """Makes netmon.traffic as a converter before nfs_fetched did, holding
    pi-b's first hour, so ClickHouse reads a table that gained the column
    later, with a data file that lacks it."""
    sys.path.insert(0, str(ROOT / "tools"))
    import pyarrow as pa
    import to_iceberg
    from pyiceberg.schema import Schema

    later = set(to_iceberg.LATER_COUNTERS)
    schema = Schema(*(f for f in to_iceberg.SCHEMA.fields if f.name not in later))
    arrow = pa.schema([f for f in to_iceberg.ARROW_SCHEMA if f.name not in later])
    warehouse = (test_dir / "warehouse").resolve()
    warehouse.mkdir(parents=True, exist_ok=True)
    table = to_iceberg.open_catalog(warehouse, CATALOG).create_table(
        to_iceberg.TABLE, schema=schema, partition_spec=to_iceberg.SPEC
    )
    path = test_dir / "raw" / "pi-b" / f"{start:%Y-%m-%d}" / f"{start:%H}.jsonl"
    table.append(pa.Table.from_pylist(to_iceberg.read_rows(path), schema=arrow))


def load(test_dir):
    if CATALOG:  # a previous run's table, whose files are gone
        sys.path.insert(0, str(ROOT / "tools"))
        import to_iceberg
        from pyiceberg.exceptions import NoSuchTableError

        for kind in to_iceberg.KINDS:
            try:
                to_iceberg.open_catalog(test_dir, CATALOG).drop_table(kind.table)
            except NoSuchTableError:
                pass
    this_hour = dt.datetime.now(dt.UTC).replace(minute=0, second=0, microsecond=0)
    start = this_hour - dt.timedelta(hours=HOURS)
    test_dir.mkdir(parents=True, exist_ok=True)
    (test_dir / "start").write_text(start.isoformat())
    for host in ("pi-a", "pi-b"):
        for h in range(HOURS):
            hour = start + dt.timedelta(hours=h)
            path = test_dir / "raw" / host / f"{hour:%Y-%m-%d}" / f"{hour:%H}.jsonl"
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "w") as f:
                for i in range(ROWS):
                    row = {"ts": int(hour.timestamp()) + 600 * i, "host": host}
                    row |= {"interval_s": 10, "pid": 100 + i % 2, "uid": i % 2}
                    row |= {"comm": f"proc{i % 2}", "scale": SCALE}
                    row |= COUNTERS
                    if (host, h) in OLD_HOURS:
                        for name in LATER:
                            del row[name]
                    if (host, h) in MID_HOURS:
                        for name in LATER[2:]:
                            del row[name]
                    f.write(json.dumps(row) + "\n")
            with open(path.with_name(f"{hour:%H}.interfaces.jsonl"), "w") as f:
                for i in range(ROWS):
                    for name, *counts in INTERFACES[host]:
                        row = {"ts": int(hour.timestamp()) + 600 * i, "host": host}
                        row |= {"interval_s": 10, "interface": name}
                        row |= dict(zip(IFACE_COUNTERS, counts, strict=True))
                        f.write(json.dumps(row) + "\n")
            if host == "pi-a":
                write_router(path.with_name(f"{hour:%H}.router.jsonl"), hour, host)
    old_table(test_dir, start)
    # Copies of pi-a's last hour, still only in raw files: a backup, which
    # must count once, and folders to skip, each with a row of its own: as
    # host folders, which the live views list and skip, and below them,
    # which only the converter lists.
    path = test_dir / "raw" / "pi-a" / f"{hour:%Y-%m-%d}" / f"{hour:%H}.jsonl"
    skip = ("#recycle", "@eaDir", ".snapshot")
    for folder in ("pi-a.bak", *skip, *(f"{folder}/pi-a" for folder in skip)):
        copy = test_dir / "raw" / folder / path.relative_to(path.parents[1])
        copy.parent.mkdir(parents=True, exist_ok=True)
        text = path.read_text()
        if folder != "pi-a.bak":
            text += json.dumps(json.loads(text.splitlines()[0]) | {"pid": 999}) + "\n"
        copy.write_text(text)
    # A file the converter ignores, which the live view must ignore too.
    odd = path.parent / "notes.jsonl"
    row = json.loads(path.read_text().splitlines()[0]) | {"pid": 998}
    odd.write_text(json.dumps(row) + "\n")


def write_router(path, hour, host, reads=ROWS, ports=ROUTER):
    with open(path, "w") as f:
        for i in range(reads):
            for port, device, *counts in ports:
                row = {"ts": int(hour.timestamp()) + 600 * i, "host": host}
                row |= {"interval_s": 10, "router": "router-a", "port": port}
                row |= {"device": device}
                row |= dict(zip(IFACE_COUNTERS, counts, strict=True))
                f.write(json.dumps(row) + "\n")


def old_hour(test_dir):
    """Loads pi-a's first hour again, OLD_DAYS earlier, into each table but
    not RAW: a day the live views, which look for hours not loaded yet in the
    last two, must not open."""
    sys.path.insert(0, str(ROOT / "tools"))
    import pyarrow as pa
    import to_iceberg

    day = test_dir / "raw" / "pi-a" / f"{START:%Y-%m-%d}"
    for kind in to_iceberg.KINDS:
        rows = to_iceberg.read_rows(day / f"{START:%H}{kind.suffix}", kind)
        for row in rows:
            row["ts"] -= dt.timedelta(days=OLD_DAYS)
        table = to_iceberg.open_table(test_dir / "warehouse", CATALOG, kind)
        table.append(pa.Table.from_pylist(rows, schema=kind.arrow))
        count = test_dir / f"iceberg_rows.{kind.name}"
        count.write_text(str(int(count.read_text()) + len(rows)))


def spoil_converted(test_dir):
    """Appends garbage to an hour already in Iceberg, and writes it alone as
    the same hour in RAW/DAY, with no host folder. The live views must skip
    those files without opening them: over 100 bad lines would fail their
    queries. (The converter skips a file with no row, as it has no host.)"""
    for name in (f"{START:%H}{suffix}" for suffix in SUFFIXES):
        path = test_dir / "raw" / "pi-a" / f"{START:%Y-%m-%d}" / name
        with open(path, "a") as f:
            f.write("not json\n" * 200)
        flat = test_dir / "raw" / f"{START:%Y-%m-%d}" / name
        flat.parent.mkdir(parents=True, exist_ok=True)
        flat.write_text("not json\n" * 200)


def spoil_unlisted(test_dir):
    """Garbage as the last hour, not loaded yet, in RAW/archive/HOST/DAY, a
    folder deeper than RAW/HOST/DAY. The live views list only RAW/HOST/DAY
    and RAW/DAY, so they never open it; a listing of every folder would, and
    fail. The converter skips it."""
    hour = START + dt.timedelta(hours=HOURS - 1)
    day = test_dir / "raw" / "archive" / "pi-a" / f"{hour:%Y-%m-%d}"
    day.mkdir(parents=True, exist_ok=True)
    for name in (f"{hour:%H}{suffix}" for suffix in SUFFIXES):
        (day / name).write_text("not json\n" * 200)


def yesterday_flat(test_dir):
    """Writes an hour of pi-a's from yesterday (UTC), at noon, in RAW/DAY,
    as a Pi's own RAW has it, with no host folder: the live views list
    yesterday's folders as well as today's, in both layouts. Its process,
    interface and router port are called flat, to count them."""
    noon = dt.datetime.now(dt.UTC).replace(hour=12, minute=0, second=0, microsecond=0)
    noon -= dt.timedelta(days=1)
    day = test_dir / "raw" / f"{noon:%Y-%m-%d}"
    day.mkdir(parents=True, exist_ok=True)
    (test_dir / "flat_day").write_text(f"{noon:%Y-%m-%d}")
    ts = [int(noon.timestamp()) + 600 * i for i in range(FLAT_ROWS)]
    common = {"host": "pi-a", "interval_s": 10}
    with open(day / f"{noon:%H}.jsonl", "w") as f:
        for t in ts:
            row = {"ts": t} | common | {"pid": 300, "uid": 0, "comm": "flat"}
            f.write(json.dumps(row | {"scale": SCALE} | COUNTERS) + "\n")
    with open(day / f"{noon:%H}.interfaces.jsonl", "w") as f:
        for t in ts:
            row = {"ts": t} | common | {"interface": "flat0"}
            f.write(json.dumps(row | dict.fromkeys(IFACE_COUNTERS, 1)) + "\n")
    flat = [("flat0", None, 1, 1, 1, 1)]
    write_router(day / f"{noon:%H}.router.jsonl", noon, "pi-a", FLAT_ROWS, flat)


def flat_rows(test_dir, table, where):
    """yesterday_flat's rows the live view of table should have: all of them,
    unless midnight (UTC) passed since load, so that their day left the live
    views' two, before the converter loaded them."""
    day = dt.date.fromisoformat((test_dir / "flat_day").read_text())
    # The server's date, which decides the views' two days.
    today = query("SELECT toString(toDate(now('UTC'))) AS d")[0]["d"]
    if day >= dt.date.fromisoformat(today) - dt.timedelta(days=1):
        return FLAT_ROWS
    sql = f"SELECT count() AS n FROM netmon.{table} WHERE {where}"
    return FLAT_ROWS if int(query(sql)[0]["n"]) else 0


def stray(test_dir):
    """A stale metadata file numbered after the current one, as a crashed or
    second writer could leave: reading the folder, ClickHouse would take it."""
    folder = test_dir / "warehouse" / "netmon" / "traffic" / "metadata"
    first = min(folder.glob("00000-*.metadata.json"))
    (folder / "99999-stray.metadata.json").write_bytes(first.read_bytes())


def fill_macros(sql, interval=3600):
    """Does what Grafana and its ClickHouse plugin do before sending SQL."""
    end = START + dt.timedelta(hours=HOURS)
    sql = sql.replace("${host:singlequote}", "'pi-a', 'pi-b'")
    sql = sql.replace("$__fromTime", f"toDateTime({int(START.timestamp())})")
    sql = re.sub(
        r"\$__timeFilter\((\w+)\)",
        rf"\1 >= toDateTime({int(START.timestamp())}) AND "
        rf"\1 <= toDateTime({int(end.timestamp())})",
        sql,
    )
    return sql.replace("$__interval_s", str(interval))


def query(sql, interval=3600):
    out = subprocess.run(
        [
            "clickhouse-client",
            "--user",
            "grafana",
            "--format",
            "JSONEachRow",
            "--output_format_json_quote_64bit_integers=0",
        ],
        input=fill_macros(sql, interval),
        capture_output=True,
        text=True,
    )
    if out.returncode:
        sys.exit(f"FAIL: {out.stderr.strip()}\n{sql}")
    return [json.loads(line) for line in out.stdout.splitlines()]


def check_eq(name, got, want):
    if got != want:
        sys.exit(f"FAIL: {name}: got {got}, want {want}")
    print(f"ok  : {name}")


def check(test_dir):
    dash = json.loads((ROOT / "grafana/dashboards/netmon.json").read_text())
    per_host = HOURS * ROWS * SCALE  # each counter's weight per host
    iceberg = query("SELECT count() AS n FROM netmon.traffic")[0]["n"]
    old = ROWS  # old_hour's
    nulls = "SELECT countIf(nfs_fetched IS NULL) AS n FROM netmon.traffic"
    converted = 1 if int(iceberg) - old < 2 * HOURS * ROWS else 2  # of OLD_HOURS
    check_eq(
        "rows without nfs_fetched, in Iceberg",
        int(query(nulls)[0]["n"]),
        converted * ROWS,
    )
    nulls = nulls.replace("netmon.traffic", "netmon.traffic_live")
    check_eq("rows without nfs_fetched, live", int(query(nulls)[0]["n"]), 2 * ROWS)
    nulls = "SELECT countIf(nfs_sent IS NULL) AS n FROM netmon.traffic_live"
    check_eq("rows without nfs_sent, live", int(query(nulls)[0]["n"]), 2 * ROWS)
    nulls = "SELECT countIf(nfs_tcp_tx IS NULL AND nfs_tcp_rx IS NULL) AS n"
    nulls += " FROM netmon.traffic_live"
    without = (len(OLD_HOURS) + len(MID_HOURS)) * ROWS
    without += old  # old_hour's copy of pi-a's first hour, in MID_HOURS
    check_eq("rows without NFS's TCP, live", int(query(nulls)[0]["n"]), without)
    nulls = nulls.replace("nfs_tcp", "nfs_moved")
    check_eq("rows without NFS moved, live", int(query(nulls)[0]["n"]), without)
    # Through the REST catalog, or else the newest metadata file.
    if CATALOG:
        sql = "SELECT engine FROM system.databases WHERE name = 'netmon_lake'"
        check_eq(
            "read through the REST catalog", query(sql)[0]["engine"], "DataLakeCatalog"
        )
    else:
        sql = "SELECT name, engine FROM system.tables"
        sql += " WHERE database = 'netmon_lake'"
        got = {r["name"]: r["engine"] for r in query(sql)}
        tables = ("netmon.traffic", "netmon.interfaces", "netmon.router")
        want = dict.fromkeys(tables, "IcebergLocal")
        check_eq("read as IcebergLocal tables", got, want)
    # The live view would hide a stale table, so check it by itself too.
    want = int((test_dir / "iceberg_rows.traffic").read_text())
    check_eq("Iceberg rows, as the converter left them", int(iceberg), want)
    flat = flat_rows(test_dir, "traffic", "comm = 'flat'")
    live = query("SELECT count() AS n FROM netmon.traffic_live")[0]["n"]
    check_eq("live rows", int(live), HOURS * ROWS * 2 + old + flat)
    sql = "SELECT count() AS n FROM netmon.traffic_live WHERE comm = 'flat'"
    check_eq("yesterday's rows with no host folder", int(query(sql)[0]["n"]), flat)
    iceberg = query("SELECT count() AS n FROM netmon.interfaces")[0]["n"]
    want = int((test_dir / "iceberg_rows.interfaces").read_text())
    check_eq("Iceberg interface rows, as the converter left them", int(iceberg), want)
    flat_interfaces = flat_rows(test_dir, "interfaces", "interface = 'flat0'")
    live = query("SELECT count() AS n FROM netmon.interfaces_live")[0]["n"]
    want = (HOURS * ROWS * 2 + old) * 3 + flat_interfaces
    check_eq("live interface rows", int(live), want)
    sql = "SELECT count() AS n FROM netmon.interfaces_live WHERE interface = 'flat0'"
    check_eq("yesterday's interface rows", int(query(sql)[0]["n"]), flat_interfaces)
    iceberg = query("SELECT count() AS n FROM netmon.router")[0]["n"]
    want = int((test_dir / "iceberg_rows.router").read_text())
    check_eq("Iceberg router rows, as the converter left them", int(iceberg), want)
    flat_router = flat_rows(test_dir, "router", "port = 'flat0'")
    live = query("SELECT count() AS n FROM netmon.router_live")[0]["n"]
    want = (HOURS + 1) * ROWS * len(ROUTER) + flat_router  # and old_hour's
    check_eq("live router rows", int(live), want)
    sql = "SELECT count() AS n, countIf(device IS NULL) AS nulls"
    sql += " FROM netmon.router_live WHERE port = 'wlan100'"
    got = query(sql)[0]
    check_eq(
        "router rows without a device",
        [got["n"], got["nulls"]],
        [(HOURS + 1) * ROWS] * 2,
    )
    sql = "SELECT count() AS n FROM netmon.router_live WHERE port = 'flat0'"
    check_eq("yesterday's router rows", int(query(sql)[0]["n"]), flat_router)
    hosts = [r["host"] for r in query(dash["templating"]["list"][0]["query"])]
    check_eq("host variable", hosts, ["pi-a", "pi-b"])
    for panel in dash["panels"]:
        sql = panel["targets"][0]["rawSql"]
        rows = query(sql)
        title = panel["title"]
        # Each read of a live view lists and reads raw files and the table.
        live = ("netmon.traffic_live", "netmon.interfaces_live", "netmon.router_live")
        reads = {v: sql.count(v) for v in live}
        check_eq(f"{title}: reads no live view twice", max(reads.values()) <= 1, True)
        if panel["type"] == "timeseries":
            # 0 is a time series, one line per series; 1, a table, is one line.
            check_eq(f"{title}: format", panel["targets"][0]["format"], 0)
            # bytes_per_s over hour buckets, times 3600, is the bytes in range.
            total = sum(r["bytes_per_s"] for r in rows) * 3600
            if title == "Router ports":
                # Every port, both ways, named by device, or router and port.
                names = {
                    f"{device or 'router-a ' + port} {way}"
                    for port, device, *_ in ROUTER
                    for way in ("sent", "received")
                }
                check_eq(f"{title}: series", {r["port"] for r in rows}, names)
                moved = sum(c[2] + c[4] for c in ROUTER) * HOURS * ROWS
                check_eq(f"{title}: bytes", round(total), moved)
                check_eq(f"{title}: buckets", len({r["time"] for r in rows}), HOURS)
                continue
            # Each row's bytes from a netmon with every counter, from one
            # before nfs_moved_tx (MID_HOURS) and from one before nfs_fetched
            # (OLD_HOURS): each byte once in the first, NFS where it was
            # moved in the others.
            sent, received = row_bytes("new")
            new, mid, old = {
                "Network by process (top 10)": (sent + received, 10, 10),
                "Sent by process": (sent, 4, 4),
                "Received by process": (received, 6, 6),
                "NFS read by process": (5, 5, 5),
                "NFS written by process": (6, 6, 6),
                "NFS fetched by process": (7, 7, 0),
                "NFS sent by process": (8, 8, 0),
                "Network by user id": (sent + received, 10, 10),
            }[title]
            old_rows = len(OLD_HOURS) * ROWS * SCALE
            mid_rows = len(MID_HOURS) * ROWS * SCALE
            want = new * (2 * per_host - old_rows - mid_rows)
            want += mid * mid_rows + old * old_rows
            check_eq(f"{title}: bytes", round(total), want)
            check_eq(f"{title}: buckets", len({r["time"] for r in rows}), HOURS)
        elif panel["type"] == "heatmap":
            check_eq(f"{title}: format", panel["targets"][0]["format"], 0)
            got = {(r["time"], r["row"]): r["accounted"] for r in rows}
            want = {
                (time, f"{host} {direction}"): COVERAGE[host]
                for time in {r["time"] for r in rows}
                for host in INTERFACES
                for direction in ("received", "sent")
            }
            check_eq(f"{title}: cells", got, want)
            check_eq(f"{title}: buckets", len({r["time"] for r in rows}), HOURS)
        elif title == "Totals in range":
            got = {k: round(float(v)) for k, v in rows[0].items()}
            check_eq(title, got["TCP received"], COUNTERS["tcp_rx"] * 2 * per_host)
            check_eq(f"{title}: NFS written", got["NFS written"], 6 * 2 * per_host)
            fetched = 7 * (2 * per_host - len(OLD_HOURS) * ROWS * SCALE)
            check_eq(f"{title}: NFS fetched", got["NFS fetched"], fetched)
            check_eq(f"{title}: NFS sent", got["NFS sent"], fetched // 7 * 8)
        else:
            check_eq(f"{title}: rows", len(rows), 4)  # 2 hosts x 2 comms
            check_eq(f"{title}: pids", {r["pids"] for r in rows}, {1})
            # Each comm has half of each hour's rows.
            want = [0, 0]
            for host, h in ((host, h) for host in INTERFACES for h in range(HOURS)):
                if host == "pi-a":
                    gen = "mid" if (host, h) in MID_HOURS else "new"
                    for i, n in enumerate(row_bytes(gen)):
                        want[i] += n * ROWS // 2 * SCALE
            got = {(r["host"], r["comm"]): (r["sent"], r["received"]) for r in rows}
            check_eq(f"{title}: pi-a's bytes", got["pi-a", "proc0"], tuple(want))
    check_bucket_rates(dash)
    check_router_heatmap(dash)
    check_live_edge(dash)
    check_top10(dash)
    check_top_table(dash)
    check_alerts()
    check_pruned()
    check_locked_down(test_dir)
    print("PASS")


def profile_events(sql):
    """Runs sql as Grafana's user; returns its profile events' totals."""
    out = subprocess.run(
        [
            "clickhouse-client",
            "--user",
            "grafana",
            "--print-profile-events",
            "--profile-events-delay-ms=-1",
            "-q",
            sql,
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    if out.returncode:
        sys.exit(f"FAIL: {out.stderr.strip()}\n{sql}")
    events = {}
    for name, n in re.findall(r"\] (\w+): (\d+) \(increment\)", out.stderr):
        events[name] = events.get(name, 0) + int(n)
    return events


def check_pruned():
    """A query's time range reaches each Iceberg table through the views, so
    a range with no rows opens none of its data files, and the live views
    look for hours not loaded yet in the last two days only, reading the
    table once for both of their tests. A view that runs as another user
    stops the range on ClickHouse 26.11 and later, which then open every
    file of the table, so only the views of raw files may."""
    sql = "SELECT name, extract(create_table_query, 'SQL SECURITY ([A-Z]+)')"
    sql += " AS s FROM system.tables WHERE database = 'netmon'"
    got = {r["name"]: r["s"] for r in query(sql)}
    want = {}
    for table in ("traffic", "interfaces", "router"):
        want |= {table: "INVOKER", f"{table}_live": "INVOKER"}
        want[f"{table}_raw"] = "DEFINER"
    check_eq("views' SQL SECURITY", got, want)
    found = "IcebergMetadataReturnedObjectInfos"  # data files to read
    for table in ("traffic", "interfaces", "router"):
        files = profile_events(f"SELECT max(ts) FROM netmon.{table}").get(found, 0)
        check_eq(f"{table}: data files", files > 1, True)  # old_hour's day too
        # Days before the live views' two, which the raw rows' set skips:
        # old_hour's, and yesterday_flat's once midnight (UTC) has passed.
        sql = f"SELECT max(ts) FROM netmon.{table} WHERE ts < toDate(now('UTC')) - 1"
        before = profile_events(sql).get(found, 0)
        check_eq(f"{table}: data files before the window", before >= 1, True)
        for view in (table, f"{table}_live", f"{table}_raw"):
            sql = f"SELECT max(ts) FROM netmon.{view}"
            if view != f"{table}_raw":
                sql += " WHERE ts < '2000-01-01'"
            events = profile_events(sql)
            pruned = events.get("IcebergPartitionPrunedFiles", 0)
            pruned += events.get("IcebergMinMaxIndexPrunedFiles", 0)
            name = f"{view}, no rows in range"
            if view == table:
                check_eq(f"{name}: {files} files pruned", pruned, files)
                check_eq(f"{name}: files read", events.get(found, 0), 0)
            elif view.endswith("_live"):
                # And its raw rows' one set, the files before the window.
                want = files + before
                check_eq(f"{name}: {files} + {before} files pruned", pruned, want)
            else:
                # Once: the two subqueries, the same, make one set.
                check_eq(f"{view}: {before} files pruned once", pruned, before)


def check_locked_down(test_dir):
    """Grafana's user can't reach files, URLs or its limits but by the views
    and the Iceberg tables, and can set the time limits Grafana's plugin
    asks for."""
    denied, limited = "ACCESS_DENIED", "SETTING_CONSTRAINT_VIOLATION"
    warehouse = test_dir.resolve() / "warehouse/netmon/traffic"
    probes = [
        ("SELECT count() FROM file('**/*.jsonl', 'LineAsString')", denied),
        ("INSERT INTO FUNCTION file('grafana.txt', 'LineAsString') SELECT 'x'", denied),
        ("SELECT * FROM url('http://127.0.0.1:8123/', 'LineAsString')", denied),
        (f"SELECT count() FROM icebergLocal('{warehouse}')", denied),
        ("DROP VIEW netmon.traffic_live", denied),
        ("DROP VIEW netmon.interfaces_live", denied),
        ("DROP VIEW netmon.router_live", denied),
        ("DROP VIEW netmon.traffic_raw", denied),
        ("DROP TABLE netmon_lake.`netmon.traffic`", denied),
        ("SELECT 1 SETTINGS max_memory_usage = 0", limited),
        ("SELECT 1 SETTINGS max_execution_time = 0", limited),
        ("SELECT 1 SETTINGS max_execution_time = 600", limited),
    ]
    for sql, error in probes:
        out = subprocess.run(
            ["clickhouse-client", "--user", "grafana", "-q", sql],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
        # Nightlies refuse writes for readonly before checking grants.
        refused = f"({error})" in out.stderr
        refused |= sql.startswith("INSERT") and "(READONLY)" in out.stderr
        check_eq(f"refused: {sql}", refused, True)
    # The plugin sends its query timeout plus 5 s: 64 for panels, 34 for alerts.
    for seconds in (64, 34):
        sql = "SELECT count() AS n FROM netmon.traffic_live"
        sql += f" SETTINGS max_execution_time = {seconds}"
        flat = flat_rows(test_dir, "traffic", "comm = 'flat'")  # midnight may pass
        want = HOURS * ROWS * 2 + ROWS + flat  # and old_hour's, yesterday's
        check_eq(f"max_execution_time {seconds}", query(sql)[0]["n"], want)


def check_high_traffic(title, sql, limit):
    """The fixture has no rows in this rule's window, the last few minutes,
    so run its query over rows made for it: a subquery in the view's place.
    """
    # seconds ago, comm, bytes sent, received, NFS fetched (None: before
    # nfs_fetched) and its moved share
    rows = [
        (180, "big", 2_000_000_000, 0, 0, 0),
        (120, "big", 1_100_000_000, 5, 0, 0),  # 3.1 GB in 5 minutes: over 10 MB/s
        (180, "small", 1_000_000, 2_000_000, None, None),  # 2 MB in: 6.7 kB/s
        (30, "late", 9_000_000_000, 0, 0, 0),  # in the last minute, maybe not synced
        (420, "early", 9_000_000_000, 0, 0, 0),  # before the window
        # 4 GB read from an NFS server: the reader's, not the kernel thread's
        (150, "reader", 0, 0, 4_000_000_000, 0),
        (150, "kworker", 0, 4_100_000_000, 0, 4_000_000_000),
    ]

    def nullable(n):
        return f"CAST({'NULL' if n is None else n}, 'Nullable(Int64)')"

    fake = " UNION ALL ".join(
        f"SELECT now() - {ago} AS ts, 'pi-a' AS host, '{comm}' AS comm,"
        f" toInt64({tx}) AS tcp_tx, toInt64({rx}) AS tcp_rx,"
        " toInt64(0) AS udp_tx, toInt64(0) AS udp_rx, 1.0 AS scale,"
        f" {nullable(fetched)} AS nfs_fetched, {nullable(moved)} AS nfs_moved_rx,"
        # Nothing written: 0, or null too in a row from before nfs_fetched.
        f" {nullable(fetched and 0)} AS nfs_sent,"
        f" {nullable(moved and 0)} AS nfs_moved_tx"
        for ago, comm, tx, rx, fetched, moved in rows
    )
    view = "netmon.traffic_live"
    check_eq(f"{title}: reads {view} once", sql.count(view), 1)
    rates = {r["comm"]: r["bytes_per_s"] for r in query(sql.replace(view, f"({fake})"))}
    in_window = ["big", "kworker", "reader", "small"]
    check_eq(f"{title}: programs in its window", sorted(rates), in_window)
    check_eq(f"{title}: rate", round(rates["big"]), round(3_100_000_000 / 300))
    fires = sorted(comm for comm, rate in rates.items() if rate > limit)
    check_eq(f"{title}: fires", fires, ["big", "reader"])


def row_bytes(gen):
    """A fixture row's bytes (sent, received), each once: from a netmon with
    every counter ("new"), or one before nfs_moved_tx ("mid"), whose NFS
    counts where it was moved, as before nfs_fetched."""
    c = COUNTERS
    if gen != "new":
        return c["tcp_tx"] + c["udp_tx"], c["tcp_rx"] + c["udp_rx"]
    return (
        c["tcp_tx"] + c["udp_tx"] + c["nfs_sent"] - c["nfs_moved_tx"],
        c["tcp_rx"] + c["udp_rx"] + c["nfs_fetched"] - c["nfs_moved_rx"],
    )


def check_top_table(dash):
    """The top processes table counts each byte once and ranks by it: file
    bytes for the processes that asked, off the kernel threads that moved
    them, and reads from the page cache, which moved nothing, besides."""
    (panel,) = (p for p in dash["panels"] if p["title"] == "Top processes in range")
    sql = panel["targets"][0]["rawSql"]
    view = "netmon.traffic_live"
    check_eq("top processes: reads the live view once", sql.count(view), 1)
    # (comm, tcp_rx, nfs_read, nfs_fetched, nfs_moved_rx, nfs_write, nfs_sent)
    rows = [
        ("cache", 0, 2000, 0, 0, 0, 0),  # read from the page cache
        ("browser", 1500, 0, 0, 0, 0, 0),
        ("writer", 0, 0, 0, 0, 1200, 1200),  # wrote to the server
        ("player", 0, 1000, 1000, 0, 0, 0),  # read from the server
        ("before", 0, 900, 900, None, 0, 0),  # a netmon before nfs_moved_tx
        ("kworker", 1100, 0, 0, 1000, 0, 0),  # moved the player's reads
    ]
    start = int(START.timestamp()) + 600

    def nullable(n):
        return f"CAST({'NULL' if n is None else n}, 'Nullable(Int64)')"

    fake = " UNION ALL ".join(
        f"SELECT toDateTime64({start}, 6, 'UTC') AS ts, 'pi-a' AS host,"
        f" '{comm}' AS comm, toInt64({pid}) AS pid, 1.0 AS scale,"
        f" toInt64(0) AS tcp_tx, toInt64({rx}) AS tcp_rx, toInt64(0) AS udp_tx,"
        f" toInt64(0) AS udp_rx, toInt64({read}) AS nfs_read,"
        f" toInt64({write}) AS nfs_write, {nullable(fetched)} AS nfs_fetched,"
        f" {nullable(sent)} AS nfs_sent, {nullable(rx)} AS nfs_tcp_rx,"
        f" {nullable(0)} AS nfs_tcp_tx, {nullable(moved)} AS nfs_moved_rx,"
        f" {nullable(None if moved is None else 0)} AS nfs_moved_tx"
        for pid, (comm, rx, read, fetched, moved, write, sent) in enumerate(rows)
    )
    got = [
        (r["comm"], r["sent"], r["received"])
        for r in query(sql.replace(view, f"({fake})"))
    ]
    check_eq(
        "top processes: each byte once, ranked by it",
        got,
        [
            ("cache", 0, 0),
            ("browser", 0, 1500),
            ("writer", 1200, 0),
            ("player", 0, 1000),
            ("before", 0, 0),
            ("kworker", 0, 100),
        ],
    )


def ranked_rows(series):
    """Three hours of pi-a reports from START, as a subquery in
    netmon.traffic_live's place. A series is (comm, uid, its bytes per
    counter in each hour): a number, None for no report that hour, or NULL
    for a report without the counters netmon may lack."""
    start = int(START.timestamp())
    rows = []
    for comm, uid, hours in series:
        for h, n in enumerate(hours):
            if n is None:
                continue
            later = "NULL" if n is NULL else str(n)  # nfs_fetched and nfs_sent
            rows.append(
                f"SELECT toDateTime64({start + 600 + 3600 * h}, 6, 'UTC') AS ts,"
                f" 'pi-a' AS host, '{comm}' AS comm, toInt64({uid}) AS uid,"
                " 1.0 AS scale,"
                + ", ".join(
                    f"toInt64({0 if n is NULL else n}) AS {c}"
                    for c in COUNTERS
                    if c not in LATER
                )
                + "".join(f", CAST({later}, 'Nullable(Int64)') AS {c}" for c in LATER)
            )
    return "(" + " UNION ALL ".join(rows) + ")"


LATER = (
    "nfs_fetched",
    "nfs_sent",
    "nfs_tcp_tx",
    "nfs_tcp_rx",
    "nfs_moved_tx",
    "nfs_moved_rx",
)
NULL = object()  # ranked_rows: a report without LATER


def check_top10(dash):
    """Each top-10 panel draws the 10 series with the most bytes over the
    whole range, ties at 10th broken by name, with every report each had,
    zeros too, and none that moved nothing. Series differ from hour to
    hour, so ranking by an hour's bytes, a peak, an average or within each
    hour fails, and names run against the totals."""
    shapes = [  # totals 200, 90, 87, 84, 81, 78, 75, 72, 70, 60 | 60, 59, 58, 3, 0
        ("late", [None, None, 200]),  # the most, all in the last hour
        ("steady_a", [30] * 3),
        ("steady_b", [29] * 3),
        ("steady_c", [28] * 3),
        ("steady_d", [27] * 3),
        ("steady_e", [26] * 3),
        ("even", [25] * 3),
        ("steady_f", [24] * 3),
        ("gap", [35, 0, 35]),  # its report that moved nothing is still drawn
        ("tie_a", [20] * 3),
        ("tie_b", [20] * 3),
        ("spike", [0, 0, 59]),  # a higher peak than most, but less in all
        ("brief", [58, None, None]),  # a higher average, but less in all
        ("a_small", [1] * 3),
        ("zero", [0] * 3),
    ]
    reported = {c: {h for h, n in enumerate(v) if n is not None} for c, v in shapes}
    few = [("b1", [3] * 3), ("b2", [2] * 3), ("b3", [1] * 3), ("zero", [0] * 3)]
    few.append(("nulls", [NULL] * 3))  # NFS panels: nothing; the rest: zero
    cases = {
        "fifteen": (shapes, {c: reported[c] for c, _ in shapes[:10]}),
        "three": (few, dict.fromkeys(("b1", "b2", "b3"), {0, 1, 2})),
    }
    start = START.replace(tzinfo=None)  # the panels' times are UTC
    for panel in dash["panels"]:
        title, sql = panel["title"], panel["targets"][0]["rawSql"]
        if panel["type"] != "timeseries" or "netmon.traffic_live" not in sql:
            continue  # the router's has no top 10
        by_uid = "toString(uid)" in sql
        for case, (shaped, want) in cases.items():
            order = sorted(c for c, _ in shaped)  # uids in the names' order
            series = [(c, 100 + order.index(c), v) for c, v in shaped]
            if by_uid:
                want = {str(100 + order.index(c)): hours for c, hours in want.items()}
            rows = query(sql.replace("netmon.traffic_live", ranked_rows(series)))
            key = "toString(uid)" if by_uid else "comm"
            got = {}
            for r in rows:
                at = dt.datetime.fromisoformat(r["time"])
                hour = (at - start) // dt.timedelta(hours=1)
                got.setdefault(r[key], set()).add(hour)
            check_eq(f"{title}: top 10 of {case}, each with its hours", got, want)
            times = [r["time"] for r in rows]
            check_eq(f"{title}: {case} in time order", times, sorted(times))


def check_bucket_rates(dash):
    """Grafana picks 15 s buckets for a 6-hour view on many screens. Over a
    steady rate reported every 10 s, each rate panel must draw a flat line
    at every bucket width, not alternate between 2/3 and 4/3 of it."""
    start = int(START.timestamp())
    steady = (  # an hour of reports, 1,000 bytes per counter each
        f"SELECT toDateTime64({start} + 10 * (i + 1), 6, 'UTC') AS ts,"
        " 'pi-a' AS host, 'p' AS comm, 0 AS uid, 1.0 AS scale,"
        + ", ".join(f"toInt64(1000) AS {c}" for c in COUNTERS)
        + " FROM (SELECT arrayJoin(range(360)) AS i)"
    )
    for panel in dash["panels"]:
        if panel["type"] != "timeseries":
            continue
        sql = panel["targets"][0]["rawSql"].replace(
            "netmon.traffic_live", f"({steady})"
        )
        if "netmon.router_live" in sql:
            for name, rows in ROUTER_STEADY.items():
                router = sql.replace("netmon.router_live", f"({rows(start)})")
                check_flat(f"{panel['title']}, {name}", router)
            # A day's gap: its average from the range's start, not before.
            gap = sql.replace("netmon.router_live", f"({ROUTER_LONG_GAP(start)})")
            for interval in (10, 60):
                series = {}
                for r in query(gap, interval):
                    at = dt.datetime.fromisoformat(r["time"])
                    series.setdefault(r["port"], []).append((at, r["bytes_per_s"]))
                check_eq(
                    f"{panel['title']}, a day unread, at {interval} s: from the"
                    " range's start, at the rate",
                    {
                        p: (v[0][0], {rate for _, rate in v[:-1]})
                        for p, v in series.items()
                    },
                    {
                        f"pi-a {d}": (START.replace(tzinfo=None), {100.0})
                        for d in ("sent", "received")
                    },
                )
        else:
            check_flat(panel["title"], sql)


# The same steady rate from a router's port: 100 B/s, read every 10 s.
ROUTER_STEADY = {
    # An agent that refreshes its counters every 3 s: reads of 9 and 12 s.
    "3 s refreshes": lambda start: (
        f"SELECT toDateTime64({start} + 10 * (i + 1), 6, 'UTC') AS ts,"
        " 'r' AS router, 'eth1' AS port, CAST('pi-a', 'Nullable(String)') AS device,"
        " toInt32(10) AS interval_s,"
        " toInt64(300 * (intDiv(10 * (i + 1), 3) - intDiv(10 * i, 3))) AS rx_bytes,"
        " rx_bytes AS tx_bytes, toInt64(1) AS rx_packets, rx_packets AS tx_packets"
        " FROM (SELECT arrayJoin(range(360)) AS i)"
    ),
    # Every fourth read missed, so the next holds 20 s.
    "missed reads": lambda start: (
        f"SELECT toDateTime64({start} + 10 * (i + 1), 6, 'UTC') AS ts,"
        " 'r' AS router, 'eth1' AS port, CAST('pi-a', 'Nullable(String)') AS device,"
        " toInt32(if(i % 4 = 1, 20, 10)) AS interval_s,"
        " toInt64(interval_s * 100) AS rx_bytes, rx_bytes AS tx_bytes,"
        " toInt64(1) AS rx_packets, rx_packets AS tx_packets"
        " FROM (SELECT arrayJoin(range(360)) AS i) WHERE i % 4 != 0"
    ),
}

# The same port's first read after a day unread, the router up all along (its
# SNMP off, say), 20 minutes into the hour; then every 10 s to its end.
ROUTER_LONG_GAP = lambda start: (  # noqa: E731
    f"SELECT toDateTime64({start} + 1200 + 10 * i, 6, 'UTC') AS ts,"
    " 'r' AS router, 'eth1' AS port, CAST('pi-a', 'Nullable(String)') AS device,"
    " toInt32(if(i = 0, 86400 + 1200, 10)) AS interval_s,"
    " toInt64(interval_s * 100) AS rx_bytes, rx_bytes AS tx_bytes,"
    " toInt64(intDiv(interval_s, 10)) AS rx_packets, rx_packets AS tx_packets"
    " FROM (SELECT arrayJoin(range(241)) AS i)"
)


def check_flat(title, sql):
    """sql draws one flat line a series at every bucket width."""
    seen = set()
    for interval in (10, 15, 20, 60):
        series = {}  # by label: the router's has sent and received
        for r in query(sql, interval):
            label = tuple(v for k, v in r.items() if k not in ("time", "bytes_per_s"))
            series.setdefault(label, []).append(r["bytes_per_s"])
        rates = [rate for v in series.values() for rate in v[1:-1]]  # whole
        check_eq(f"{title}: flat at {interval} s buckets", len(set(rates)), 1)
        seen |= set(rates)
    check_eq(f"{title}: the same rate at every width", len(seen), 1)


def check_router_heatmap(dash):
    """The router heatmap over a steady hour: pi-a's processes receive and
    send 200 B/s, 50 of it over loopback, and its port carries the other
    150, with headers, as each of ROUTER_STEADY's agents counts it. Every
    fifth minute nothing moves over loopback, and netmon writes no row for
    it. Every whole minute is 100%, at any bucket width."""
    start = int(START.timestamp())
    quiet = "intDiv(10 * (i + 1), 60) % 5 = 2"  # minutes without loopback
    steady = (
        f"SELECT toDateTime64({start} + 10 * (i + 1), 6, 'UTC') AS ts,"
        f" 'pi-a' AS host, 1.0 AS scale, toInt64(if({quiet}, 750, 1000)) AS tcp_rx,"
        " tcp_rx AS udp_rx, tcp_rx AS tcp_tx, tcp_rx AS udp_tx"
        " FROM (SELECT arrayJoin(range(360)) AS i)"
    )
    loopback = (
        f"SELECT toDateTime64({start} + 10 * (i + 1), 6, 'UTC') AS ts,"
        " 'pi-a' AS host, 'lo' AS interface, toInt64(66 * 2 + 500) AS rx_bytes,"
        " toInt64(2) AS rx_packets, rx_bytes AS tx_bytes, rx_packets AS tx_packets"
        f" FROM (SELECT arrayJoin(range(360)) AS i) WHERE NOT {quiet}"
    )
    (panel,) = (
        p
        for p in dash["panels"]
        if "netmon.router_live" in str(p) and p["type"] == "heatmap"
    )
    sql = panel["targets"][0]["rawSql"].replace("netmon.traffic_live", f"({steady})")
    sql = sql.replace("netmon.interfaces_live", f"({loopback})")

    def port(rows):
        """150 B/s of payload, and 70 B of headers a packet of 100 B of it."""
        return (
            "SELECT ts, router, port, device, interval_s,"
            " toInt64(b * 3 / 2 + 70 * intDiv(b, 100)) AS rx_bytes,"
            " toInt64(intDiv(b, 100)) AS rx_packets,"
            " rx_bytes AS tx_bytes, rx_packets AS tx_packets"
            " FROM (SELECT ts, router, port, device, interval_s, rx_bytes AS b"
            f" FROM ({rows(start)}))"
        )

    def cells(rows, interval):
        got = {}
        for r in query(sql.replace("netmon.router_live", f"({port(rows)})"), interval):
            at = dt.datetime.fromisoformat(r["time"]).replace(tzinfo=dt.UTC)
            got.setdefault(r["row"], []).append((at, round(r["accounted"], 9)))
        return got

    for name, rows in ROUTER_STEADY.items():
        for interval in (10, 15, 60):
            # 61 minutes: the hour's, and the one its last read starts.
            check_eq(
                f"{panel['title']}, {name}, at {interval} s: 100% each whole minute",
                {
                    row: (len(v), {a for _, a in v[1:-1]})
                    for row, v in cells(rows, interval).items()
                },
                {"pi-a received": (61, {1.0}), "pi-a sent": (61, {1.0})},
            )
    # A read after two missed, 10 s into the range: none of it before.
    edge = lambda start: (  # noqa: E731
        f"SELECT toDateTime64({start} + 10 * (i + 1), 6, 'UTC') AS ts,"
        " 'r' AS router, 'eth1' AS port, CAST('pi-a', 'Nullable(String)') AS device,"
        " toInt32(if(i = 0, 30, 10)) AS interval_s,"
        " toInt64(interval_s * 100) AS rx_bytes, rx_bytes AS tx_bytes,"
        " toInt64(intDiv(interval_s, 10)) AS rx_packets, rx_packets AS tx_packets"
        " FROM (SELECT arrayJoin(range(360)) AS i)"
    )
    check_eq(
        f"{panel['title']}, reads missed before the range: no cell before it",
        {row: (v[0][0], len(v)) for row, v in cells(edge, 10).items()},
        {"pi-a received": (START, 61), "pi-a sent": (START, 61)},
    )
    # After a day unread, the buckets the read covers stay blank: when the
    # port moved its bytes isn't known.
    for interval, step in ((10, 60), (600, 600)):
        first = START + dt.timedelta(seconds=(1200 // step + 1) * step)
        n = (3600 - (1200 // step + 1) * step) // step + 1
        check_eq(
            f"{panel['title']}, a day unread, at {interval} s: blank till the read",
            {
                row: (v[0][0], len(v), {a for _, a in v})
                for row, v in cells(ROUTER_LONG_GAP, interval).items()
            },
            {"pi-a received": (first, n, {1.0}), "pi-a sent": (first, n, {1.0})},
        )


def check_live_edge(dash):
    """The router panels at the live edge, now() a minute's start, with rows
    every 10 s: the newest bucket, which the router's rows or netmon's may
    hold only part of, shows once both hold all of it, and no later,
    whichever side is behind; unless one has stopped, which leaves the rest
    showing (red). 100% each minute, and one rate for the port."""
    now = int(START.timestamp()) + 7200
    base = now - 1800

    def rows(end):  # every 10 s from base to end
        return (
            f"FROM (SELECT toDateTime64({base} + 10 * i, 6, 'UTC') AS ts"
            " FROM (SELECT arrayJoin(range(200)) AS i))"
            f" WHERE ts <= toDateTime({end})"
        )

    # netmon's last row, the router's: the newest minute of the heatmap,
    # and the newest 30 s of "Router ports", to show.
    cases = {
        "both a bucket's first 10 s in": (now, now, now - 60, now - 30),
        "both at a bucket's end": (now - 10, now - 10, now - 60, now - 30),
        "netmon a minute behind": (now - 60, now, now - 120, now - 30),
        "the router a minute behind": (now, now - 60, now - 120, now - 90),
        "netmon stopped": (now - 600, now, now, now - 30),
    }
    for case, (netmon_end, router_end, *newest) in cases.items():
        steady = (
            "SELECT ts, 'pi-a' AS host, 1.0 AS scale, toInt64(1000) AS tcp_rx,"
            f" tcp_rx AS udp_rx, tcp_rx AS tcp_tx, tcp_rx AS udp_tx {rows(netmon_end)}"
        )
        loopback = (
            "SELECT ts, 'pi-a' AS host, 'lo' AS interface,"
            " toInt64(66 * 2 + 500) AS rx_bytes, toInt64(2) AS rx_packets,"
            f" rx_bytes AS tx_bytes, rx_packets AS tx_packets {rows(netmon_end)}"
        )
        port = (
            "SELECT ts, 'r' AS router, 'eth1' AS port,"
            " CAST('pi-a', 'Nullable(String)') AS device, toInt32(10) AS interval_s,"
            " toInt64(1500 + 70 * 15) AS rx_bytes, toInt64(15) AS rx_packets,"
            f" rx_bytes AS tx_bytes, rx_packets AS tx_packets {rows(router_end)}"
        )
        for panel in dash["panels"]:
            sql = panel["targets"][0]["rawSql"]
            if "netmon.router_live" not in sql:
                continue
            heatmap = panel["type"] == "heatmap"
            sql = sql.replace("netmon.traffic_live", f"({steady})")
            sql = sql.replace("netmon.interfaces_live", f"({loopback})")
            sql = sql.replace("netmon.router_live", f"({port})")
            sql = sql.replace("now()", f"toDateTime({now})")
            sql = sql.replace("$__fromTime", f"toDateTime({base})")
            sql = re.sub(
                r"\$__timeFilter\((\w+)\)",
                rf"\1 >= toDateTime({base}) AND \1 <= toDateTime({now + 5})",
                sql,
            )
            got = query(sql, 30)
            title = f"{panel['title']}, {case}"
            last = max(dt.datetime.fromisoformat(r["time"]) for r in got)
            last = int(last.replace(tzinfo=dt.UTC).timestamp())
            want = newest[0] if heatmap else newest[1]
            check_eq(f"{title}: the newest bucket shown", last - now, want - now)
            if heatmap and case == "netmon stopped":
                continue  # red since
            values = {r.get("accounted", r.get("bytes_per_s")) for r in got}
            want = {1.0} if heatmap else {(1500 + 70 * 15) / 10}
            check_eq(f"{title}: every bucket whole", values, want)


def check_alerts():
    """Each alert query must give Grafana one number per row, labelled by
    its string columns, or the rule cannot evaluate."""
    import yaml

    path = ROOT / "grafana/provisioning/alerting/netmon-rules.yaml"
    groups = yaml.safe_load(path.read_text())["groups"]
    for rule in (rule for group in groups for rule in group["rules"]):
        query_step, threshold = rule["data"]
        rows = query(query_step["model"]["rawSql"])
        title = rule["title"]
        if rule["uid"] == "netmon-host-silent":
            check_eq(
                f"{title}: hosts", sorted(r["host"] for r in rows), ["pi-a", "pi-b"]
            )
            # Pending 8m at 2m a check: it fires on the 5th failed check.
            group = next(g for g in groups if rule in g["rules"])
            minutes = int(rule["for"].removesuffix("m"))
            every = int(group["interval"].removesuffix("m"))
            check_eq(f"{title}: checks before it fires", minutes // every + 1, 5)
        if rule["uid"] == "netmon-converter-behind":
            check_eq(f"{title}: rows", len(rows), 1)
        if rule["uid"] == "netmon-high-traffic":
            limit = threshold["model"]["conditions"][0]["evaluator"]["params"][0]
            check_high_traffic(title, query_step["model"]["rawSql"], limit)
        for row in rows:
            kinds = sorted(type(v).__name__ for v in row.values())
            numbers = [k for k in kinds if k in ("int", "float")]
            if len(numbers) != 1 or set(kinds) - {"int", "float", "str"}:
                sys.exit(f"FAIL: {title}: row {row} is not one number and labels")
        check_eq(f"{title}: threshold step", threshold["model"]["expression"], "A")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in (
        "load",
        "check",
        "convert",
        "maintain",
        "stray",
    ):
        sys.exit(__doc__)
    test_dir = Path(sys.argv[2])
    if sys.argv[1] == "load":
        load(test_dir)
    START = dt.datetime.fromisoformat((test_dir / "start").read_text())
    if sys.argv[1] == "load":
        convert(test_dir, HOURS - 1)  # the last hour stays raw
        old_hour(test_dir)
        spoil_converted(test_dir)
        spoil_unlisted(test_dir)
        yesterday_flat(test_dir)
    elif sys.argv[1] == "convert":
        convert(test_dir, HOURS)
    elif sys.argv[1] == "maintain":
        maintain(test_dir)
    elif sys.argv[1] == "stray":
        stray(test_dir)
    else:
        check(test_dir)
