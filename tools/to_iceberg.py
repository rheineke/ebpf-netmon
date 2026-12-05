"""Append netmon's raw hourly JSON-lines files to an Iceberg table.

  python3 tools/to_iceberg.py --raw DIR --warehouse DIR [--catalog URI]
  python3 tools/to_iceberg.py --maintain --warehouse DIR [--catalog URI]

Reads each RAW/.../YYYY-MM-DD/HH.jsonl from the last --days days whose UTC
hour has ended, and loads it into netmon.traffic in WAREHOUSE, as Parquet
partitioned by day; each HH.interfaces.jsonl, the interfaces' counters,
into netmon.interfaces; and each HH.router.jsonl, a router's port counters
(tools/router_poll.py), into netmon.router. RAW may hold several hosts'
files, e.g. RAW/HOST/.... The raw files are left as they are.

A file is loaded again when it has more rows than the table holds for its
host and hour, so an hour copied before it was complete (a NAS that was
down) is replaced once the rest arrives. Each run commits one transaction
per UTC day, so memory stays bounded after a long outage, and a crash loads
all of a day's hours or none. A file that arrives after its hour has left
the --days window is reported, not loaded; rerun with a larger --days to
load it. Run one converter per warehouse.

The catalog, which points at the table's current metadata, is a SQLite file
in the warehouse unless --catalog names a SQLAlchemy URI, such as
postgresql+psycopg2://netmon@/netmon?host=/var/run/postgresql for a local
PostgreSQL (scripts/install_postgres.sh). A catalog without the table
adopts the newest metadata in the warehouse, so changing the URI moves the
table to the new catalog. The old catalog then refuses to run.

--maintain, run daily, compacts each finished day into one Parquet file,
expires snapshots older than --keep-days (2), and deletes files no
remaining snapshot uses. Time travel works back --keep-days. Every query
reads the metadata, which lists each snapshot kept, so keep few: with four
weeks' (about 900), each read of the table spent 0.1-0.2 s on it on a Pi 4,
and 0.02 s with a day's.

Runs take turns through a lock file (--lock), and a run that stops partway
leaves a marker on this machine's disk (--marker), so the next one deletes
the metadata it wrote but never committed. Only main() does these; call
convert() and maintain() only while no other run can.

Exits 0 when done, 1 when it refuses to run (it says why), 2 for bad
arguments, and 66 (EX_NOINPUT) when it skipped raw files it couldn't read,
after loading the rest.
"""

import argparse
import dataclasses
import datetime as dt
import fcntl
import json
import os
import re
import socket
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

import pyarrow as pa
import pyarrow.compute as pc
from pyiceberg.catalog.sql import SqlCatalog
from pyiceberg.exceptions import NoSuchTableError
from pyiceberg.expressions import And, EqualTo, GreaterThanOrEqual, LessThan
from pyiceberg.partitioning import PartitionField, PartitionSpec
from pyiceberg.schema import Schema
from pyiceberg.transforms import DayTransform
from pyiceberg.types import (
    DoubleType,
    IntegerType,
    LongType,
    NestedField,
    StringType,
    TimestamptzType,
)

TABLE = "netmon.traffic"
COUNTERS = ["tcp_tx", "tcp_rx", "udp_tx", "udp_rx", "nfs_read", "nfs_write"]
# Counters added once tables existed, which Iceberg adds only as optional
# columns (add_columns): null for rows from a netmon without them.
LATER_COUNTERS = [
    "nfs_fetched",
    "nfs_sent",
    "nfs_tcp_tx",
    "nfs_tcp_rx",
    "nfs_moved_tx",
    "nfs_moved_rx",
]

SCHEMA = Schema(
    NestedField(1, "ts", TimestamptzType(), required=True),
    NestedField(2, "host", StringType(), required=True),
    NestedField(3, "interval_s", IntegerType(), required=True),
    NestedField(4, "pid", LongType(), required=True),
    NestedField(5, "uid", LongType(), required=True),
    NestedField(6, "comm", StringType(), required=True),
    *(
        NestedField(7 + i, name, LongType(), required=True)
        for i, name in enumerate(COUNTERS)
    ),
    NestedField(13, "scale", DoubleType(), required=True),
    *(
        NestedField(14 + i, name, LongType(), required=False)
        for i, name in enumerate(LATER_COUNTERS)
    ),
)
SPEC = PartitionSpec(
    PartitionField(source_id=1, field_id=1000, transform=DayTransform(), name="day")
)
ARROW_SCHEMA = pa.schema(
    [
        pa.field("ts", pa.timestamp("us", tz="UTC"), nullable=False),
        pa.field("host", pa.string(), nullable=False),
        pa.field("interval_s", pa.int32(), nullable=False),
        pa.field("pid", pa.int64(), nullable=False),
        pa.field("uid", pa.int64(), nullable=False),
        pa.field("comm", pa.string(), nullable=False),
        *(pa.field(name, pa.int64(), nullable=False) for name in COUNTERS),
        pa.field("scale", pa.float64(), nullable=False),
        *(pa.field(name, pa.int64(), nullable=True) for name in LATER_COUNTERS),
    ]
)
# What each network interface moved in a report, headers and all.
IFACE_COUNTERS = ["rx_bytes", "rx_packets", "tx_bytes", "tx_packets"]
IFACE_SCHEMA = Schema(
    NestedField(1, "ts", TimestamptzType(), required=True),
    NestedField(2, "host", StringType(), required=True),
    NestedField(3, "interval_s", IntegerType(), required=True),
    NestedField(4, "interface", StringType(), required=True),
    *(
        NestedField(5 + i, name, LongType(), required=True)
        for i, name in enumerate(IFACE_COUNTERS)
    ),
)
IFACE_ARROW_SCHEMA = pa.schema(
    [
        pa.field("ts", pa.timestamp("us", tz="UTC"), nullable=False),
        pa.field("host", pa.string(), nullable=False),
        pa.field("interval_s", pa.int32(), nullable=False),
        pa.field("interface", pa.string(), nullable=False),
        *(pa.field(name, pa.int64(), nullable=False) for name in IFACE_COUNTERS),
    ]
)
# What each router port moved between reads (tools/router_poll.py), as the
# router counts it: rx is what the device on the port sent. device is the
# name given to the port, if any.
ROUTER_SCHEMA = Schema(
    NestedField(1, "ts", TimestamptzType(), required=True),
    NestedField(2, "host", StringType(), required=True),
    NestedField(3, "interval_s", IntegerType(), required=True),
    NestedField(4, "router", StringType(), required=True),
    NestedField(5, "port", StringType(), required=True),
    NestedField(6, "device", StringType(), required=False),
    *(
        NestedField(7 + i, name, LongType(), required=True)
        for i, name in enumerate(IFACE_COUNTERS)
    ),
)
ROUTER_ARROW_SCHEMA = pa.schema(
    [
        pa.field("ts", pa.timestamp("us", tz="UTC"), nullable=False),
        pa.field("host", pa.string(), nullable=False),
        pa.field("interval_s", pa.int32(), nullable=False),
        pa.field("router", pa.string(), nullable=False),
        pa.field("port", pa.string(), nullable=False),
        pa.field("device", pa.string(), nullable=True),
        *(pa.field(name, pa.int64(), nullable=False) for name in IFACE_COUNTERS),
    ]
)


@dataclasses.dataclass(frozen=True)
class Kind:
    """A table, and its raw files: RAW/.../YYYY-MM-DD/HH plus suffix."""

    table: str
    suffix: str
    schema: Schema
    arrow: pa.Schema
    defaults: dict  # for fields that rows from older versions of netmon lack

    @property
    def name(self):
        return self.table.partition(".")[2]


TRAFFIC = Kind(
    TABLE,
    ".jsonl",
    SCHEMA,
    ARROW_SCHEMA,
    # NFS counters came later; rows without the later ones are null there.
    dict.fromkeys(COUNTERS, 0) | dict.fromkeys(LATER_COUNTERS),
)
INTERFACES = Kind(
    "netmon.interfaces", ".interfaces.jsonl", IFACE_SCHEMA, IFACE_ARROW_SCHEMA, {}
)
ROUTER = Kind(
    "netmon.router",
    ".router.jsonl",
    ROUTER_SCHEMA,
    ROUTER_ARROW_SCHEMA,
    {"device": None},
)
KINDS = (TRAFFIC, INTERFACES, ROUTER)


# The services own these directories (RuntimeDirectory and StateDirectory).
LOCK = "/run/netmon-iceberg/lock"  # only its user (or root) can write there
MARKER = "/var/lib/netmon-iceberg/iceberg-run.json"  # local, kept across reboots
SKIPPED_STATUS = os.EX_NOINPUT  # 66: skipped raw files it couldn't read
COMPACT_MAX_ROWS = 1_000_000  # bigger days stay as they are, to bound memory
# NNNNN-UUID.metadata.json, numbered from 00000 by each commit.
METADATA_NAME = re.compile(r"(\d+)-.+\.metadata\.json")


def local_path(uri):
    """file:///a%20b/c or /a b/c -> Path('/a b/c'), resolved."""
    return Path(urllib.parse.unquote(urllib.parse.urlparse(uri).path)).resolve()


def metadata_files(warehouse, kind=TRAFFIC):
    """{path: version} of the table's metadata files in the warehouse."""
    metadata = Path(warehouse).resolve() / "netmon" / kind.name / "metadata"
    files = {}
    for path in metadata.glob("*.metadata.json"):
        if match := METADATA_NAME.fullmatch(path.name):
            files[path] = int(match[1])
    return files


def complete(path):
    """Whether a metadata file parses and its current snapshot's manifest
    list exists. A run that stops partway through a commit can leave one
    that doesn't. Read errors are raised, not taken as incomplete."""
    try:
        metadata = json.loads(path.read_text())
    except ValueError:
        return False
    current = metadata.get("current-snapshot-id")
    if current in (None, -1):
        return True  # a new table, without snapshots
    for snapshot in metadata.get("snapshots", []):
        if snapshot.get("snapshot-id") == current:
            return local_path(snapshot["manifest-list"]).exists()
    return False


def newest_metadata(warehouse, kind=TRAFFIC):
    """The table's newest complete metadata file in the warehouse, or None."""
    files = sorted(metadata_files(warehouse, kind).items(), key=lambda f: (f[1], f[0]))
    return next((path for path, _ in reversed(files) if complete(path)), None)


def storage_time(folder):
    """Now, by the clock of the machine storing folder (a NAS)."""
    with tempfile.NamedTemporaryFile(dir=folder) as probe:
        return Path(probe.name).stat().st_mtime


def mark_run(marker, warehouse, table):
    """Notes, while a run of main() loads or maintains, the warehouse, the
    metadata file it started from and when, so the next run can tell that
    it stopped partway, even across a reboot."""
    warehouse = Path(warehouse).resolve()
    run = {"warehouse": str(warehouse), "start": table.metadata_location}
    run["started"] = storage_time(local_path(table.metadata_location).parent)
    # Whole and on disk before the run writes anything, even if power fails.
    temp = Path(f"{marker}.tmp")
    with open(temp, "w") as f:
        f.write(json.dumps(run))
        f.flush()
        os.fsync(f.fileno())
    temp.replace(marker)
    folder = os.open(temp.parent, os.O_RDONLY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


def recover(warehouse, catalog_uri, marker, kind=TRAFFIC):
    """If the last run on this machine stopped partway, deletes the metadata
    files it wrote after its last commit: the catalog never took them, and
    their rows load again from the raw files. Only when this catalog has
    moved on only from where that run started, so an older copy of it is
    left to open_table() to refuse."""
    warehouse = Path(warehouse).resolve()
    try:
        run = json.loads(Path(marker).read_text())
    except FileNotFoundError:
        return
    except ValueError:
        run = {}
    if run.get("warehouse") != str(warehouse) or not {"start", "started"} <= run.keys():
        return
    table = load_table(open_catalog(warehouse, catalog_uri), kind)
    if table is None:
        return
    current = local_path(table.metadata_location)
    history = {current} | {
        local_path(entry.metadata_file) for entry in table.metadata.metadata_log
    }
    files = metadata_files(warehouse, kind)
    if local_path(run["start"]) not in history or current not in files:
        return
    for path, version in files.items():
        if version > files[current] and path.stat().st_mtime >= run["started"]:
            print(f"deleting uncommitted {path}")
            path.unlink()
    Path(marker).unlink()


def load_table(catalog, kind=TRAFFIC):
    """The catalog's table, or None if it has none. Exits if its metadata
    file is gone, as when another catalog took the table over long ago."""
    try:
        return catalog.load_table(kind.table)
    except NoSuchTableError:
        return None
    except FileNotFoundError as e:
        sys.exit(
            f"{e.filename or e}: this catalog's metadata is gone; another catalog"
            f" has the table. Remove {kind.table} from this catalog to adopt it."
        )


def open_catalog(warehouse, catalog_uri=None):
    catalog = SqlCatalog(
        "netmon",
        uri=catalog_uri or f"sqlite:///{warehouse / 'catalog.db'}",
        warehouse=warehouse.as_uri(),
    )
    catalog.create_namespace_if_not_exists("netmon")
    return catalog


def open_table(warehouse, catalog_uri=None, kind=TRAFFIC):
    warehouse = Path(warehouse).resolve()
    if warehouse.as_uri() != f"file://{warehouse}":
        # pyiceberg would write to a folder named with the escapes, e.g. a%20b.
        sys.exit(f"{warehouse}: use a warehouse path without spaces or %")
    warehouse.mkdir(parents=True, exist_ok=True)
    catalog = open_catalog(warehouse, catalog_uri)
    # Not create_table_if_not_exists: it writes a metadata file even when the
    # table exists.
    if table := load_table(catalog, kind):
        files = metadata_files(warehouse, kind)
        metadata = newest_metadata(warehouse, kind)
        current = files.get(local_path(table.metadata_location), -1)
        if metadata and files[metadata] > current:
            sys.exit(
                f"{metadata} is newer than {table.metadata_location}, which"
                f" this catalog has: another catalog has committed since."
                f" Remove {kind.table} from this catalog to adopt it."
            )
        return table
    metadata = newest_metadata(warehouse, kind)
    if metadata:
        print(f"adopting {metadata}")
        return catalog.register_table(kind.table, metadata.as_uri())
    return catalog.create_table(kind.table, schema=kind.schema, partition_spec=SPEC)


def add_columns(table, kind=TRAFFIC, on_commit=None):
    """Adds the columns of kind.schema that the table, made by an older
    version, lacks, and calls on_commit(table) after. Like every commit, not
    with the clock behind (check_clock). Returns whether it committed."""
    have = {field.name for field in table.schema().fields}
    missing = [field for field in kind.schema.fields if field.name not in have]
    if not missing:
        return False
    check_clock(table)
    with table.update_schema() as update:
        for field in missing:
            update.add_column(field.name, field.field_type)
    print(f"{kind.table}: added column(s) {', '.join(f.name for f in missing)}")
    if on_commit:
        on_commit(table)
    return True


def hour_of(path, suffix=".jsonl"):
    """RAW/.../2026-10-22/11.jsonl -> 2026-10-22 11:00 UTC, or None. With
    another suffix, 11.interfaces.jsonl say, files without it are None."""
    if not path.name.endswith(suffix):
        return None
    try:
        day = dt.date.fromisoformat(path.parent.name)
        hour = int(path.name.removesuffix(suffix))
        return dt.datetime(day.year, day.month, day.day, hour, tzinfo=dt.UTC)
    except ValueError:
        return None


def first_host(path):
    """The host of a raw file, from its first parseable line."""
    # The kernel cuts process names at 15 bytes, sometimes mid-character.
    with open(path, errors="replace") as f:
        for line in f:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                return row.get("host", socket.gethostname())
    return None


def check_types(row, schema=ARROW_SCHEMA):
    """Raises TypeError unless row's fields fit schema."""
    for field in schema:
        value = row[field.name]  # KeyError if missing
        if value is None and field.nullable:
            ok = True
        elif field.name == "ts" or pa.types.is_integer(field.type):
            bits = 32 if field.type == pa.int32() else 64
            ok = type(value) is int and -(2 ** (bits - 1)) <= value < 2 ** (bits - 1)
        elif pa.types.is_floating(field.type):
            ok = type(value) is float or (type(value) is int and abs(value) < 2**63)
        else:
            ok = isinstance(value, str)
        if not ok:
            raise TypeError(f"{field.name}: {value!r}")


def read_rows(path, kind=TRAFFIC):
    """Parses a raw file, skipping lines cut off by a crash mid-write."""
    rows, bad = [], 0
    with open(path, errors="replace") as f:
        for line in f:
            try:
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise TypeError(f"not an object: {row!r}")
                row.setdefault("host", socket.gethostname())  # before -o had it
                for name, value in kind.defaults.items():
                    row.setdefault(name, value)
                check_types(row, kind.arrow)
                row["ts"] = dt.datetime.fromtimestamp(row["ts"], dt.UTC)
                rows.append(row)
            except (ValueError, KeyError, TypeError, OverflowError, OSError):
                bad += 1
    if bad:
        print(f"{path}: skipped {bad} malformed line(s)", file=sys.stderr)
    return rows


def raw_files(raw, suffix=".jsonl"):
    """RAW's raw files, skipping folders starting with . # or @ (Synology's
    #recycle and @eaDir)."""
    raw = Path(raw)
    for path in sorted(raw.rglob(f"*{suffix}")):
        if not any(part[0] in ".#@" for part in path.relative_to(raw).parts[:-1]):
            yield path


def hour_counts(table, oldest):
    """Rows in the table per (host, hour) from oldest on."""
    scan = table.scan(
        row_filter=GreaterThanOrEqual("ts", oldest.isoformat()),
        selected_fields=("host", "ts"),
    ).to_arrow()
    hours = pa.table(
        {
            "host": scan["host"],
            "hour": pc.floor_temporal(scan["ts"], unit="hour"),
        }
    )
    counts = hours.group_by(["host", "hour"]).aggregate([([], "count_all")])
    return {(r["host"], r["hour"]): r["count_all"] for r in counts.to_pylist()}


def hour_filter(host, start):
    return And(
        EqualTo("host", host),
        GreaterThanOrEqual("ts", start.isoformat()),
        LessThan("ts", (start + dt.timedelta(hours=1)).isoformat()),
    )


def check_clock(table):
    """Exits rather than commit with the clock over a minute behind the
    table's last commit: Iceberg's Java readers, such as the REST catalog,
    refuse a table whose history goes back in time, for weeks."""
    ahead = table.metadata.last_updated_ms / 1000 - time.time()
    if ahead > 60:
        sys.exit(
            f"the table's last commit is {ahead:.0f} s ({ahead / 3600:.1f} h) ahead"
            " of this clock: this clock is behind, or one that was ahead made it."
            " Not committing until this clock passes it."
        )


def late_files(ctimes, newest):
    """Raw files outside the --days window that arrived lately, say from a Pi
    that was away: rsync keeps their old mtimes, but ctime is the arrival.
    Measured from the newest ctime in RAW, by the same (NAS) clock."""
    return [path for path, ctime in ctimes.items() if ctime > newest - 2 * 3600]


def skipped(path, error, on_skip):
    """Reports a raw file that can't be read, which shouldn't stop the rest."""
    print(f"{path}: skipped: {error.strerror or error}", file=sys.stderr)
    if on_skip:
        on_skip(path)


def load_day(table, paths, counts, on_skip=None, kind=TRAFFIC):
    """Loads one day's files, in one transaction. Returns rows added."""
    hours = {}  # (host, hour) -> {row's values: row}
    loaded = []
    for path, start in paths:
        # A file has one host unless the machine was renamed mid-hour.
        try:
            rows = read_rows(path, kind)
        except OSError as e:  # gone since the listing
            skipped(path, e, on_skip)
            continue
        end = start + dt.timedelta(hours=1)
        if outside := sum(not start <= row["ts"] < end for row in rows):
            print(f"{path}: skipped {outside} row(s) outside its hour", file=sys.stderr)
            rows = [row for row in rows if start <= row["ts"] < end]
        keys = {(row["host"], start) for row in rows}
        if len(rows) <= sum(counts.get(key, 0) for key in keys):
            continue  # the extra lines were malformed
        for row in rows:
            values = tuple(row.get(name) for name in kind.arrow.names)
            hours.setdefault((row["host"], start), {})[values] = row
        loaded.append(path)
    # Two copies of an hour (a renamed Pi's old folder, a backup) share their
    # rows, which count once.
    new = {key: rows for key, rows in hours.items() if len(rows) > counts.get(key, 0)}
    replace = [key for key in new if key in counts]
    if new:
        check_clock(table)
        with table.transaction() as tx:
            for host, start in replace:
                tx.delete(hour_filter(host, start))
            rows = [row for hour in new.values() for row in hour.values()]
            tx.append(pa.Table.from_pylist(rows, schema=kind.arrow))
    for path in loaded:
        print(f"loaded {path}")
    return sum(len(rows) for rows in new.values()) - sum(counts[k] for k in replace)


def convert(
    raw,
    warehouse,
    now=None,
    days=7,
    catalog_uri=None,
    on_commit=None,
    on_skip=None,
    kind=TRAFFIC,
):
    """Loads every finished hour the table lacks rows of. Returns rows added.
    Calls on_commit(table) after each commit, and on_skip(path) for each file
    of the window it can't read."""
    now = now or dt.datetime.now(dt.UTC)
    this_hour = now.replace(minute=0, second=0, microsecond=0)
    oldest = this_hour - dt.timedelta(days=days)
    table = open_table(warehouse, catalog_uri, kind)
    add_columns(table, kind, on_commit)
    counts = hour_counts(table, oldest)
    by_day, too_old, newest = {}, {}, 0  # day -> [(path, hour)]; path -> ctime
    for path in raw_files(raw, kind.suffix):
        start = hour_of(path, kind.suffix)
        if start is None:
            continue  # not a raw file
        if not oldest <= start < this_hour:
            # Only its arrival matters (late_files): a link's own will do.
            try:
                ctime = path.lstat().st_ctime
            except OSError:
                continue  # gone since the listing
            newest = max(newest, ctime)
            if start < oldest:
                too_old[path] = ctime
            continue  # too old, or still being written
        try:
            ctime = path.stat().st_ctime
            # Counting lines is cheap; parse only files that may have new rows.
            host = first_host(path)
            lines = path.read_bytes().count(b"\n")
        except OSError as e:  # unreadable, a dangling link, or just deleted
            skipped(path, e, on_skip)
            continue
        newest = max(newest, ctime)
        if host is None or lines <= counts.get((host, start), 0):
            continue
        by_day.setdefault(start.date(), []).append((path, start))
    if late := late_files(too_old, newest):
        print(
            f"{len(late)} raw file(s) arrived after leaving the {days}-day window,"
            f" such as {late[0]}; load them with --days",
            file=sys.stderr,
        )
    added = 0
    for day in sorted(by_day):
        before = table.metadata_location
        added += load_day(table, by_day[day], counts, on_skip, kind)
        if on_commit and table.metadata_location != before:
            on_commit(table)
    return added


def day_filter(start):
    return And(
        GreaterThanOrEqual("ts", start.isoformat()),
        LessThan("ts", (start + dt.timedelta(days=1)).isoformat()),
    )


def compact(table, before, on_commit=None, kind=TRAFFIC):
    """Rewrites each day before `before` held in several files as one file."""
    files, rows = {}, {}
    for task in table.scan(row_filter=LessThan("ts", before.isoformat())).plan_files():
        day = task.file.partition[0]  # days since 1970-01-01
        files[day] = files.get(day, 0) + 1
        rows[day] = rows.get(day, 0) + task.file.record_count
    days = sorted(
        day for day, n in files.items() if n > 1 and rows[day] <= COMPACT_MAX_ROWS
    )
    for day in days:  # one day at a time, to bound memory
        start = dt.datetime(1970, 1, 1, tzinfo=dt.UTC) + dt.timedelta(days=day)
        rows = table.scan(row_filter=day_filter(start)).to_arrow()
        with table.transaction() as tx:
            tx.delete(day_filter(start))
            tx.append(rows.cast(kind.arrow))
        if on_commit:
            on_commit(table)
    return len(days)


def referenced_files(table):
    """Every file the table's metadata and remaining snapshots use."""
    uris = {table.metadata_location}
    uris |= {entry.metadata_file for entry in table.metadata.metadata_log}
    manifests = {}  # shared by snapshots, so read each once
    for snapshot in table.snapshots():
        uris.add(snapshot.manifest_list)
        for manifest in snapshot.manifests(table.io):
            manifests[manifest.manifest_path] = manifest
    for path, manifest in manifests.items():
        uris.add(path)
        entries = manifest.fetch_manifest_entry(table.io, discard_deleted=False)
        uris |= {entry.data_file.file_path for entry in entries}
    return {local_path(uri) for uri in uris}


def delete_unreferenced(table, before):
    """Deletes files in the table's folder that nothing uses, if older than
    `before`, so a converter run in progress keeps its new files."""
    root = local_path(table.location())
    try:
        keep = referenced_files(table)
    except FileNotFoundError as e:
        sys.exit(f"{root}: not deleting, the metadata names missing {e.filename or e}")
    if missing := [path for path in keep if not path.exists()]:
        sys.exit(f"{root}: not deleting, the metadata names missing {missing[0]}")
    # Compare file times with the clock of the machine storing them (a NAS).
    skew = storage_time(root) - time.time()
    deleted = 0
    for path in root.rglob("*"):
        if (
            path.is_file()
            and path not in keep
            and path.stat().st_mtime < before.timestamp() + skew
        ):
            path.unlink()
            deleted += 1
    return deleted


def maintain(
    warehouse, now=None, keep_days=2, catalog_uri=None, on_commit=None, kind=TRAFFIC
):
    """Compacts, expires and cleans the table; returns what it did. Calls
    on_commit(table) after each commit."""
    now = now or dt.datetime.now(dt.UTC)
    table = open_table(warehouse, catalog_uri, kind)
    check_clock(table)
    add_columns(table, kind, on_commit)  # compact() writes the new schema
    # Expire before compacting, so the snapshot current at the start stays
    # until the next run: a query that began on it can still read its files
    # after the compaction, even when it is older than keep_days (nothing
    # committed for days).
    snapshots = len(table.snapshots())
    table.maintenance.expire_snapshots().older_than(
        now - dt.timedelta(days=keep_days)
    ).commit()
    table = open_table(warehouse, catalog_uri, kind)
    if on_commit:
        on_commit(table)
    expired = snapshots - len(table.snapshots())
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    days = compact(table, today, on_commit, kind)
    table = open_table(warehouse, catalog_uri, kind)
    deleted = delete_unreferenced(table, now - dt.timedelta(days=1))
    return {
        "days compacted": days,
        "snapshots expired": expired,
        "files deleted": deleted,
    }


def main():
    parser = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        epilog="Exit status: 1 refused to run, 2 bad arguments, "
        f"{SKIPPED_STATUS} skipped unreadable raw files.",
    )
    parser.add_argument("--raw", default="/var/lib/netmon/raw")
    parser.add_argument("--warehouse", required=True)
    parser.add_argument(
        "--catalog", help="SQLAlchemy URI of the catalog (default: SQLite in WAREHOUSE)"
    )
    parser.add_argument(
        "--days", type=int, default=7, help="look back this many days (default 7)"
    )
    parser.add_argument(
        "--maintain",
        action="store_true",
        help="compact, expire old snapshots and delete unused files; load nothing",
    )
    parser.add_argument(
        "--keep-days",
        type=int,
        default=2,
        help="with --maintain, keep snapshots this many days (default 2)",
    )
    parser.add_argument(
        "--lock",
        default=LOCK,
        help=f"lock file, so that loads and maintenance take turns (default {LOCK})",
    )
    parser.add_argument(
        "--marker",
        default=MARKER,
        help=f"where a run notes it is going, on local disk (default {MARKER})",
    )
    args = parser.parse_args()
    Path(args.lock).parent.mkdir(parents=True, exist_ok=True)
    lock = open(args.lock, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("waiting for another run to finish", file=sys.stderr, flush=True)
        fcntl.flock(lock, fcntl.LOCK_EX)
    skips = []
    for kind in KINDS:
        run(args, kind, skips)
    if skips:
        # Loaded the rest, but fail the unit so that someone looks: once out
        # of the window, a file is loaded only with a longer --days.
        print(f"{len(skips)} raw file(s) skipped", file=sys.stderr)
        sys.exit(SKIPPED_STATUS)


def marker_for(marker, kind):
    """Each table's run marker: --marker for netmon.traffic, as before there
    were others, and NAME-TABLE.json beside it for the others, such as
    NAME-interfaces.json for netmon.interfaces."""
    if kind is TRAFFIC:
        return marker
    path = Path(marker)
    return str(path.with_name(f"{path.stem}-{kind.name}{path.suffix}"))


def run(args, kind, skips):
    """Loads or maintains one table, under the lock main() holds."""
    marker = marker_for(args.marker, kind)
    recover(args.warehouse, args.catalog, marker, kind)
    table = open_table(args.warehouse, args.catalog, kind)  # exits if it's stale
    Path(marker).parent.mkdir(parents=True, exist_ok=True)
    mark_run(marker, args.warehouse, table)

    # The marker's start must stay in the table's metadata log, which keeps
    # 100 entries, for recover() to act, so move it on with every commit.
    def marked(table):
        mark_run(marker, args.warehouse, table)

    if args.maintain:
        done = maintain(
            args.warehouse,
            keep_days=args.keep_days,
            catalog_uri=args.catalog,
            on_commit=marked,
            kind=kind,
        )
        print(f"{kind.table}: " + ", ".join(f"{n} {what}" for what, n in done.items()))
    else:
        n = convert(
            args.raw,
            args.warehouse,
            days=args.days,
            catalog_uri=args.catalog,
            on_commit=marked,
            on_skip=skips.append,
            kind=kind,
        )
        print(f"added {n} rows to {kind.table}")
    Path(marker).unlink()


if __name__ == "__main__":
    main()
