"""Run netmon while moving known amounts of traffic, then check its counts.

Needs root, a kernel that allows kprobes and tracepoints, and the host's
pids, as netmon reports them: docker run --privileged --pid=host.

Each scenario runs in a process of its own and returns the bytes it moved,
and netmon's TCP and UDP counts for that pid must match them exactly. The
scenarios are the ways a probe can miscount: reads that sleep part way
(MSG_WAITALL), peeks, an IPv6 socket sending to an IPv4 address, splice(),
MPTCP, many threads blocked in the kernel while others move data, and
threads of one process moving data on every CPU at once. A connection to
port 2049, an NFS server's, must count its client's bytes, and no others,
as NFS's TCP too. A row has its process's owner as of its last send or
receive: after a drop to nobody on another CPU, and with no name. Once
reported, an exited process's entry leaves netmon's map; a live one's stays.
netmon mounts tracefs itself in a container, so this test doesn't.
"""

import ctypes
import errno
import fcntl
import glob
import json
import os
import platform
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

# Not the NFS counters: tests/nfs_test.py checks those, and a clone on NFS
# reads this script over NFS.
COUNTERS = ("tcp_tx", "tcp_rx", "udp_tx", "udp_rx", "nfs_tcp_tx", "nfs_tcp_rx")
PARKED = 12  # threads blocked in the kernel at once
ODD_NAME = 'q"b\\\x01z'  # a process name with every byte JSON must escape
SCENARIOS = {}


def scenario(fn):
    SCENARIOS[fn.__name__] = fn
    return fn


def tcp_pair():
    server = socket.create_server(("127.0.0.1", 0))
    client = socket.create_connection(server.getsockname())
    conn, _ = server.accept()
    server.close()
    return client, conn


def send_and_drain(client, conn, total):
    """Sends total bytes from client and reads them all at conn."""

    def send():
        client.sendall(b"x" * total)
        client.close()

    sender = threading.Thread(target=send)
    sender.start()
    got = 0
    while chunk := conn.recv(65536):
        got += len(chunk)
    sender.join()
    conn.close()
    return got


def udp_pair(family=socket.AF_INET):
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    tx = socket.socket(family, socket.SOCK_DGRAM)
    if family == socket.AF_INET6:
        tx.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        return rx, tx, ("::ffff:127.0.0.1", rx.getsockname()[1])
    return rx, tx, rx.getsockname()


@scenario
def tcp():
    client, conn = tcp_pair()
    got = send_and_drain(client, conn, 4 << 20)
    return {"tcp_tx": 4 << 20, "tcp_rx": got}


def own_network():
    """Moves this process to a network namespace of its own, with lo up, if
    it may. Returns whether it did."""
    try:
        os.unshare(os.CLONE_NEWNET)
    except (AttributeError, OSError):
        return False
    siocgifflags, siocsifflags, iff_up = 0x8913, 0x8914, 0x1
    with socket.socket() as s:
        ifreq = struct.pack("16sH22x", b"lo", 0)
        flags = struct.unpack("16sH22x", fcntl.ioctl(s, siocgifflags, ifreq))[1]
        fcntl.ioctl(s, siocsifflags, struct.pack("16sH22x", b"lo", flags | iff_up))
    return True


@scenario
def nfs_port():
    """Both ends of a connection to port 2049: only the client's bytes are
    NFS's, as the client's go to the server's port. Different amounts each
    way, so a swap shows. In a network namespace of its own, where it may,
    as the host may be an NFS server, listening on 2049."""
    own = own_network()
    try:
        server = socket.create_server(("127.0.0.1", 2049))
    except OSError as e:
        if e.errno != errno.EADDRINUSE:
            raise
        return {"skip": "port 2049 is taken, by an NFS server?"}
    client = socket.create_connection(("127.0.0.1", 2049))
    conn, _ = server.accept()
    server.close()
    asked, answered = 3 << 20, 1 << 20

    def answer():
        got = 0
        while got < asked:
            got += len(conn.recv(65536))
        conn.sendall(b"r" * answered)
        conn.close()

    server_thread = threading.Thread(target=answer)
    server_thread.start()
    client.sendall(b"q" * asked)
    got = 0
    while chunk := client.recv(65536):
        got += len(chunk)
    server_thread.join()
    client.close()
    return {
        "tcp_tx": asked + answered,
        "tcp_rx": asked + got,
        "nfs_tcp_tx": asked,
        "nfs_tcp_rx": got,
        "own_network": own,  # so not over the host's lo
    }


@scenario
def udp():
    rx, tx, to = udp_pair()
    for _ in range(200):
        tx.sendto(b"y" * 1000, to)
        rx.recv(2000)
    return {"udp_tx": 200_000, "udp_rx": 200_000}


@scenario
def tcp_waitall():
    """One recv(MSG_WAITALL) that sleeps 16 times while the data trickles in."""
    client, conn = tcp_pair()
    total, piece = 1 << 20, 64 << 10

    def trickle():
        for _ in range(total // piece):
            client.sendall(b"x" * piece)
            time.sleep(0.01)

    sender = threading.Thread(target=trickle)
    sender.start()
    got = len(conn.recv(total, socket.MSG_WAITALL))
    sender.join()
    return {"tcp_tx": total, "tcp_rx": got}


@scenario
def tcp_peek():
    client, conn = tcp_pair()
    got = 0
    for _ in range(100):
        client.sendall(b"x" * 1000)
        while len(conn.recv(1000, socket.MSG_PEEK)) < 1000:
            time.sleep(0.001)
        got += len(conn.recv(1000))
    return {"tcp_tx": 100_000, "tcp_rx": got}


@scenario
def udp_peek():
    rx, tx, to = udp_pair()
    for _ in range(100):
        tx.sendto(b"y" * 1000, to)
        rx.recv(2000, socket.MSG_PEEK)
        rx.recv(2000)
    return {"udp_tx": 100_000, "udp_rx": 100_000}


@scenario
def tcp_splice():
    """splice() from a TCP socket into a pipe, which skips recvmsg."""
    client, conn = tcp_pair()
    total = 1 << 20
    sender = threading.Thread(target=client.sendall, args=(b"x" * total,))
    sender.start()
    r, w = os.pipe()
    got = 0
    while got < total:
        n = os.splice(conn.fileno(), w, 65536)
        os.read(r, n)
        got += n
    sender.join()
    return {"tcp_tx": total, "tcp_rx": got}


@scenario
def udp_v4_mapped():
    """A dual-stack IPv6 socket sending to IPv4, as Go's ListenUDP("udp")."""
    rx, tx, to = udp_pair(socket.AF_INET6)
    for _ in range(100):
        tx.sendto(b"y" * 1000, to)
        rx.recv(2000)
    return {"udp_tx": 100_000, "udp_rx": 100_000}


@scenario
def busy_neighbour():
    """Another process holds PARKED threads blocked in TCP sends and as many
    in UDP receives; this one's traffic must still count. Kretprobes on
    tcp_sendmsg and udp_recvmsg, as netmon once used, lose it all."""
    parker = subprocess.Popen(
        [sys.executable, __file__, "park"], stdout=subprocess.PIPE, text=True
    )
    if parker.stdout.readline().strip() != "parked":
        sys.exit("FAIL: the parked threads did not start")
    time.sleep(0.5)  # let the last ones block
    try:
        client, conn = tcp_pair()
        got = send_and_drain(client, conn, 1 << 20)
        rx, tx, to = udp_pair()
        for _ in range(100):
            tx.sendto(b"y" * 1000, to)
            rx.recv(2000)
    finally:
        parker.kill()
        parker.wait()
    return {"tcp_tx": 1 << 20, "tcp_rx": got, "udp_tx": 100_000, "udp_rx": 100_000}


def kretprobe_slots():
    """How many calls a kretprobe tracks at once: max(10, 2 * CPUs)."""
    with open("/sys/devices/system/cpu/possible") as f:
        last = f.read().strip().split(",")[-1].split("-")[-1]
    return max(10, 2 * (int(last) + 1))


@scenario
def crowded_splice():
    """More threads blocked in splice() from TCP than its kretprobe tracks:
    netmon must log the calls it missed (checked in main())."""
    keep = []
    for _ in range(kretprobe_slots() + 2):
        client, conn = tcp_pair()  # nothing is sent, so splice() waits
        r, w = os.pipe()
        keep.append((client, conn, r, w))
        threading.Thread(
            target=os.splice, args=(conn.fileno(), w, 1000), daemon=True
        ).start()
    time.sleep(1.5)  # a report while they wait
    return {}


@scenario
def thread_name():
    """A thread that renamed itself moves the bytes; the row has the
    process's name, from /proc while the process lives."""

    def named_sender():
        ctypes.CDLL(None).prctl(15, b"worker", 0, 0, 0)  # PR_SET_NAME
        rx, tx, to = udp_pair()
        tx.sendto(b"y" * 1000, to)
        rx.recv(2000)

    worker = threading.Thread(target=named_sender)
    worker.start()
    worker.join()
    time.sleep(1.5)  # a report while this process still lives
    return {"udp_tx": 1000, "udp_rx": 1000, "comm": "python3"}


@scenario
def mptcp():
    """MPTCP at both ends: the kernel drives the TCP subflows itself."""
    try:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_MPTCP)
    except OSError:
        return {"skip": "MPTCP is off in this kernel"}
    server.bind(("127.0.0.1", 0))
    server.listen()
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_MPTCP)
    client.connect(server.getsockname())
    conn, _ = server.accept()
    got = send_and_drain(client, conn, 1 << 20)
    return {"tcp_tx": 1 << 20, "tcp_rx": got}


@scenario
def contended():
    """Two threads for each CPU, up to 16, each sending and receiving
    datagrams at once: counts that other CPUs add to as well must lose none.
    The threads take turns (Python's lock), so more would only take longer."""
    threads, rounds = min(2 * len(os.sched_getaffinity(0)), 16), 20_000

    def pair():
        rx, tx, to = udp_pair()
        for _ in range(rounds):
            tx.sendto(b"c" * 64, to)
            rx.recv(64)

    workers = [threading.Thread(target=pair) for _ in range(threads)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    moved = threads * rounds * 64
    return {"udp_tx": moved, "udp_rx": moved}


@scenario
def new_owner():
    """As root, a little on one CPU and much on another; then a drop to
    nobody and a little on the first again: the reports from then on are
    nobody's, though root's names on the busier CPU are newer than the
    first CPU's were."""
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) < 2:
        return {"skip": "one CPU"}
    rx, tx, to = udp_pair()

    def move(cpu, times):
        os.sched_setaffinity(0, {cpu})
        for _ in range(times):
            tx.sendto(b"o" * 1000, to)
            rx.recv(2000)

    move(cpus[1], 1)
    move(cpus[0], 1000)
    os.setgid(65534)
    os.setuid(65534)
    for _ in range(5):  # past a report
        move(cpus[1], 1)
        time.sleep(0.5)
    return {"udp_tx": 1_006_000, "udp_rx": 1_006_000, "last_uid": 65534}


@scenario
def empty_name():
    """A process may name itself nothing; its rows are still its owner's."""
    ctypes.CDLL(None).prctl(15, b"", 0, 0, 0)  # PR_SET_NAME
    os.setgid(65534)
    os.setuid(65534)
    rx, tx, to = udp_pair()
    tx.sendto(b"y" * 1000, to)
    rx.recv(2000)
    return {"udp_tx": 1000, "udp_rx": 1000, "uid": 65534}


def park():
    keep = []
    for _ in range(PARKED):
        client, conn = tcp_pair()  # conn never reads, so sendall blocks
        keep.append((client, conn))
        threading.Thread(
            target=client.sendall, args=(b"p" * (64 << 20),), daemon=True
        ).start()
        idle = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        idle.bind(("127.0.0.1", 0))
        keep.append(idle)
        threading.Thread(target=idle.recv, args=(10,), daemon=True).start()
    print("parked", flush=True)
    time.sleep(60)


@scenario
def odd_name():
    """A process may name itself anything; the JSON must still parse."""
    libc = ctypes.CDLL(None)
    pr_set_name = 15
    libc.prctl(pr_set_name, ODD_NAME.encode(), 0, 0, 0)
    rx, tx, to = udp_pair()
    tx.sendto(b"y" * 1000, to)
    rx.recv(2000)
    return {"udp_tx": 1000, "udp_rx": 1000, "comm": ODD_NAME}


def run_scenario(name):
    """Runs a scenario in a new process. Returns its pid and expected row."""
    child = subprocess.run(
        [sys.executable, __file__, "scenario", name],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    pid, want = json.loads(child.stdout)
    return pid, want


def check_counts(rows, results):
    failed = []
    for name, (pid, want) in results.items():
        got = dict.fromkeys(COUNTERS, 0)
        comms = set()
        uids = {}  # by report
        for row in rows:
            if row["pid"] == pid:
                comms.add(row["comm"])
                uids[row["ts"]] = row["uid"]
                for k in COUNTERS:
                    got[k] += row.get(k, 0)
        if "skip" in want:
            print(f"skip: {name}: {want['skip']}")
            continue
        expect = {k: want.get(k, 0) for k in COUNTERS}
        ok = got == expect
        if "comm" in want:
            ok = ok and comms == {want["comm"]}
        if "uid" in want:
            ok = ok and set(uids.values()) == {want["uid"]}
        if "last_uid" in want:
            ok = ok and bool(uids) and uids[max(uids)] == want["last_uid"]
        uid_checked = {"uid", "last_uid"} & want.keys()
        by = f", uid by report {list(uids.values())}" if uid_checked else ""
        print(f"{'ok  ' if ok else 'FAIL'}: {name}: netmon {got}, comm {comms}{by}")
        if not ok:
            print(f"      moved {expect}")
            failed.append(name)
    return failed


def check_sampled(out):
    """-k 1 prints at most one row per report, each with a scale >= 1."""
    rows = [json.loads(line) for line in out.splitlines()]
    per_report = {}
    for row in rows:
        per_report[row["ts"]] = per_report.get(row["ts"], 0) + 1
        if row["scale"] < 1:
            sys.exit(f"FAIL: scale below 1: {row}")
    if not rows or max(per_report.values()) > 1:
        sys.exit(f"FAIL: want 1 row per report with -k 1, got {per_report}")
    print("ok  : -k 1 sampled rows per report:", per_report)


def check_files(out_dir, stdout_rows, pids):
    """-o writes the same rows as -j -n 0 to out_dir/YYYY-MM-DD/HH.jsonl:
    every row, though -n defaults to 10."""
    paths = glob.glob(os.path.join(out_dir, "*", "*.jsonl"))
    for p in paths:
        day, hour = p.split(os.sep)[-2:]
        if len(day) != 10 or hour[2:] not in (".jsonl", ".interfaces.jsonl"):
            sys.exit(f"FAIL: unexpected file name {p}")
    paths = [p for p in paths if not p.endswith(".interfaces.jsonl")]
    rows = [json.loads(line) for p in paths for line in open(p)]
    if not rows or set(rows[0]) != set(stdout_rows[0]):
        sys.exit(f"FAIL: file rows differ from stdout rows: {rows[:1]}")
    if rows[0]["host"] != socket.gethostname():
        sys.exit(f"FAIL: host {rows[0]['host']}, want {socket.gethostname()}")
    if not set(pids) <= {row["pid"] for row in rows}:
        sys.exit("FAIL: -o left out some processes' rows")
    # -i 2: reports on even seconds, but for the last, cut short by the stop.
    stamps = sorted({row["ts"] for row in rows})
    if odd := [ts for ts in stamps[:-1] if ts % 2]:
        sys.exit(f"FAIL: reports off the 2 s boundaries: {odd}")
    print(f"ok  : -o wrote {len(rows)} rows to {len(paths)} file(s)")


def check_interface_files(out_dir, results, err):
    """-o also writes what each interface moved to HH.interfaces.jsonl. In
    the host's network namespace, as on a Pi, lo carried at least every
    byte the scenarios sent; a container's own lo isn't the host's."""
    if "can't read /proc/1/net/dev" in err:
        sys.exit(f"FAIL: netmon couldn't read the interface counters:\n{err}")
    paths = glob.glob(os.path.join(out_dir, "*", "*.interfaces.jsonl"))
    rows = [json.loads(line) for p in paths for line in open(p)]
    keys = {"ts", "host", "interval_s", "interface"}
    keys |= {f"{d}_{u}" for d in ("rx", "tx") for u in ("bytes", "packets")}
    if bad := [row for row in rows if set(row) != keys]:
        sys.exit(f"FAIL: interface rows with other fields: {bad[:1]}")
    if odd := sorted({row["ts"] for row in rows})[:-1]:
        if odd := [ts for ts in odd if ts % 2]:
            sys.exit(f"FAIL: interface rows off the 2 s boundaries: {odd}")
    if os.stat("/proc/self/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino:
        print(
            f"skip: lo's bytes, not in the host's network namespace ({len(rows)} rows)"
        )
        return
    sent = sum(
        want.get(k, 0)
        for _, want in results.values()
        if not want.get("own_network")
        for k in ("tcp_tx", "udp_tx")
    )
    lo = sum(row["tx_bytes"] for row in rows if row["interface"] == "lo")
    if lo < sent:
        sys.exit(f"FAIL: lo sent {lo} bytes, but the scenarios sent {sent}")
    print(f"ok  : lo sent {lo} bytes, at least the scenarios' {sent}")


def check_missed_logged(err):
    """The kernel reports kretprobe misses from 6.7 on."""
    version = tuple(int(x) for x in platform.release().split(".")[:2])
    if version < (6, 7):
        print("skip: missed calls aren't reported before Linux 6.7")
    elif "kretprobe/tcp_splice_read missed" not in err:
        sys.exit(f"FAIL: netmon didn't log the splice() calls it missed:\n{err}")
    else:
        print("ok  : logged the splice() calls it missed")


def map_pids(netmon_pid):
    """The pids in that netmon's map of processes, read through a copy of its
    file descriptor."""
    libc = ctypes.CDLL(None, use_errno=True)
    lru_percpu_hash, bpf_map_get_next_key, pidfd_getfd = 10, 4, 438
    bpf = {"x86_64": 321, "aarch64": 280}[platform.machine()]
    for info in glob.glob(f"/proc/{netmon_pid}/fdinfo/*"):
        with open(info) as f:
            if f"map_type:\t{lru_percpu_hash}\n" in f.read():
                break
    else:
        sys.exit("FAIL: netmon has no map of processes")
    pidfd = os.pidfd_open(netmon_pid)
    fd = libc.syscall(pidfd_getfd, pidfd, int(os.path.basename(info)), 0)
    os.close(pidfd)
    if fd < 0:
        sys.exit(f"FAIL: pidfd_getfd: {os.strerror(ctypes.get_errno())}")
    pids = set()
    key, next_key = None, ctypes.c_uint32()
    while True:
        key_at = ctypes.addressof(key) if key else 0
        attr = struct.pack("=I4xQQQ", fd, key_at, ctypes.addressof(next_key), 0)
        if libc.syscall(bpf, bpf_map_get_next_key, attr, len(attr)):
            break
        key = ctypes.c_uint32(next_key.value)
        if key.value in pids:
            break  # the walk started over, from a key netmon dropped
        pids.add(key.value)
    os.close(fd)
    return pids


def check_exited_dropped(netmon_pid, exited):
    """Two reports after a process's last bytes, its entry is gone. This
    process's own stays, though it moved nothing since the first report."""
    deadline = time.monotonic() + 5
    while left := map_pids(netmon_pid) & exited:
        if time.monotonic() > deadline:
            sys.exit(f"FAIL: exited processes still in netmon's map: {left}")
        time.sleep(0.2)
    if os.getpid() not in map_pids(netmon_pid):
        sys.exit("FAIL: a live process's entry left netmon's map")
    print("ok  : dropped exited processes, and no live one, from the map")


def check_pid_namespace():
    """netmon reports pids as the host sees them, so must this test."""
    proc_pid_init_ino = 0xEFFFFFFC
    if os.stat("/proc/self/ns/pid").st_ino != proc_pid_init_ino:
        sys.exit("FAIL: in a pid namespace of its own; use docker run --pid=host")


def main():
    check_pid_namespace()
    started = []

    def start(*args, **kwargs):
        started.append(subprocess.Popen(*args, **kwargs))
        return started[-1]

    try:
        test(start)
    finally:
        # A failed check leaves no netmon behind, with its probes attached.
        for p in started:
            if p.poll() is None:
                p.kill()
                p.wait()


def test(start):
    """Runs netmon three ways, with start (as subprocess.Popen), and the
    scenarios, and checks what it counted."""
    netmon = start(
        ["netmon", "-j", "-n", "0", "-i", "1"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    # A second instance keeps one row per report via priority sampling. It
    # stops by itself: a stop's last report can share a second with the one
    # before. A third writes hourly files, as the service does.
    sampled = start(
        ["netmon", "-j", "-k", "1", "-i", "1", "-c", "4"],
        stdout=subprocess.PIPE,
        text=True,
    )
    out_dir = tempfile.mkdtemp()
    to_files = start(
        ["netmon", "-i", "2", "-w", "5", "-o", out_dir],
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(1.5)  # let the probes attach and the baseline read happen

    rx, tx, to = udp_pair()
    tx.sendto(b"l" * 1000, to)  # an entry for this process, idle from now on
    rx.recv(2000)
    results = {name: run_scenario(name) for name in SCENARIOS}
    time.sleep(2.5)  # a report after the last byte
    check_exited_dropped(netmon.pid, {pid for pid, _ in results.values()})
    for p in (netmon, to_files):
        p.terminate()
    out, err = netmon.communicate(timeout=30)
    sampled_out, _ = sampled.communicate(timeout=30)
    _, files_err = to_files.communicate(timeout=30)
    for p in (netmon, sampled, to_files):
        if p.wait(timeout=30) != 0:
            sys.exit(f"FAIL: {p.args} exited with {p.returncode}")

    rows = [json.loads(line) for line in out.splitlines()]
    failed = check_counts(rows, results)
    check_missed_logged(err)
    check_sampled(sampled_out)
    moved = [
        pid for pid, want in results.values() if any(want.get(k) for k in COUNTERS)
    ]
    check_files(out_dir, rows, moved)
    check_interface_files(out_dir, results, files_err)
    if failed:
        sys.exit(f"FAIL: wrong counts for {failed}")
    print("PASS")


if __name__ == "__main__":
    if sys.argv[1:2] == ["scenario"]:
        want = SCENARIOS[sys.argv[2]]()
        print(json.dumps([os.getpid(), want]), flush=True)
        os._exit(0)  # leave any parked threads behind
    elif sys.argv[1:2] == ["park"]:
        park()
    else:
        main()
