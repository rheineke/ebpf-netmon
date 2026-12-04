// Checks collect() against a fake BPF map, interval_seconds() and ClockHold.
#include <chrono>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "report.h"

namespace {

int failures = 0;

void check(bool ok, const char *what)
{
	std::printf("%s: %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		++failures;
}

netmon_traffic traffic(unsigned long long tcp_tx, const char *comm)
{
	netmon_traffic t{};
	t.bytes[NETMON_TCP_TX] = tcp_tx;
	std::strncpy(t.comm, comm, sizeof(t.comm) - 1);
	return t;
}

// A hash map as bpf_map_get_next_key() walks one: in key order here, and
// from the first key again when the key passed in is gone, as when the LRU
// has evicted it.
struct FakeMap {
	std::map<unsigned int, netmon_traffic> entries;
	unsigned int evict_after = 0;  // evict this key just after it is read
	int restarts = 0;

	bool next_key(const unsigned int *key, unsigned int *next)
	{
		auto it = entries.begin();
		if (key) {
			if (entries.count(*key))
				it = entries.upper_bound(*key);
			else
				++restarts;
		}
		if (it == entries.end())
			return false;
		*next = it->first;
		return true;
	}

	bool lookup(unsigned int key, netmon_traffic &value)
	{
		auto it = entries.find(key);
		if (it == entries.end())
			return false;
		value = it->second;
		if (key == evict_after)
			entries.erase(it);
		return true;
	}

	std::vector<Row> collect(Totals &prev)
	{
		return ::collect([this](const unsigned int *k,
					unsigned int
						*n) { return next_key(k, n); },
				 [this](unsigned int k, netmon_traffic &v) {
					 return lookup(k, v);
				 },
				 [](unsigned int, const char *comm) {
					 return std::string(comm);
				 },
				 prev);
	}
};

void test_deltas()
{
	FakeMap map;
	map.entries = {{10, traffic(100, "a")}, {20, traffic(5, "b")}};
	Totals prev;
	map.collect(prev);  // the baseline
	map.entries[10] = traffic(250, "a");
	map.entries[30] = traffic(7, "c");
	auto rows = map.collect(prev);
	check(rows.size() == 2, "a process with no new bytes has no row");
	check(rows.size() == 2 && rows[0].pid == 10 &&
		      rows[0].delta[NETMON_TCP_TX] == 150 &&
		      rows[1].pid == 30 && rows[1].delta[NETMON_TCP_TX] == 7,
	      "rows are the bytes since the last read, largest first");

	map.entries[10] = traffic(40, "a");  // evicted and re-created
	rows = map.collect(prev);
	check(rows.size() == 1 && rows[0].delta[NETMON_TCP_TX] == 40,
	      "a counter that went backwards counts from zero");
}

// The BPF program adds a send to TCP_TX, then to NFS_TCP_TX: a read between
// the two sees more NFS than TCP.
void test_torn_nfs()
{
	FakeMap map;
	auto nfs = [](unsigned long long tcp, unsigned long long nfs_tcp) {
		netmon_traffic t = traffic(tcp, "kworker");
		t.bytes[NETMON_NFS_TCP_TX] = nfs_tcp;
		return t;
	};
	map.entries = {{10, nfs(100, 100)}};
	Totals prev;
	map.collect(prev);
	map.entries[10] = nfs(100, 150);  // the NFS add, not the TCP one
	check(map.collect(prev).empty(), "NFS's TCP alone is no row");
	map.entries[10] = nfs(150, 150);
	auto rows = map.collect(prev);
	check(rows.size() == 1 && rows[0].delta[NETMON_TCP_TX] == 50 &&
		      rows[0].delta[NETMON_NFS_TCP_TX] == 50,
	      "but counts in the next report");
	map.entries[10] = nfs(250, 300);
	rows = map.collect(prev);
	check(rows.size() == 1 && rows[0].delta[NETMON_TCP_TX] == 100 &&
		      rows[0].delta[NETMON_NFS_TCP_TX] == 100,
	      "a row's NFS's TCP is no more than its TCP");
	map.entries[10] = nfs(300, 300);
	rows = map.collect(prev);
	check(rows.size() == 1 && rows[0].delta[NETMON_NFS_TCP_TX] == 50,
	      "and the rest follows");
}

void test_walk_restart()
{
	FakeMap map;
	for (unsigned int pid = 1; pid <= 5; ++pid)
		map.entries[pid] = traffic(0, "p");
	Totals prev;
	map.collect(prev);
	for (unsigned int pid = 1; pid <= 5; ++pid)
		map.entries[pid] = traffic(1000ULL * pid, "p");
	map.evict_after = 3;  // so the walk starts over after key 3
	auto rows = map.collect(prev);
	unsigned long long total = 0;
	for (const Row &r : rows)
		total += r.delta[NETMON_TCP_TX];
	check(map.restarts == 1, "the fake walk did start over");
	check(rows.size() == 5 && total == 15000,
	      "a walk that starts over counts each process once");
}

void test_interval_seconds()
{
	using std::chrono::milliseconds;
	check(interval_seconds(milliseconds(10'004)) == 10,
	      "a normal interval is -i seconds");
	check(interval_seconds(milliseconds(37'000)) == 37,
	      "a held report covers the whole hold");
	check(interval_seconds(milliseconds(300)) == 1,
	      "a report cut short by a stop is at least 1 s");
}

void test_next_boundary()
{
	check(next_boundary(1794794100, 10) == 1794794110,
	      "on a boundary, the next one");
	check(next_boundary(1794794107, 10) == 1794794110,
	      "between boundaries, the next multiple of the interval");
	check(next_boundary(1794794107, 1) == 1794794108, "-i 1: each second");
}

void test_clock_hold()
{
	using std::chrono::seconds;
	bool synced = false;
	auto is_synced = [&synced] { return synced; };
	ClockHold off{seconds(0)};
	check(!off.hold(seconds(1), false, is_synced), "-w 0 never holds");

	ClockHold hold{seconds(300)};
	check(hold.hold(seconds(10), false, is_synced),
	      "holds while the clock is unsynchronized");
	synced = true;
	check(!hold.hold(seconds(20), false, is_synced),
	      "stops holding once it is synchronized");
	synced = false;
	check(!hold.hold(seconds(30), false, is_synced),
	      "and never holds again, even if it loses sync");

	ClockHold limit{seconds(300)};
	check(!limit.hold(seconds(300), false, is_synced),
	      "gives up at the limit");
	ClockHold stop{seconds(300)};
	check(!stop.hold(seconds(10), true, is_synced),
	      "reports at once when stopping");
}

void test_json_row()
{
	Row r{};
	r.pid = 42;
	r.uid = 1000;
	r.comm = "dd";
	r.delta[NETMON_NFS_SENT] = 1234;
	r.delta[NETMON_NFS_FETCHED] = 7;
	r.delta[NETMON_TCP_TX] = 300;
	r.delta[NETMON_NFS_TCP_TX] = 200;
	r.delta[NETMON_NFS_TCP_RX] = 9;
	r.nfs_moved_tx = 150;
	r.nfs_moved_rx = 5;
	r.scale = 1;
	std::string with = json_row(1792666260, "pi", 10, r, true, true);
	std::string without = json_row(1792666260, "pi", 10, r, true, false);
	std::string no_fetched = json_row(1792666260, "pi", 10, r, false, true);
	check(with.find("\"nfs_fetched\":7,\"nfs_sent\":1234,"
			"\"nfs_tcp_tx\":200,\"nfs_tcp_rx\":9,"
			"\"nfs_moved_tx\":150,\"nfs_moved_rx\":5,"
			"\"scale\":1}") != std::string::npos,
	      "a row has nfs_sent when netmon counts it, and NFS's TCP");
	check(without.find("nfs_sent") == std::string::npos &&
		      without.find("\"nfs_fetched\":7,\"nfs_tcp_tx\":200,") !=
			      std::string::npos,
	      "and leaves it out, for null, when it doesn't");
	check(no_fetched.find("nfs_fetched") == std::string::npos &&
		      no_fetched.find("\"nfs_write\":0,\"nfs_sent\":1234,") !=
			      std::string::npos,
	      "and nfs_fetched too");
	// NFS's TCP is in TCP already: a row's weight counts it once.
	check(r.total() == 1234 + 7 + 300,
	      "a row's total leaves out NFS's TCP");
}

void test_merge_cpus()
{
	std::vector<netmon_traffic> cpus(4);
	check(merge_cpus(cpus).bytes[NETMON_TCP_TX] == 0 &&
		      !merge_cpus(cpus).comm[0],
	      "no CPU counted: nothing, unnamed");
	cpus[0].bytes[NETMON_TCP_TX] = 5;
	cpus[0].uid = 0;
	std::strcpy(cpus[0].comm, "sudo");
	cpus[2].bytes[NETMON_TCP_TX] = 100;
	cpus[2].bytes[NETMON_NFS_FETCHED] = 7;
	cpus[2].uid = 1000;
	std::strcpy(cpus[2].comm, "curl");
	cpus[3].bytes[NETMON_TCP_RX] = 900;  // counted, but not named (yet)
	netmon_traffic sum = merge_cpus(cpus);
	check(sum.bytes[NETMON_TCP_TX] == 105 &&
		      sum.bytes[NETMON_TCP_RX] == 900 &&
		      sum.bytes[NETMON_NFS_FETCHED] == 7,
	      "each CPU's counts added up");
	check(sum.uid == 1000 && std::string(sum.comm) == "curl",
	      "named as the CPU that counted the most, of those that named it");
}

// A report: kworkers received NFS replies, a reader fetched part of them as
// file bytes, and a caller sent its own requests.
void test_move_nfs()
{
	auto row = [](unsigned long long nfs_tcp_tx,
		      unsigned long long nfs_tcp_rx, unsigned long long sent,
		      unsigned long long fetched) {
		Row r{};
		r.delta[NETMON_TCP_TX] = nfs_tcp_tx + 1000;
		r.delta[NETMON_TCP_RX] = nfs_tcp_rx + 1000;
		r.delta[NETMON_NFS_TCP_TX] = nfs_tcp_tx;
		r.delta[NETMON_NFS_TCP_RX] = nfs_tcp_rx;
		r.delta[NETMON_NFS_SENT] = sent;
		r.delta[NETMON_NFS_FETCHED] = fetched;
		return r;
	};
	// rx: 1,000 wire bytes in kworkers, 300 in the caller; 650 file bytes.
	// tx: 400 wire bytes, 1,000 file bytes (more than the wire's).
	std::vector<Row> rows{row(100, 1000, 0, 0), row(300, 300, 1000, 0),
			      row(0, 0, 0, 650)};
	move_nfs(rows, true, true);
	check(rows[0].nfs_moved_rx == 500 && rows[1].nfs_moved_rx == 150 &&
		      rows[2].nfs_moved_rx == 0,
	      "moved: each row's share of the file bytes, by its wire bytes");
	unsigned long long before = 0, after = 0;
	for (const Row &r : rows) {
		before += r.delta[NETMON_TCP_RX];
		after += r.delta[NETMON_TCP_RX] - r.nfs_moved_rx +
			 r.delta[NETMON_NFS_FETCHED];
	}
	check(before == after, "moving them counts each byte once");
	check(rows[0].nfs_moved_tx == 100 && rows[1].nfs_moved_tx == 300,
	      "no more than a row's wire bytes");
	move_nfs(rows, false, false);
	check(rows[0].nfs_moved_rx == 0 && rows[1].nfs_moved_tx == 0,
	      "nothing when netmon isn't counting the file bytes");
	std::vector<Row> big{row(0, 3'000'000'000'000ULL, 0, 0),
			     row(0, 0, 0, 2'000'000'000'000ULL)};
	move_nfs(big, true, true);
	check(big[0].nfs_moved_rx == 2'000'000'000'000ULL,
	      "big counts don't overflow");
}

}  // namespace

int main()
{
	test_json_row();
	test_merge_cpus();
	test_move_nfs();
	test_deltas();
	test_torn_nfs();
	test_walk_restart();
	test_interval_seconds();
	test_next_boundary();
	test_clock_hold();
	if (failures)
		std::printf("%d failed\n", failures);
	return failures ? 1 : 0;
}
