// Checks collect() against a fake BPF map, interval_seconds() and ClockHold.
#include <chrono>
#include <cstdio>
#include <cstring>
#include <map>
#include <random>
#include <set>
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
	std::set<unsigned int> exited;  // pids of no process
	unsigned long long late = 0;  // bytes in after the walk, before a take
	bool can_take = true;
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

	bool take(unsigned int key, netmon_traffic &value)
	{
		auto it = entries.find(key);
		if (!can_take || it == entries.end())
			return false;
		value = it->second;
		value.bytes[NETMON_TCP_TX] += late;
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
				 [this](unsigned int pid) {
					 return exited.count(pid) != 0;
				 },
				 [this](unsigned int k, netmon_traffic &v) {
					 return take(k, v);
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

// The BPF program adds a send to TCP_TX and to NFS_TCP_TX apart, and a read
// can see one add but not the other.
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
	// The TCP add, not the NFS one, on a row whose TCP is all NFS: the
	// next reports never have room for the rest, but it doesn't grow.
	map.entries[10] = nfs(350, 300);
	map.collect(prev);
	unsigned long long nfs_tcp = 0;
	for (unsigned long long sent = 400; sent <= 700; sent += 100) {
		map.entries[10] = nfs(sent, sent);
		rows = map.collect(prev);
		nfs_tcp += rows[0].delta[NETMON_NFS_TCP_TX];
	}
	check(nfs_tcp == 350, "a message stays out of NFS's TCP, no more");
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

void test_exited()
{
	FakeMap map;
	map.entries = {{10, traffic(100, "live")},
		       {20, traffic(100, "a")},
		       {30, traffic(100, "b")}};
	Totals prev;
	map.collect(prev);
	map.entries[20] = traffic(150, "a");
	map.exited = {20, 30};
	auto rows = map.collect(prev);
	check(rows.size() == 1 && rows[0].pid == 20 &&
		      rows[0].delta[NETMON_TCP_TX] == 50 &&
		      map.entries.count(20) == 1,
	      "an exited process's last bytes are reported, its entry kept");
	check(map.entries.count(30) == 0, "one with nothing new is dropped");
	rows = map.collect(prev);
	check(rows.empty() && map.entries.size() == 1 &&
		      map.entries.count(10) == 1,
	      "the next report drops it, and no live process's");
	// More than before, so the count alone doesn't show it started over.
	map.entries[20] = traffic(500, "a");
	rows = map.collect(prev);
	check(rows.size() == 1 && rows[0].delta[NETMON_TCP_TX] == 500,
	      "a dropped process's new entry counts from zero");

	map.late = 7;
	rows = map.collect(prev);
	check(rows.size() == 1 && rows[0].pid == 20 && rows[0].comm == "a" &&
		      rows[0].delta[NETMON_TCP_TX] == 7 &&
		      map.entries.count(20) == 0 && prev.count(20) == 0,
	      "bytes that came in after the walk are reported as it is dropped");
}

void test_cant_drop()
{
	FakeMap map;
	map.entries = {{20, traffic(100, "a")}};
	map.exited = {20};
	map.can_take = false;
	Totals prev;
	map.collect(prev);
	check(map.collect(prev).empty() && map.collect(prev).empty(),
	      "an entry that can't be dropped isn't counted again");
	map.entries[20] = traffic(130, "a");
	auto rows = map.collect(prev);
	check(rows.size() == 1 && rows[0].delta[NETMON_TCP_TX] == 30,
	      "and counts on from where it was");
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
	auto name = [](netmon_traffic &cpu, unsigned long long when,
		       unsigned int uid, const char *comm) {
		cpu.named = when;
		cpu.uid = uid;
		std::strncpy(cpu.comm, comm, sizeof(cpu.comm) - 1);
	};
	// A root daemon moved most of it on CPU 0; the pid's new owner, uid
	// 1000, sent a little on CPU 2 since.
	cpus[0].bytes[NETMON_TCP_TX] = 1'000'000;
	name(cpus[0], 5'000, 0, "daemon");
	cpus[1].bytes[NETMON_NFS_FETCHED] = 7;
	name(cpus[1], 1, 0, "daemon");  // a kernel thread charged it
	cpus[2].bytes[NETMON_TCP_TX] = 100;
	name(cpus[2], 9'000, 1000, "curl");
	cpus[3].bytes[NETMON_TCP_RX] = 900;  // counted, but not named (yet)
	netmon_traffic sum = merge_cpus(cpus);
	check(sum.bytes[NETMON_TCP_TX] == 1'000'100 &&
		      sum.bytes[NETMON_TCP_RX] == 900 &&
		      sum.bytes[NETMON_NFS_FETCHED] == 7,
	      "each CPU's counts added up");
	check(sum.uid == 1000 && std::string(sum.comm) == "curl",
	      "named as the CPU named last, not the busiest");
	name(cpus[3], 7'000, 0, "daemon");
	sum = merge_cpus(cpus);
	check(sum.uid == 1000 && std::string(sum.comm) == "curl",
	      "wherever it is among the CPUs");
	std::vector<netmon_traffic> nameless(2);
	nameless[0].bytes[NETMON_UDP_TX] = 50;
	name(nameless[0], 1, 1000, "reader");
	nameless[1].bytes[NETMON_UDP_TX] = 10;
	name(nameless[1], 3'000, 65534, "");
	sum = merge_cpus(nameless);
	check(sum.uid == 65534 && !sum.comm[0],
	      "an empty name is a name, and beats a kernel thread's");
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
	// tx: 400 wire bytes, 200 file bytes.
	std::vector<Row> rows{row(100, 1000, 0, 0), row(300, 300, 200, 0),
			      row(0, 0, 0, 650)};
	NfsCarry carry;
	move_nfs(rows, carry);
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
	check(rows[0].nfs_moved_tx == 50 && rows[1].nfs_moved_tx == 150,
	      "and the bytes sent, by their own");
	check(carry.rx == 650 && carry.tx == 200,
	      "the wire bytes left go to the next report");
	std::vector<Row> over{row(100, 0, 1000, 0)};
	NfsCarry none;
	move_nfs(over, none);
	check(over[0].nfs_moved_tx == 100, "no more than a row's wire bytes");
	std::vector<Row> uncounted{row(100, 1000, 0, 0)};
	NfsCarry no_files;
	move_nfs(uncounted, no_files);
	check(uncounted[0].nfs_moved_rx == 0 && uncounted[0].nfs_moved_tx == 0,
	      "nothing when netmon isn't counting the file bytes");
	std::vector<Row> big{row(0, 3'000'000'000'000ULL, 0, 0),
			     row(0, 0, 0, 2'000'000'000'000ULL)};
	NfsCarry big_carry;
	move_nfs(big, big_carry);
	check(big[0].nfs_moved_rx == 2'000'000'000'000ULL,
	      "big counts don't overflow");
}

// READs' replies in one report, their file bytes in later ones.
void test_late_nfs()
{
	auto row = [](unsigned long long nfs_tcp_rx,
		      unsigned long long fetched) {
		Row r{};
		r.delta[NETMON_TCP_RX] = nfs_tcp_rx;
		r.delta[NETMON_NFS_TCP_RX] = nfs_tcp_rx;
		r.delta[NETMON_NFS_FETCHED] = fetched;
		return r;
	};
	auto sum = [](const std::vector<Row> &rows) {
		unsigned long long s = 0;
		for (const Row &r : rows)
			s += r.delta[NETMON_TCP_RX] - r.nfs_moved_rx +
			     r.delta[NETMON_NFS_FETCHED];
		return s;
	};
	NfsCarry carry;
	std::vector<Row> first{row(1000, 0), row(0, 400)};
	move_nfs(first, carry);
	// 400 of 500 file bytes came on the wire before; 100 came with this
	// report's wire bytes.
	std::vector<Row> second{row(100, 0), row(0, 200), row(0, 300)};
	move_nfs(second, carry);
	check(second[0].nfs_moved_rx == 100 && second[1].nfs_moved_rx == 160 &&
		      second[2].nfs_moved_rx == 240,
	      "late file bytes come out of the readers, by their share");
	check(sum(first) + sum(second) == 1100, "each byte counts once");
	check(carry.rx == 200, "the wire bytes still left stay for later");
	std::vector<Row> third{row(0, 0), row(0, 150)};
	move_nfs(third, carry);
	check(third[1].nfs_moved_rx == 150 && carry.rx == 50,
	      "in any later report");
	std::vector<Row> fourth{row(0, 100)};
	move_nfs(fourth, carry);
	check(fourth[0].nfs_moved_rx == 50 && carry.rx == 0,
	      "but no more than were left");
	carry.rx = 1'000'000'000'000ULL;
	std::vector<Row> big{row(0, 3'000'000'000'000ULL),
			     row(0, 1'000'000'000'000ULL)};
	move_nfs(big, carry);
	check(big[0].nfs_moved_rx == 750'000'000'000ULL,
	      "big late counts don't overflow");
}

// Sampling keeps some rows, with the shares moved over them all.
void test_report_rows()
{
	std::vector<Row> rows;
	for (unsigned int i = 0; i < 40; ++i) {
		Row r{};
		r.pid = i;
		r.delta[NETMON_TCP_RX] = 1000 + 37ULL * i;
		r.delta[NETMON_NFS_TCP_RX] = i % 2 ? 1000 + 37ULL * i : 0;
		r.delta[NETMON_NFS_FETCHED] = i % 2 ? 0 : 300 + 11ULL * i;
		r.delta[NETMON_NFS_TCP_TX] = i % 3 ? 0 : 50ULL * i;
		r.delta[NETMON_TCP_TX] = 50ULL * i;
		r.delta[NETMON_NFS_SENT] = i % 3 == 1 ? 20ULL * i : 0;
		rows.push_back(r);
	}
	NfsCarry all_carry{.tx = 5000, .rx = 7000};
	std::vector<Row> all = rows;
	move_nfs(all, all_carry);
	std::mt19937_64 rng(7);
	NfsCarry carry{.tx = 5000, .rx = 7000};
	auto kept = report_rows(rows, carry, 6, rng);
	check(kept.size() == 6, "sampling keeps k rows");
	bool same = true;
	for (const Row &r : kept)
		same = same && r.nfs_moved_rx == all[r.pid].nfs_moved_rx &&
		       r.nfs_moved_tx == all[r.pid].nfs_moved_tx;
	check(same, "each kept row's shares are those over all rows");
	check(carry.rx == all_carry.rx && carry.tx == all_carry.tx,
	      "and so is the rest left");
	auto unsampled = report_rows(rows, carry, 0, rng);
	check(unsampled.size() == rows.size(), "k = 0 keeps every row");
}

}  // namespace

int main()
{
	test_json_row();
	test_merge_cpus();
	test_move_nfs();
	test_late_nfs();
	test_report_rows();
	test_deltas();
	test_torn_nfs();
	test_walk_restart();
	test_exited();
	test_cant_drop();
	test_interval_seconds();
	test_next_boundary();
	test_clock_hold();
	if (failures)
		std::printf("%d failed\n", failures);
	return failures ? 1 : 0;
}
