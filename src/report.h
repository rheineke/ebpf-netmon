// From the BPF map's running totals to per-interval rows, and when to
// report them. No BPF calls here, so the unit tests can drive it.
#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <ctime>
#include <iterator>
#include <random>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "capture.h"
#include "netmon.h"
#include "priority_sample.h"

struct Row {
	unsigned int pid;
	unsigned int uid;
	std::string comm;
	std::array<unsigned long long, NETMON_NR_COUNTERS> delta;
	double scale = 1.0;  // estimate = delta * scale, after sampling
	// The bytes a dashboard takes out of this row's sum, as another row
	// counts them too (move_nfs()).
	unsigned long long nfs_moved_tx = 0, nfs_moved_rx = 0;
	// Every counter but NFS_TCP_TX and NFS_TCP_RX, which TCP_TX and TCP_RX
	// hold already.
	unsigned long long total() const
	{
		unsigned long long sum = 0;
		for (int i = 0; i < NETMON_NR_COUNTERS; ++i)
			if (i != NETMON_NFS_TCP_TX && i != NETMON_NFS_TCP_RX)
				sum += delta[i];
		return sum;
	}
};

using Totals = std::unordered_map<unsigned int, netmon_traffic>;

// One process's entry from the per-CPU map: each CPU's counts added up, and
// the names of the CPU part named last (netmon.bpf.c's row_of()).
template <class Cpus> netmon_traffic merge_cpus(const Cpus &cpus)
{
	netmon_traffic sum{};
	for (const netmon_traffic &cpu : cpus) {
		for (int i = 0; i < NETMON_NR_COUNTERS; ++i)
			sum.bytes[i] += cpu.bytes[i];
		if (cpu.named > sum.named) {
			sum.named = cpu.named;
			sum.uid = cpu.uid;
			std::memcpy(sum.comm, cpu.comm, sizeof(sum.comm));
		}
	}
	return sum;
}

// Walks the map with next_key(const unsigned *key, unsigned *next) and
// lookup(unsigned key, netmon_traffic &value), which wrap
// bpf_map_get_next_key() and bpf_map_lookup_elem(), and returns the bytes
// each process moved since prev, largest first. name(pid, bpf_comm) names
// each row. Replaces prev with the totals read.
//
// Then drops the entries of exited processes, which the LRU would keep, and
// every walk read again, until the map is full: those with nothing new since
// prev, so all reported, whose process gone(pid) says has exited. take(key,
// value) removes one and gives its last counts, as more may have come since
// the walk: the server's replies to NFS writes the process left behind, or a
// new process with its pid. It returns false if it removed nothing.
template <class NextKey, class Lookup, class Name, class Gone, class Take>
std::vector<Row> collect(NextKey next_key, Lookup lookup, Name name, Gone gone,
			 Take take, Totals &prev)
{
	Totals cur;
	std::vector<Row> rows;
	std::vector<unsigned int> exited;
	unsigned int key = 0, next = 0;
	const unsigned int *keyp = nullptr;
	netmon_traffic value{};

	// Adds pid's row, if it moved anything from before to now. Takes out
	// of now what the next report is to count.
	auto add_row = [&rows, &name](unsigned int pid,
				      const netmon_traffic *before,
				      netmon_traffic &now) {
		Row row{pid, now.uid, {}, {}};
		for (int i = 0; i < NETMON_NR_COUNTERS; ++i) {
			unsigned long long old = before ? before->bytes[i] : 0;
			// Smaller than before: the LRU evicted and re-created it.
			row.delta[i] = now.bytes[i] >= old ? now.bytes[i] - old
							   : now.bytes[i];
		}
		// NFS's TCP is part of TCP, but the BPF program adds to the two
		// apart, and a read can fall between: more NFS than TCP. Report
		// no more than the TCP, and leave the rest for the next report.
		// A row whose TCP is all NFS never has room for it, so a read
		// that saw only the TCP add leaves up to a message per row
		// counted as TCP but not NFS's.
		for (auto [nfs, tcp] :
		     {std::pair{NETMON_NFS_TCP_TX, NETMON_TCP_TX},
		      std::pair{NETMON_NFS_TCP_RX, NETMON_TCP_RX}}) {
			if (row.delta[nfs] <= row.delta[tcp])
				continue;
			now.bytes[nfs] -= row.delta[nfs] - row.delta[tcp];
			row.delta[nfs] = row.delta[tcp];
		}
		if (row.total() == 0)
			return;
		row.comm = name(pid, now.comm);
		rows.push_back(std::move(row));
	};

	while (next_key(keyp, &next)) {
		key = next;
		keyp = &key;
		if (!lookup(key, value))
			continue;  // evicted between the two calls
		// A hash map's walk starts over when the LRU evicts the key it
		// stands on, so a key can come round again: count it once.
		auto [now, first] = cur.emplace(key, value);
		if (!first)
			continue;
		auto it = prev.find(key);
		const netmon_traffic *before =
			it == prev.end() ? nullptr : &it->second;
		if (before &&
		    std::equal(std::begin(value.bytes), std::end(value.bytes),
			       std::begin(before->bytes))) {
			if (gone(key))
				exited.push_back(key);
			continue;
		}
		add_row(key, before, now->second);
	}
	// After the walk, which would start over from a key it removed.
	for (unsigned int pid : exited) {
		if (!take(pid, value))
			continue;
		auto it = cur.find(pid);
		add_row(pid, &it->second, value);
		cur.erase(it);  // a new entry counts from zero
	}
	prev = std::move(cur);

	std::sort(rows.begin(), rows.end(), [](const Row &a, const Row &b) {
		return a.total() > b.total();
	});
	return rows;
}

// Each way, the NFS wire bytes no file bytes have stood for since netmon
// started, still in the rows that moved them (move_nfs()).
struct NfsCarry {
	unsigned long long tx = 0, rx = 0;
};

// x * num / den, rounded down, for num <= den; 0 when den is.
inline unsigned long long portion(unsigned long long x, unsigned long long num,
				  unsigned long long den)
{
	return den ? static_cast<unsigned long long>(
			     static_cast<unsigned __int128>(x) * num / den)
		   : 0;
}

// NFS_SENT and NFS_FETCHED charge the NFS client's file bytes to the
// processes that asked for them, and NFS_TCP_TX and NFS_TCP_RX count its
// wire bytes in the rows that moved them: kernel threads, and callers of
// synchronous calls. To count each byte once, a dashboard takes each row's
// nfs_moved_tx and nfs_moved_rx out of its sum: its share of the report's
// file bytes, by its share of the wire bytes, no more than its wire bytes.
// The rest (metadata calls, headers, retransmits, other clients of the port)
// stays where it was moved. A READ or WRITE's file bytes can come a report
// or more after its wire bytes, which stay where they were moved then: file
// bytes past this report's wire bytes, up to what earlier reports left,
// come out of the rows that asked for them, by their share of the file
// bytes. A side whose file bytes netmon doesn't count has none to move.
inline void move_nfs(std::vector<Row> &rows, NfsCarry &carry)
{
	auto share = [&rows](int wire, int file, unsigned long long &left,
			     unsigned long long Row::*moved) {
		unsigned long long w = 0, f = 0;
		for (const Row &r : rows) {
			w += r.delta[wire];
			f += r.delta[file];
		}
		unsigned long long matched = std::min(f, w);
		unsigned long long late = std::min(f - matched, left);
		for (Row &r : rows)
			r.*moved = portion(r.delta[wire], matched, w) +
				   portion(r.delta[file], late, f);
		left = left - late + (w - matched);
	};
	share(NETMON_NFS_TCP_TX, NETMON_NFS_SENT, carry.tx, &Row::nfs_moved_tx);
	share(NETMON_NFS_TCP_RX, NETMON_NFS_FETCHED, carry.rx,
	      &Row::nfs_moved_rx);
}

// Keeps k rows, weighted by total bytes, and sets each row's scale.
inline std::vector<Row> sample_rows(std::vector<Row> rows, std::size_t k,
				    std::mt19937_64 &rng)
{
	std::vector<double> weights;
	weights.reserve(rows.size());
	for (const Row &r : rows)
		weights.push_back(static_cast<double>(r.total()));
	std::vector<Row> kept;
	for (const PrioritySample &s : priority_sample(weights, k, rng)) {
		kept.push_back(std::move(rows[s.index]));
		kept.back().scale = s.scale;
	}
	std::sort(kept.begin(), kept.end(), [](const Row &a, const Row &b) {
		return a.total() * a.scale > b.total() * b.scale;
	});
	return kept;
}

// A report's rows as written: NFS's file bytes moved over all of them, then
// k kept (all if k is 0).
inline std::vector<Row> report_rows(std::vector<Row> rows, NfsCarry &carry,
				    std::size_t k, std::mt19937_64 &rng)
{
	move_nfs(rows, carry);
	if (k)
		return sample_rows(std::move(rows), k, rng);
	return rows;
}

// The interval a report covers, in whole seconds: usually -i, longer for a
// report held for the clock, shorter for the last one, cut off by a stop.
inline int interval_seconds(std::chrono::steady_clock::duration since_last)
{
	auto s = std::chrono::round<std::chrono::seconds>(since_last).count();
	return static_cast<int>(std::max<decltype(s)>(1, s));
}

// The next multiple of interval_s after now, on the wall clock. Reporting
// there puts every host's reports at :00, :10, :20 (for -i 10), so a
// dashboard bucket a multiple of the interval wide holds whole reports.
inline std::time_t next_boundary(std::time_t now, int interval_s)
{
	return (now / interval_s + 1) * interval_s;
}

// A Pi has no clock battery, so it boots with its last shutdown's time.
// Holds reports at startup until the clock is synchronized, for at most
// limit, then never again. The counts keep adding up in the map meanwhile.
class ClockHold {
public:
	explicit ClockHold(std::chrono::seconds limit)
	    : limit_(limit), done_(limit.count() <= 0)
	{
	}

	// Whether to hold this report. synced() is only asked while holding.
	template <class Synced>
	bool hold(std::chrono::steady_clock::duration since_start,
		  bool stopping, Synced synced)
	{
		if (done_)
			return false;
		if (stopping || since_start >= limit_ || synced()) {
			done_ = true;
			return false;
		}
		return true;
	}

private:
	std::chrono::seconds limit_;
	bool done_;
};

// One row of netmon -j, a JSON line. Without fetched or sent, it leaves out
// nfs_fetched or nfs_sent, which netmon isn't counting: null in the
// warehouse, not 0.
inline std::string json_row(std::time_t ts, const std::string &host,
			    int interval_s, const Row &r, bool fetched,
			    bool sent)
{
	char buf[512];
	std::string line =
		"{\"ts\":" + std::to_string(static_cast<long long>(ts)) +
		",\"host\":\"" + host + "\"";
	std::snprintf(buf, sizeof(buf),
		      ",\"interval_s\":%d,\"pid\":%u,\"uid\":%u,\"comm\":\"",
		      interval_s, r.pid, r.uid);
	line += buf;
	line += json_escape(r.comm);
	std::snprintf(buf, sizeof(buf),
		      "\",\"tcp_tx\":%llu,\"tcp_rx\":%llu,\"udp_tx\":%llu,"
		      "\"udp_rx\":%llu,\"nfs_read\":%llu,\"nfs_write\":%llu,",
		      r.delta[NETMON_TCP_TX], r.delta[NETMON_TCP_RX],
		      r.delta[NETMON_UDP_TX], r.delta[NETMON_UDP_RX],
		      r.delta[NETMON_NFS_READ], r.delta[NETMON_NFS_WRITE]);
	line += buf;
	if (fetched)
		line += "\"nfs_fetched\":" +
			std::to_string(r.delta[NETMON_NFS_FETCHED]) + ",";
	if (sent)
		line += "\"nfs_sent\":" +
			std::to_string(r.delta[NETMON_NFS_SENT]) + ",";
	std::snprintf(buf, sizeof(buf),
		      "\"nfs_tcp_tx\":%llu,\"nfs_tcp_rx\":%llu,"
		      "\"nfs_moved_tx\":%llu,\"nfs_moved_rx\":%llu,"
		      "\"scale\":%.17g}\n",
		      r.delta[NETMON_NFS_TCP_TX], r.delta[NETMON_NFS_TCP_RX],
		      r.nfs_moved_tx, r.nfs_moved_rx, r.scale);
	return line + buf;
}
