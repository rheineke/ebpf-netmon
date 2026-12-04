// From the BPF map's running totals to per-interval rows, and when to
// report them. No BPF calls here, so the unit tests can drive it.
#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <ctime>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "capture.h"
#include "netmon.h"

struct Row {
	unsigned int pid;
	unsigned int uid;
	std::string comm;
	std::array<unsigned long long, NETMON_NR_COUNTERS> delta;
	double scale = 1.0;  // estimate = delta * scale, after sampling
	// The parts of NFS_TCP_TX and NFS_TCP_RX that NFS_SENT and NFS_FETCHED
	// stand for (move_nfs()).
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
// the names of the CPU that counted the most bytes, of those that named it.
// A CPU's part starts empty until a byte is counted there.
template <class Cpus> netmon_traffic merge_cpus(const Cpus &cpus)
{
	netmon_traffic sum{};
	unsigned long long most = 0;
	bool named = false;
	for (const netmon_traffic &cpu : cpus) {
		unsigned long long bytes = 0;
		for (int i = 0; i < NETMON_NR_COUNTERS; ++i) {
			sum.bytes[i] += cpu.bytes[i];
			bytes += cpu.bytes[i];
		}
		if (cpu.comm[0] && (!named || bytes > most)) {
			sum.uid = cpu.uid;
			std::memcpy(sum.comm, cpu.comm, sizeof(sum.comm));
			most = bytes;
			named = true;
		}
	}
	return sum;
}

// Walks the map with next_key(const unsigned *key, unsigned *next) and
// lookup(unsigned key, netmon_traffic &value), which wrap
// bpf_map_get_next_key() and bpf_map_lookup_elem(), and returns the bytes
// each process moved since prev, largest first. name(pid, bpf_comm) names
// each row. Replaces prev with the totals read.
template <class NextKey, class Lookup, class Name>
std::vector<Row> collect(NextKey next_key, Lookup lookup, Name name,
			 Totals &prev)
{
	Totals cur;
	std::vector<Row> rows;
	unsigned int key = 0, next = 0;
	const unsigned int *keyp = nullptr;
	netmon_traffic value{};

	while (next_key(keyp, &next)) {
		key = next;
		keyp = &key;
		if (!lookup(key, value))
			continue;  // evicted between the two calls
		// A hash map's walk starts over when the LRU evicts the key it
		// stands on, so a key can come round again: count it once.
		if (!cur.emplace(key, value).second)
			continue;

		Row row{key, value.uid, {}, {}};
		auto it = prev.find(key);
		for (int i = 0; i < NETMON_NR_COUNTERS; ++i) {
			unsigned long long before =
				it == prev.end() ? 0 : it->second.bytes[i];
			// Smaller than before: the LRU evicted and re-created it.
			row.delta[i] = value.bytes[i] >= before
					       ? value.bytes[i] - before
					       : value.bytes[i];
		}
		// NFS's TCP is part of TCP, but the BPF program adds to the two
		// apart, and a read can fall between: more NFS than TCP. Report
		// no more than the TCP, and leave the rest for the next report.
		for (auto [nfs, tcp] :
		     {std::pair{NETMON_NFS_TCP_TX, NETMON_TCP_TX},
		      std::pair{NETMON_NFS_TCP_RX, NETMON_TCP_RX}}) {
			if (row.delta[nfs] <= row.delta[tcp])
				continue;
			cur[key].bytes[nfs] -= row.delta[nfs] - row.delta[tcp];
			row.delta[nfs] = row.delta[tcp];
		}
		if (row.total() == 0)
			continue;
		row.comm = name(key, value.comm);
		rows.push_back(std::move(row));
	}
	prev = std::move(cur);

	std::sort(rows.begin(), rows.end(), [](const Row &a, const Row &b) {
		return a.total() > b.total();
	});
	return rows;
}

// NFS_SENT and NFS_FETCHED charge the NFS client's file bytes to the
// processes that asked for them, and NFS_TCP_TX and NFS_TCP_RX count its
// wire bytes in the rows that moved them: kernel threads, and callers of
// synchronous calls. To count each byte once, a dashboard moves the file
// bytes off the wire rows, as each row's nfs_moved_tx and nfs_moved_rx: its
// share of the report's file bytes, by its share of the wire bytes, no more
// than its wire bytes. The rest (metadata calls, headers, retransmits, other
// clients of the port) stays where it was moved. Without fetched or sent,
// netmon isn't counting that side's file bytes, so none moves.
inline void move_nfs(std::vector<Row> &rows, bool fetched, bool sent)
{
	auto share = [&](int wire, int file, bool counted,
			 unsigned long long Row::*moved) {
		unsigned long long w = 0, f = 0;
		for (const Row &r : rows) {
			w += r.delta[wire];
			f += counted ? r.delta[file] : 0;
		}
		for (Row &r : rows) {
			unsigned __int128 part = r.delta[wire];  // * f fits
			r.*moved = f >= w ? r.delta[wire]
					  : static_cast<unsigned long long>(
						    part * f / w);
		}
	};
	share(NETMON_NFS_TCP_TX, NETMON_NFS_SENT, sent, &Row::nfs_moved_tx);
	share(NETMON_NFS_TCP_RX, NETMON_NFS_FETCHED, fetched,
	      &Row::nfs_moved_rx);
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
