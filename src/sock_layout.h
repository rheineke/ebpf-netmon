// What netmon.bpf.c needs to tell the NFS client's own traffic apart: where
// struct sock_common keeps a socket's remote port, from the kernel's BTF
// when it has any (a Raspberry Pi kernel has none, and netmon.bpf.c then
// takes byte 12, where skc_dport has been since 2010), and the NFS servers'
// ports besides 2049 that mounts name.
#pragma once

#include <bpf/btf.h>

#include <cstdlib>
#include <cstring>
#include <istream>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "netmon.h"

// The byte offset of member name in the struct or union id, searching
// anonymous structs and unions in it, as skc_dport sits in one.
inline std::optional<unsigned>
member_offset(const btf *btf, int id, const char *name, unsigned base_bits = 0)
{
	const btf_type *t = btf__type_by_id(btf, id);
	if (!t || !(btf_is_struct(t) || btf_is_union(t)))
		return std::nullopt;
	const btf_member *m = btf_members(t);
	for (int i = 0; i < btf_vlen(t); ++i, ++m) {
		unsigned bits = base_bits + btf_member_bit_offset(t, i);
		const char *member = btf__name_by_offset(btf, m->name_off);
		if (member && std::strcmp(member, name) == 0)
			return bits / 8;
		if (member && *member)
			continue;
		int type = btf__resolve_type(btf, m->type);
		if (type < 0)
			continue;
		if (auto found = member_offset(btf, type, name, bits))
			return found;
	}
	return std::nullopt;
}

// skc_dport's byte offset in btf's struct sock_common, or nullopt.
inline std::optional<unsigned> sock_dport_offset(const btf *btf)
{
	if (!btf)
		return std::nullopt;
	int id = btf__find_by_name_kind(btf, "sock_common", BTF_KIND_STRUCT);
	if (id <= 0)
		return std::nullopt;
	return member_offset(btf, id, "skc_dport");
}

// The ports other than 2049 that NFS mounts in mountinfo (the format of
// /proc/PID/mountinfo) name with port=, sorted. netmon.bpf.c takes the
// first NETMON_NFS_PORTS.
inline std::vector<unsigned short> nfs_server_ports(std::istream &mountinfo)
{
	std::set<unsigned short> ports;
	std::string line;
	while (std::getline(mountinfo, line)) {
		// Mount ID ... - type source super-options; spaces in names
		// are escaped (\040).
		auto dash = line.find(" - ");
		if (dash == std::string::npos)
			continue;
		std::istringstream fields(line.substr(dash + 3));
		std::string type, source, options;
		if (!(fields >> type >> source >> options) ||
		    (type != "nfs" && type != "nfs4"))
			continue;
		std::istringstream list(options);
		std::string option;
		while (std::getline(list, option, ',')) {
			if (option.rfind("port=", 0) != 0)
				continue;
			unsigned long port =
				std::strtoul(option.c_str() + 5, nullptr, 10);
			if (port && port != 2049 && port <= 65535)
				ports.insert(static_cast<unsigned short>(port));
		}
	}
	return {ports.begin(), ports.end()};
}

// What netmon logs of ports, from nfs_server_ports(): those it tells apart,
// and any past NETMON_NFS_PORTS, whose traffic counts twice.
inline std::string nfs_ports_line(const std::vector<unsigned short> &ports)
{
	std::string line = "netmon: NFS servers' ports: 2049";
	for (size_t i = 0; i < ports.size(); ++i) {
		if (i == NETMON_NFS_PORTS)
			line += "; not told apart, past " +
				std::to_string(NETMON_NFS_PORTS) + ":";
		line += " " + std::to_string(ports[i]);
	}
	return line + "\n";
}

// The running kernel's, or nullopt without BTF.
inline std::optional<unsigned> kernel_sock_dport_offset()
{
	btf *kernel = btf__load_vmlinux_btf();
	if (!kernel)
		return std::nullopt;
	auto offset = sock_dport_offset(kernel);
	btf__free(kernel);
	return offset;
}
