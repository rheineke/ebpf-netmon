// Checks where sock_layout.h finds a socket's remote port: in BTF built
// here, laid out as struct sock_common is (skc_dport in an anonymous struct
// in an anonymous union, byte 12), moved, and missing; and in this kernel's
// BTF, when it has any. And the NFS servers' ports it reads from mountinfo.
#include <cstdio>
#include <sstream>

#include "sock_layout.h"

namespace {

int failures = 0;

void check(bool ok, const char *what)
{
	std::printf("%s: %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		++failures;
}

// The start of struct sock_common, with its port union at byte `at`, and
// the remote port called `name`.
btf *sock_common(unsigned at, const char *name = "skc_dport")
{
	btf *b = btf__new_empty();
	int u16 = btf__add_int(b, "u16", 2, 0);
	int u32 = btf__add_int(b, "u32", 4, 0);
	int u64 = btf__add_int(b, "u64", 8, 0);
	// union { skc_addrpair; struct { skc_daddr; skc_rcv_saddr; }; }
	int addrs = btf__add_struct(b, nullptr, 8);
	btf__add_field(b, "skc_daddr", u32, 0, 0);
	btf__add_field(b, "skc_rcv_saddr", u32, 32, 0);
	int addr_union = btf__add_union(b, nullptr, 8);
	btf__add_field(b, "skc_addrpair", u64, 0, 0);
	btf__add_field(b, nullptr, addrs, 0, 0);
	// union { skc_portpair; struct { skc_dport; skc_num; }; }
	int ports = btf__add_struct(b, nullptr, 4);
	btf__add_field(b, name, u16, 0, 0);
	btf__add_field(b, "skc_num", u16, 16, 0);
	int port_union = btf__add_union(b, nullptr, 4);
	btf__add_field(b, "skc_portpair", u32, 0, 0);
	btf__add_field(b, nullptr, ports, 0, 0);
	btf__add_struct(b, "sock_common", at + 4);
	btf__add_field(b, nullptr, addr_union, 0, 0);
	btf__add_field(b, "skc_hash", u32, 64, 0);
	btf__add_field(b, nullptr, port_union, at * 8, 0);
	return b;
}

void test_built()
{
	btf *b = sock_common(12);
	check(sock_dport_offset(b) == 12u, "byte 12, in a struct in a union");
	btf__free(b);
	b = sock_common(16);
	check(sock_dport_offset(b) == 16u, "moved to byte 16");
	btf__free(b);
	b = sock_common(12, "skc_other");
	check(!sock_dport_offset(b), "no skc_dport: none");
	btf__free(b);
	b = btf__new_empty();
	check(!sock_dport_offset(b), "no struct sock_common: none");
	btf__free(b);
	check(!sock_dport_offset(nullptr), "no BTF: none");
}

void test_kernel()
{
	if (auto offset = kernel_sock_dport_offset())
		check(*offset == 12, "this kernel's skc_dport is at byte 12");
	else
		std::printf("skip: this kernel has no BTF\n");
}

void test_nfs_ports()
{
	std::istringstream mountinfo(
		// The default port, which mountinfo leaves out.
		"36 25 0:40 / /mnt/a rw,relatime shared:80 - nfs4 "
		"server:/a rw,vers=4.2,rsize=524288,proto=tcp,timeo=600,"
		"addr=192.0.2.2\n"
		"37 25 0:41 / /mnt/b rw - nfs server:/b rw,vers=3,port=20490,"
		"mountport=892,proto=tcp\n"
		"38 25 0:42 / /mnt/c\\040d rw - nfs4 server:/c rw,port=2049\n"
		"39 25 0:43 / /mnt/e rw - nfs4 other:/e rw,port=12049\n"
		"40 25 0:44 / /mnt/f rw - nfs4 again:/f rw,port=20490\n"
		// Not NFS, though it says port=.
		"41 25 0:45 / /mnt/g rw - cifs //server/g rw,port=445\n"
		"42 25 0:46 / /mnt/h rw - nfs4 server:/h rw,port=0\n");
	auto ports = nfs_server_ports(mountinfo);
	check(ports == std::vector<unsigned short>{12049, 20490},
	      "mountinfo: the NFS mounts' other ports, once each");
	std::ostringstream many;
	for (int i = 0; i < NETMON_NFS_PORTS + 3; ++i)
		many << "50 25 0:50 / /m" << i
		     << " rw - nfs4 s:/ rw,port=" << 3000 + i << "\n";
	std::istringstream lots(many.str());
	auto all = nfs_server_ports(lots);
	check(all.size() == NETMON_NFS_PORTS + 3, "all of them");
	check(nfs_ports_line(ports) ==
		      "netmon: NFS servers' ports: 2049 12049 20490\n",
	      "logged");
	std::string line = nfs_ports_line(all);
	check(line.find(" 3007; not told apart, past 8: 3008 3009 3010\n") !=
		      std::string::npos,
	      "and those past NETMON_NFS_PORTS, which count twice");
}

}  // namespace

int main()
{
	test_built();
	test_kernel();
	test_nfs_ports();
	return failures ? 1 : 0;
}
