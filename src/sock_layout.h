// Where struct sock_common keeps a socket's remote port, which netmon.bpf.c
// reads to tell the NFS client's own traffic apart. From the kernel's BTF
// when it has any; a Raspberry Pi kernel has none, and netmon.bpf.c then
// takes byte 12, where skc_dport has been since 2010.
#pragma once

#include <bpf/btf.h>

#include <cstring>
#include <optional>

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
