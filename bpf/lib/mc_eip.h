/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#if defined(ENABLE_MC_EIP) && defined(ENABLE_IPV4) && defined(ENABLE_HOST_ROUTING) && defined(ENABLE_NODEPORT)
#define MC_EIP_ENABLED 1

/* Shared ABI with pkg/datapath/eipnat/bpf.go. The all-zero key selects
 * one immutable generation of both address indexes. Kinds 1-3 belong to the old TCP-only ABI.
 */
struct mc_eip_key {
	__u32 generation;
	__be32 address;
	__u32 reserved;
	__u32 kind;
};

struct mc_eip_value {
	union {
		__u32 generation;
		__be32 address;
	};
	__u32 reserved;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct mc_eip_key);
	__type(value, struct mc_eip_value);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG_COND);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} cilium_mc_eip4 __section_maps_btf;

enum mc_eip_kind {
	MC_EIP_BY_POD = 4,
	MC_EIP_BY_EIP = 5,
};

enum mc_eip_direction {
	MC_EIP_INGRESS,
	MC_EIP_EGRESS,
	MC_EIP_LOCAL,
};

static __always_inline const struct mc_eip_value *
mc_eip_lookup(__u32 gen, __be32 addr, __u32 kind)
{
	struct mc_eip_key key = {
		.generation = gen, .address = addr, .kind = kind,
	};

	return map_lookup_elem(&cilium_mc_eip4, &key);
}

/* Positive means translated. The caller must revalidate packet pointers.
 * On the wire the two EIPs are visible. CT and endpoint policy see the
 * local private address and the peer EIP in both directions.
 */
static __always_inline int
mc_eip_translate(struct __ctx_buff *ctx, struct iphdr *ip4, enum mc_eip_direction dir)
{
	const struct mc_eip_value *active, *mapping, *local;
	const bool ingress = dir == MC_EIP_INGRESS;
	__be32 src = ip4->saddr, dst = ip4->daddr;
	const __u8 proto = ip4->protocol;
	__be32 target, public_ip;
	bool has_l4;
	__u32 gen;
	int off, ret;

	active = mc_eip_lookup(0, 0, 0);
	if (!active)
		return 0;
	gen = active->generation;
	mapping = mc_eip_lookup(gen, ingress ? dst : src,
				ingress ? MC_EIP_BY_EIP : MC_EIP_BY_POD);
	if (!mapping)
		return 0;

	/* Same-node EIPs need both rewrites before local delivery. Remote
	 * traffic is translated at the device, outside Pod policy and CT.
	 */
	local = mc_eip_lookup(gen, ingress ? src : dst, MC_EIP_BY_EIP);
	if (dir == MC_EIP_LOCAL && !local)
		return 0;
	if (dir != MC_EIP_LOCAL && local)
		return DROP_INVALID;
	if (dir == MC_EIP_EGRESS && MC_EIP_EXCLUDED(dst))
		return 0;

	target = ingress ? mapping->address : (local ? local->address : dst);
	public_ip = mapping->address;
	off = ETH_HLEN + ipv4_hdrlen(ip4);
	has_l4 = ipfrag_has_l4_header(ipfrag_encode_ipv4(ip4));
	if (!ingress) {
		ret = snat_v4_rewrite_headers(ctx, proto, ETH_HLEN, has_l4, off,
					      src, public_ip, offsetof(struct iphdr, saddr),
					      0, 0, 0, 0);
		if (ret < 0)
			return ret;
	}
	if (ingress || dir == MC_EIP_LOCAL) {
		ret = snat_v4_rewrite_headers(ctx, proto, ETH_HLEN, has_l4, off,
					      dst, target, offsetof(struct iphdr, daddr),
					      0, 0, 0, 0);
		if (ret < 0)
			return ret;
	}
	return 1;
}
#endif
