/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#if defined(ENABLE_MC_EIP) && defined(ENABLE_IPV4) && defined(ENABLE_HOST_ROUTING) && defined(ENABLE_NODEPORT)
#define MC_EIP_ENABLED 1

/* Shared ABI with pkg/datapath/eipnat/bpf.go. The all-zero key selects
 * one immutable generation of both address indexes and the peer policy.
 */
struct mc_eip_key {
	__u32 generation;
	__be32 address;
	__be32 peer;
	__u32 kind;
};

struct mc_eip_value {
	union {
		__u32 generation;
		__be32 address;
	};
	__be16 port;
	__u8 protocol;
	__u8 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct mc_eip_key);
	__type(value, struct mc_eip_value);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG_COND);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} cilium_mc_eip4 __section_maps_btf;

enum mc_eip_direction {
	MC_EIP_INGRESS,
	MC_EIP_EGRESS,
	MC_EIP_LOCAL,
};

static __always_inline const struct mc_eip_value *
mc_eip_lookup(__u32 gen, __be32 addr, __be32 peer, __u32 kind)
{
	struct mc_eip_key key = {
		.generation = gen, .address = addr, .peer = peer, .kind = kind,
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
	const struct mc_eip_value *active, *mapping, *policy, *local;
	const bool ingress = dir == MC_EIP_INGRESS;
	__be32 src = ip4->saddr, dst = ip4->daddr;
	__be32 pod, public_ip, peer, target;
	struct ipv4_ct_tuple tuple = {};
	__u32 gen;
	int off, ret;

	if (ip4->protocol != IPPROTO_TCP)
		return 0;
	active = mc_eip_lookup(0, 0, 0, 0);
	if (!active)
		return 0;
	gen = active->generation;
	mapping = mc_eip_lookup(gen, ingress ? dst : src, 0, ingress ? 2 : 1);
	if (!mapping)
		return 0;
	pod = ingress ? mapping->address : src;
	public_ip = ingress ? dst : mapping->address;
	peer = ingress ? src : dst;
	policy = mc_eip_lookup(gen, public_ip, peer, 3);
	if (!policy || policy->protocol != IPPROTO_TCP)
		return 0;
	local = mc_eip_lookup(gen, peer, 0, 2);
	if (dir == MC_EIP_LOCAL && !local)
		return 0;
	if (dir != MC_EIP_LOCAL && local)
		return DROP_INVALID;
	target = ingress ? pod : (local ? local->address : dst);
	if (ipfrag_is_fragment(ipfrag_encode_ipv4(ip4)))
		return DROP_FRAG_NOSUPPORT;
	off = ETH_HLEN + ipv4_hdrlen(ip4);
	/* CT stores wire source port first, in the dport member. */
	tuple.saddr = ingress ? peer : pod;
	tuple.daddr = ingress ? pod : peer;
	tuple.nexthdr = IPPROTO_TCP;
	if (ctx_load_bytes(ctx, off, &tuple.dport, 4) < 0)
		return DROP_CT_INVALID_HDR;
	if (tuple.sport != policy->port) {
		if (tuple.dport != policy->port)
			return 0;
		if (ingress) {
			if (!ct_has_egress_entry4(get_ct_map4(&tuple), &tuple))
				return 0;
		} else if (!ct_is_reply4(get_ct_map4(&tuple), &tuple)) {
			return 0;
		}
	}
	if (!ingress) {
		ret = snat_v4_rewrite_headers(ctx, IPPROTO_TCP, ETH_HLEN, true, off,
					      src, public_ip, offsetof(struct iphdr, saddr),
					      0, 0, 0, 0);
		if (ret < 0)
			return ret;
	}
	if (ingress || dir == MC_EIP_LOCAL) {
		ret = snat_v4_rewrite_headers(ctx, IPPROTO_TCP, ETH_HLEN, true, off,
					      dst, target, offsetof(struct iphdr, daddr),
					      0, 0, 0, 0);
		if (ret < 0)
			return ret;
	}
	return 1;
}
#endif
