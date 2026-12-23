// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package eipnat

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"

	"github.com/cilium/cilium/pkg/option"
)

// Exclusions covers non-Internet destinations (including GCE metadata) and
// configured cluster ranges. The same list drives host BPF and iptables.
func Exclusions(c *option.DaemonConfig) []netip.Prefix {
	var out []netip.Prefix
	add := func(s string) {
		p, err := netip.ParsePrefix(s)
		// A default route does not describe a specific internal network.
		if err != nil || !p.Addr().Is4() || p.Bits() == 0 {
			return
		}
		for _, prev := range out {
			if prev.Bits() <= p.Bits() && prev.Contains(p.Addr()) {
				return
			}
		}
		out = append(out, p.Masked())
	}
	for _, block := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15",
		"224.0.0.0/3",
	} {
		add(block)
	}
	if c == nil {
		return out
	}
	if c.IPv4NativeRoutingCIDR != nil {
		add(c.IPv4NativeRoutingCIDR.String())
	}
	for _, subnet := range c.IPv4PodSubnets {
		add(subnet.String())
	}
	add(c.IPv4Range)
	add(c.IPv4ServiceRange)
	return out
}

// ExclusionMacro emits constant masks for clang to fold into the datapath.
func ExclusionMacro(prefixes []netip.Prefix) string {
	var tests []string
	for _, p := range prefixes {
		ip := p.Masked().Addr().As4()
		mask := ^uint32(0) << (32 - p.Bits())
		tests = append(tests, fmt.Sprintf("((bpf_ntohl(addr) & %#xU) == %#xU)", mask, binary.BigEndian.Uint32(ip[:])))
	}
	return "(" + strings.Join(tests, " || ") + ")"
}
