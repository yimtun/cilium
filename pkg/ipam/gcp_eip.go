// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipam

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/datapath/eipnat"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/multicloud/metadata"
	"github.com/cilium/cilium/pkg/u8proto"
)

// Keep invalid addresses as zero values. The manager rejects the entire
// snapshot instead of accidentally acknowledging a partial set of rules.
func eipMappings(node *v2.CiliumNode) []eipnat.Mapping {
	var state []eipnat.Mapping
	for ip, b := range node.Status.MultiCloud.EIPs {
		pod, _ := netip.ParseAddr(ip)
		public, _ := netip.ParseAddr(b.PublicIP)
		m := eipnat.Mapping{Lease: b.PodUID, PodIP: pod, PublicIP: public, Policy: eipnat.Policy{Protocol: u8proto.TCP, Port: 9093}}
		if b.NATPeers != "" {
			for value := range strings.SplitSeq(b.NATPeers, ",") {
				peer, _ := netip.ParseAddr(value)
				m.Peers = append(m.Peers, peer)
			}
		}
		state = append(state, m)
	}
	slices.SortFunc(state, func(a, b eipnat.Mapping) int { return a.PodIP.Compare(b.PodIP) })
	return state
}

// Called under the node lock. Only enqueue immutable snapshots here.
func (n *nodeStore) updateEIPNAT(node *v2.CiliumNode) {
	if node == nil || node.Spec.MultiCloud.CloudProvider != metadata.CloudProviderGCP {
		if n.eipNAT != nil {
			n.eipNAT.UpdateDesiredState(nil)
		}
		return
	}
	if n.eipNAT == nil {
		var backend eipnat.Backend = unsupportedEIPDatapath{}
		if !n.conf.EnableIPv4Masquerade && !n.conf.TunnelingEnabled() {
			switch {
			case !n.conf.UnsafeDaemonConfigOption.EnableHostLegacyRouting:
				backend = eipnat.BPF{Path: bpf.MapPath(n.logger, eipnat.MapName)}
			case n.conf.DatapathMode == "veth":
				backend = eipnat.IPTables{}
			}
		}
		n.eipNAT = eipnat.New(backend, func(result eipnat.Result) {
			if result.Err != nil {
				n.logger.Warn("Unable to reconcile EIP NAT", logfields.Error, result.Err)
			}
			n.mutex.RLock()
			active := n.ownNode != nil && len(n.ownNode.Status.MultiCloud.EIPs) > 0
			n.mutex.RUnlock()
			if active {
				n.refreshTrigger.TriggerWithReason("EIP NAT result")
			}
		})
		// Same process lifetime as the local CiliumNode informer. Do not
		// acknowledge leases before restored endpoint IPs have been recorded.
		go func(m *eipnat.Manager) {
			<-n.restoreFinished
			m.Run(context.Background())
		}(n.eipNAT)
	}
	n.eipNAT.UpdateDesiredState(eipMappings(node))
}

// Never install iptables mappings on a path that can bypass netfilter.
type unsupportedEIPDatapath struct{}

func (unsupportedEIPDatapath) Apply(ctx context.Context, rules eipnat.Rules) error {
	if len(rules.ByPod) == 0 {
		return (eipnat.IPTables{}).Apply(ctx, rules)
	}
	return fmt.Errorf("GCP EIP requires native routing, disabled IPv4 masquerading and BPF host routing or legacy veth")
}
