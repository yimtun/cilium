// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"github.com/cilium/cilium/pkg/ipam"
	"github.com/cilium/cilium/pkg/ipam/stats"
	ipamTypes "github.com/cilium/cilium/pkg/ipam/types"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/lock"
	multiCloudTypes "github.com/cilium/cilium/pkg/multicloud/eni/types"
	"github.com/cilium/cilium/pkg/multicloud/metadata"
)

const nodeInternalIPType = "InternalIP"

// Node represents a single cloud VM node and implements ipam.NodeOperations.
type Node struct {
	k8sObj     *v2.CiliumNode
	manager    *InstancesManager
	instanceID string
	clientKey  ClientKey
	mutex      lock.RWMutex

	// Newly assigned primary ENI addresses awaiting publication in spec.ipam.pool.
	pending map[string]string
}

func (n *Node) UpdatedNode(obj *v2.CiliumNode) {
	n.mutex.Lock()
	defer n.mutex.Unlock()
	n.k8sObj = obj
	for ip, eniID := range n.pending {
		if obj.Spec.IPAM.Pool[ip].Resource == eniID {
			delete(n.pending, ip)
		}
	}
}

func (n *Node) PopulateStatusFields(resource *v2.CiliumNode) {}

// eligible applies the per-node threshold after regional discovery. A nil
// threshold preserves each provider's existing policy. The primary IP of
// every selected interface is still excluded by managesIP.
func (n *Node) eligible(e *ENI) bool {
	first := n.k8sObj.Spec.ENI.FirstInterfaceIndex
	if n.clientKey.CloudProvider == metadata.CloudProviderOpenStack {
		// Neutron reports ports, not attachment indices.
		return first == nil || *first == 0
	}
	// A single-interface configuration must also exclude cached secondary NICs.
	if !e.Primary && n.secondaryENILimit() == 0 {
		return false
	}
	if first == nil {
		return !e.Primary || e.singleGCPNIC
	}
	if e.Primary {
		return *first == 0
	}
	return *first <= 1 || e.Number >= *first
}

func (n *Node) mayCreateENI() bool {
	if n.secondaryENILimit() == 0 {
		return false
	}
	first := n.k8sObj.Spec.ENI.FirstInterfaceIndex
	if first != nil && (*first < 0 || *first > 2147483647) {
		return false
	}
	switch n.clientKey.CloudProvider {
	case metadata.CloudProviderAWS:
		return true
	case metadata.CloudProviderTencent, metadata.CloudProviderAliyun:
		// Their attach APIs here cannot guarantee a particular device index.
		return first == nil || *first <= 1
	default:
		return false
	}
}

// forEachENI visits the interfaces used for Pod addresses on this node.
// Caller must hold n.mutex. The primary ENI may also carry non-Cilium IPs.
func (n *Node) forEachENI(visit func(*ENI)) error {
	instances, err := n.manager.snapshot(n.k8sObj)
	if err != nil {
		return err
	}
	if !instances.Exists(n.instanceID) {
		// Some providers list only secondary ENIs. New nodes may have none.
		return nil
	}
	return instances.ForeachInterface(n.instanceID, func(_, _ string, rev ipamTypes.InterfaceRevision) error {
		if e, ok := rev.Resource.(*ENI); ok && n.eligible(e) {
			visit(e)
		}
		return nil
	})
}

func (n *Node) managesIP(e *ENI, ip PrivateIP) bool {
	if ip.Primary || ip.PrivateIpAddress == getInternalIP(n.k8sObj) {
		return false
	}
	if ip.AddressID != "" || ip.PublicIP != "" {
		b, held := n.k8sObj.Status.MultiCloud.EIPs[ip.PrivateIpAddress]
		return held && b.EIPID != "" && b.PublicIP != "" && b.ENIID == e.NetworkInterfaceID &&
			(ip.AddressID == "" || b.EIPID == ip.AddressID) &&
			(ip.PublicIP == "" || b.PublicIP == ip.PublicIP)
	}
	if !e.Primary || e.singleGCPNIC {
		return true
	}
	addr := ip.PrivateIpAddress
	return n.k8sObj.Spec.IPAM.Pool[addr].Resource == e.NetworkInterfaceID ||
		n.pending[addr] == e.NetworkInterfaceID
}

// checkENICapacityAndGetSecurityGroups returns security groups from an existing cilium-eni
// in the instance cache, avoiding a cloud API call on subsequent ENI creations.
func (n *Node) checkENICapacityAndGetSecurityGroups() ([]string, error) {
	var sgs []string
	// Recheck the limit in case the cache changed after PrepareIPAllocation.
	secondary := 0
	err := n.forEachENI(func(e *ENI) {
		if !e.Primary {
			secondary++
		}
		if len(e.SecurityGroups) > 0 {
			sgs = e.SecurityGroups
		}
	})
	if err == nil && secondary >= n.secondaryENILimit() {
		return nil, fmt.Errorf("secondary ENI limit reached on %s", n.instanceID)
	}
	return sgs, err
}

// getInternalIP returns the node's primary private IP from the CiliumNode addresses.
func getInternalIP(node *v2.CiliumNode) string {
	for _, addr := range node.Spec.Addresses {
		if addr.Type == nodeInternalIPType {
			return addr.IP
		}
	}
	return ""
}

// CreateInterface creates a new ENI and attaches it to the node.
func (n *Node) CreateInterface(ctx context.Context, allocation *ipam.AllocationAction, scopedLog *slog.Logger) (int, string, error) {
	n.mutex.RLock()
	if !n.mayCreateENI() {
		n.mutex.RUnlock()
		return 0, "", fmt.Errorf("interface selection does not allow dynamic ENI creation")
	}
	key, obj := n.clientKey, n.k8sObj
	count := min(allocation.IPv4.MaxIPsToAllocate, n.secondaryIPLimit())
	securityGroups, err := n.checkENICapacityAndGetSecurityGroups()
	n.mutex.RUnlock()
	if err != nil {
		return 0, "", err
	}

	client, err := n.manager.allocator.getOrCreateClient(ctx, key)
	if err != nil {
		return 0, "", fmt.Errorf("get cloud client: %w", err)
	}

	vpcID := obj.Spec.MultiCloud.VPCID
	subnetID := obj.Spec.MultiCloud.SubnetID
	if len(securityGroups) == 0 {
		internalIP := getInternalIP(obj)
		securityGroups, err = client.GetSecurityGroups(ctx, n.instanceID, internalIP)
		if err != nil {
			return 0, "", fmt.Errorf("get security groups: %w", err)
		}
	}

	if count <= 0 {
		return 0, "", fmt.Errorf("no addresses requested for new ENI on %s", n.instanceID)
	}
	eniID, eni, err := client.CreateNetworkInterface(ctx, count, vpcID, subnetID, securityGroups)
	if err != nil {
		return 0, "", err
	}

	if err := client.WaitENIAvailable(ctx, eniID); err != nil {
		return 0, "", err
	}
	if aws, ok := client.(*awsClient); ok {
		first := int32(1)
		if idx := obj.Spec.ENI.FirstInterfaceIndex; idx != nil {
			first = max(first, int32(*idx))
		}
		eni.Number, err = aws.attachAt(ctx, n.instanceID, eniID, first)
		eni.Primary = false
	} else {
		err = client.AttachNetworkInterface(ctx, n.instanceID, eniID)
	}
	if err != nil {
		return 0, "", err
	}
	if err := client.WaitENIAttached(ctx, eniID); err != nil {
		return 0, "", err
	}

	n.manager.updateENI(n.instanceID, eni)
	return count, eniID, nil
}

// ResyncInterfacesAndIPs retrieves the available secondary IPs from the instance cache.
func (n *Node) ResyncInterfacesAndIPs(ctx context.Context, scopedLog *slog.Logger) (ipamTypes.AllocationMap, stats.InterfaceStats, error) {
	n.mutex.RLock()
	defer n.mutex.RUnlock()
	available := ipamTypes.AllocationMap{}
	found := false
	err := n.forEachENI(func(e *ENI) {
		found = true
		for _, ip := range e.PrivateIPAddresses {
			if n.managesIP(e, ip) {
				available[ip.PrivateIpAddress] = ipamTypes.AllocationIP{Resource: e.NetworkInterfaceID}
			}
		}
	})
	if err != nil {
		return nil, stats.InterfaceStats{}, err
	}
	if !found && !n.mayCreateENI() {
		return nil, stats.InterfaceStats{}, fmt.Errorf("no eligible ENI for %s, check firstInterfaceIndex and attached interfaces", n.instanceID)
	}
	return available, stats.InterfaceStats{}, nil
}

// PrepareIPAllocation returns an AllocationAction describing how many IPs can be allocated.
func (n *Node) PrepareIPAllocation(scopedLog *slog.Logger) (*ipam.AllocationAction, error) {
	a := &ipam.AllocationAction{}
	n.mutex.RLock()
	defer n.mutex.RUnlock()

	// Wait for the previous batch to reach the pool before requesting more.
	if len(n.pending) != 0 {
		return a, nil
	}
	eniCount := 0
	var selected *ENI
	err := n.forEachENI(func(e *ENI) {
		if !e.Primary {
			eniCount++
		}
		available := n.remainingIPs(e)
		if available > 0 && (selected == nil || (n.k8sObj.Spec.ENI.FirstInterfaceIndex != nil && interfaceBefore(e, selected))) {
			selected = e
			a.InterfaceID = e.NetworkInterfaceID
			a.IPv4.AvailableForAllocation = available
		}
	})
	if err != nil {
		return nil, err
	}

	if n.mayCreateENI() && a.InterfaceID == "" && eniCount < n.secondaryENILimit() {
		a.EmptyInterfaceSlots = 1
	}
	return a, nil
}

// Prefer the lowest eligible index when explicitly configured.
func interfaceBefore(a, b *ENI) bool {
	if a.Primary != b.Primary {
		return a.Primary
	}
	if a.Number != b.Number {
		return a.Number < b.Number
	}
	return a.NetworkInterfaceID < b.NetworkInterfaceID
}

// Caller must hold n.mutex. A resize may change the limit between
// planning an allocation and sending the request to the provider.
func (n *Node) remainingIPs(e *ENI) int {
	available := n.secondaryIPLimit()
	for _, ip := range e.PrivateIPAddresses {
		if !ip.Primary {
			available--
		}
	}
	return max(0, available)
}

// Recheck readiness when executing an action planned before a failed refresh.
func (n *Node) ipClient(ctx context.Context, id string) (CloudAPI, bool, int, error) {
	n.mutex.RLock()
	var selected *ENI
	remaining := 0
	err := n.forEachENI(func(e *ENI) {
		if e.NetworkInterfaceID == id {
			selected = e
			remaining = n.remainingIPs(e)
		}
	})
	n.mutex.RUnlock()
	if err != nil {
		return nil, false, 0, err
	}
	if selected == nil {
		return nil, false, 0, fmt.Errorf("ENI %s no longer eligible on %s", id, n.instanceID)
	}
	client, err := n.manager.allocator.getOrCreateClient(ctx, n.clientKey)
	return client, selected.Primary && !selected.singleGCPNIC, remaining, err
}

// AllocateIPs assigns secondary IPs to an existing ENI.
func (n *Node) AllocateIPs(ctx context.Context, a *ipam.AllocationAction) error {
	client, primary, remaining, err := n.ipClient(ctx, a.InterfaceID)
	if err != nil {
		return err
	}
	count := min(a.IPv4.MaxIPsToAllocate, a.IPv4.AvailableForAllocation, remaining)
	if count <= 0 || a.InterfaceID == "" {
		return fmt.Errorf("no ENI capacity for %s", n.instanceID)
	}
	ips, err := client.AssignPrivateIpAddresses(ctx, a.InterfaceID, count)
	if err != nil || !primary {
		return err
	}
	n.mutex.Lock()
	defer n.mutex.Unlock()
	if len(ips) == 0 || len(ips) > count {
		return fmt.Errorf("unexpected number of assigned addresses on %s: %d", a.InterfaceID, len(ips))
	}
	n.pending = make(map[string]string, len(ips))
	for _, ip := range ips {
		n.pending[ip] = a.InterfaceID
	}
	return nil
}

// AllocateStaticIP is not supported.
func (n *Node) AllocateStaticIP(ctx context.Context, tags ipamTypes.Tags) (string, error) {
	return "", fmt.Errorf("not implemented")
}

// PrepareIPRelease selects excess IPs to release.
func (n *Node) PrepareIPRelease(excessIPs int, scopedLog *slog.Logger) *ipam.ReleaseAction {
	r := &ipam.ReleaseAction{}
	n.mutex.RLock()
	defer n.mutex.RUnlock()

	err := n.forEachENI(func(e *ENI) {
		// The cloud API releases addresses from one interface per request.
		if r.InterfaceID != "" {
			return
		}
		for _, ip := range e.PrivateIPAddresses {
			if len(r.IPsToRelease) >= excessIPs {
				break
			}
			if _, held := n.k8sObj.Status.MultiCloud.EIPs[ip.PrivateIpAddress]; held {
				continue
			}
			if _, used := n.k8sObj.Status.IPAM.Used[ip.PrivateIpAddress]; !used && n.managesIP(e, ip) {
				r.InterfaceID = e.NetworkInterfaceID
				r.IPsToRelease = append(r.IPsToRelease, ip.PrivateIpAddress)
			}
		}
	})
	if err != nil {
		return &ipam.ReleaseAction{}
	}
	return r
}

// ReleaseIPs releases secondary IPs from an ENI.
func (n *Node) ReleaseIPs(ctx context.Context, r *ipam.ReleaseAction) error {
	n.mutex.RLock()
	for _, ip := range r.IPsToRelease {
		if _, held := n.k8sObj.Status.MultiCloud.EIPs[ip]; held {
			n.mutex.RUnlock()
			return fmt.Errorf("refusing to release EIP-protected address %s", ip)
		}
	}
	n.mutex.RUnlock()
	client, primary, _, err := n.ipClient(ctx, r.InterfaceID)
	if err != nil {
		return err
	}
	if primary {
		// Recheck the shared ENI after the agent's release handshake.
		instance, err := client.GetInstance(ctx, n.instanceID)
		if err != nil {
			return err
		}
		eni, ok := instance.Interfaces[r.InterfaceID].Resource.(*ENI)
		if !ok || !eni.Primary {
			return fmt.Errorf("primary ENI %s not found", r.InterfaceID)
		}
		if err := n.validatePrimaryRelease(eni, r.IPsToRelease); err != nil {
			return err
		}
	}
	return client.UnassignPrivateIpAddresses(ctx, r.InterfaceID, r.IPsToRelease)
}

func (n *Node) validatePrimaryRelease(eni *ENI, ips []string) error {
	n.mutex.RLock()
	defer n.mutex.RUnlock()
	for _, addr := range ips {
		_, used := n.k8sObj.Status.IPAM.Used[addr]
		owned := n.k8sObj.Spec.IPAM.Pool[addr].Resource == eni.NetworkInterfaceID
		if used || !owned || !slices.ContainsFunc(eni.PrivateIPAddresses, func(ip PrivateIP) bool {
			return ip.PrivateIpAddress == addr && n.managesIP(eni, ip)
		}) {
			return fmt.Errorf("refusing to release unverified address %s on primary ENI %s", addr, eni.NetworkInterfaceID)
		}
	}
	return nil
}

func (n *Node) ReleaseIPPrefixes(ctx context.Context, r *ipam.ReleaseAction) error { return nil }

func (n *Node) GetMaximumAllocatableIPv4() int {
	n.mutex.RLock()
	defer n.mutex.RUnlock()
	interfaces := n.secondaryENILimit()
	first := n.k8sObj.Spec.ENI.FirstInterfaceIndex
	if (first != nil && *first == 0) || (first == nil && (n.clientKey.CloudProvider == metadata.CloudProviderGCP || n.clientKey.CloudProvider == metadata.CloudProviderOpenStack)) {
		interfaces++
	}
	if !n.mayCreateENI() {
		count := 0
		if err := n.forEachENI(func(*ENI) { count++ }); err == nil {
			interfaces = min(interfaces, count)
		}
	}
	return interfaces * n.secondaryIPLimit()
}

func (n *Node) GetMinimumAllocatableIPv4() int { return multiCloudTypes.DefaultPreAllocate }

// Reserve slot zero for the primary NIC even when it can host Pod IPs.
// A higher starting index also reserves the skipped secondary slots.
func (n *Node) secondaryENILimit() int {
	total := n.k8sObj.Spec.MultiCloud.MaxInterfaces
	if total == 0 {
		total = multiCloudTypes.DefaultMaxInterfaces
	}
	first := 1
	if index := n.k8sObj.Spec.ENI.FirstInterfaceIndex; index != nil {
		first = max(first, *index)
	}
	return max(0, total-first)
}

func (n *Node) secondaryIPLimit() int {
	total := n.k8sObj.Spec.MultiCloud.MaxIPv4PerInterface
	if total == 0 {
		total = multiCloudTypes.DefaultMaxIPv4PerInterface
	}
	// The primary address consumes a slot even if cloud discovery omits it.
	return total - 1
}

func (n *Node) IsPrefixDelegated() bool { return false }
