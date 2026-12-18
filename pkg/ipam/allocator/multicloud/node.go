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
	"github.com/cilium/cilium/pkg/multicloud/metadata"
)

const nodeInternalIPType = "InternalIP"

const (
	maxSecondaryIPsPerENI       = 6
	maxSecondaryENIsPerInstance = 4
)

// Node represents a single cloud VM node and implements ipam.NodeOperations.
type Node struct {
	logger     *slog.Logger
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

	// If the clientKey was created before the agent wrote cloud metadata,
	// pick it up now so subsequent operations use the correct cloud client.
	if n.clientKey.CloudProvider == "" && obj.Spec.MultiCloud.CloudProvider != "" {
		newKey := ClientKey{
			CloudProvider: obj.Spec.MultiCloud.CloudProvider,
			Region:        obj.Spec.MultiCloud.Region,
		}
		n.clientKey = newKey
		n.manager.mutex.Lock()
		n.manager.nodeToKey[n.instanceID] = newKey
		n.manager.mutex.Unlock()
		if _, err := n.manager.allocator.getOrCreateClient(context.Background(), newKey); err != nil {
			n.logger.Warn("Failed to initialise cloud client after node update",
				"nodeName", obj.Name,
				"cloudProvider", newKey.CloudProvider,
				"region", newKey.Region,
				"error", err,
			)
		}
	}
}

func (n *Node) PopulateStatusFields(resource *v2.CiliumNode) {}

// Caller must hold n.mutex. Only this model uses the existing primary ENI.
func (n *Node) usesPrimaryENI() bool {
	spec := n.k8sObj.Spec.MultiCloud
	return spec.CloudProvider == metadata.CloudProviderTencent && spec.InstanceType == "BMI5.24XLARGE384"
}

// forEachENI visits the interfaces used for Pod addresses on this node.
// Caller must hold n.mutex. The primary ENI may also carry non-Cilium IPs.
func (n *Node) forEachENI(visit func(*ENI)) {
	// An empty key asks InstanceMap to iterate over every instance.
	if n.instanceID == "" {
		return
	}
	primary := n.usesPrimaryENI()
	n.manager.mutex.RLock()
	instances := n.manager.instances
	n.manager.mutex.RUnlock()
	instances.ForeachInterface(n.instanceID, func(_, _ string, rev ipamTypes.InterfaceRevision) error {
		if e, ok := rev.Resource.(*ENI); ok && e.Primary == primary {
			visit(e)
		}
		return nil
	})
}

func (n *Node) managesIP(e *ENI, ip PrivateIP) bool {
	if ip.Primary {
		return false
	}
	if !e.Primary {
		return true
	}
	addr := ip.PrivateIpAddress
	return addr != getInternalIP(n.k8sObj) && (n.k8sObj.Spec.IPAM.Pool[addr].Resource == e.NetworkInterfaceID ||
		n.pending[addr] == e.NetworkInterfaceID)
}

// getSecurityGroupsFromCache returns security groups from an existing cilium-eni
// in the instance cache, avoiding a cloud API call on subsequent ENI creations.
func (n *Node) getSecurityGroupsFromCache() []string {
	var sgs []string
	n.forEachENI(func(e *ENI) {
		if len(e.SecurityGroups) > 0 {
			sgs = e.SecurityGroups
		}
	})
	return sgs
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
	if n.usesPrimaryENI() {
		n.mutex.RUnlock()
		return 0, "", fmt.Errorf("cannot create a secondary ENI in primary ENI mode")
	}
	key, obj := n.clientKey, n.k8sObj
	securityGroups := n.getSecurityGroupsFromCache()
	n.mutex.RUnlock()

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

	eniID, eni, err := client.CreateNetworkInterface(ctx, maxSecondaryIPsPerENI, vpcID, subnetID, securityGroups)
	if err != nil {
		return 0, "", err
	}

	if err := client.WaitENIAvailable(ctx, eniID); err != nil {
		return 0, "", err
	}
	if err := client.AttachNetworkInterface(ctx, n.instanceID, eniID); err != nil {
		return 0, "", err
	}
	if err := client.WaitENIAttached(ctx, eniID); err != nil {
		return 0, "", err
	}

	n.manager.updateENI(n.instanceID, eni)
	return maxSecondaryIPsPerENI, eniID, nil
}

// ResyncInterfacesAndIPs retrieves the available secondary IPs from the instance cache.
func (n *Node) ResyncInterfacesAndIPs(ctx context.Context, scopedLog *slog.Logger) (ipamTypes.AllocationMap, stats.InterfaceStats, error) {
	n.mutex.RLock()
	defer n.mutex.RUnlock()
	available := ipamTypes.AllocationMap{}
	found := false
	n.forEachENI(func(e *ENI) {
		found = true
		for _, ip := range e.PrivateIPAddresses {
			if n.managesIP(e, ip) {
				available[ip.PrivateIpAddress] = ipamTypes.AllocationIP{Resource: e.NetworkInterfaceID}
			}
		}
	})
	if n.usesPrimaryENI() && !found {
		return nil, stats.InterfaceStats{}, fmt.Errorf("primary ENI not found for %s", n.instanceID)
	}
	return available, stats.InterfaceStats{}, nil
}

// PrepareIPAllocation returns an AllocationAction describing how many IPs can be allocated.
func (n *Node) PrepareIPAllocation(scopedLog *slog.Logger) (*ipam.AllocationAction, error) {
	a := &ipam.AllocationAction{}
	n.mutex.RLock()
	defer n.mutex.RUnlock()

	// Wait for the previous batch to reach the pool before requesting more.
	if n.usesPrimaryENI() && len(n.pending) != 0 {
		return a, nil
	}
	eniCount := 0
	n.forEachENI(func(e *ENI) {
		eniCount++
		available := maxSecondaryIPsPerENI
		for _, ip := range e.PrivateIPAddresses {
			if n.managesIP(e, ip) {
				available--
			}
		}
		if available > 0 && a.InterfaceID == "" {
			a.InterfaceID = e.NetworkInterfaceID
			a.IPv4.AvailableForAllocation = available
		}
	})

	if !n.usesPrimaryENI() && a.InterfaceID == "" && eniCount < maxSecondaryENIsPerInstance {
		a.EmptyInterfaceSlots = 1
	}
	return a, nil
}

// AllocateIPs assigns secondary IPs to an existing ENI.
func (n *Node) AllocateIPs(ctx context.Context, a *ipam.AllocationAction) error {
	n.mutex.RLock()
	key, primary := n.clientKey, n.usesPrimaryENI()
	n.mutex.RUnlock()
	client, err := n.manager.allocator.getOrCreateClient(ctx, key)
	if err != nil {
		return err
	}
	count := a.IPv4.MaxIPsToAllocate
	if primary {
		count = min(count, a.IPv4.AvailableForAllocation)
		if count <= 0 || a.InterfaceID == "" {
			return fmt.Errorf("no primary ENI capacity for %s", n.instanceID)
		}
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

	n.forEachENI(func(e *ENI) {
		// The cloud API releases addresses from one interface per request.
		if r.InterfaceID != "" {
			return
		}
		for _, ip := range e.PrivateIPAddresses {
			if len(r.IPsToRelease) >= excessIPs {
				break
			}
			if _, used := n.k8sObj.Status.IPAM.Used[ip.PrivateIpAddress]; !used && n.managesIP(e, ip) {
				r.InterfaceID = e.NetworkInterfaceID
				r.IPsToRelease = append(r.IPsToRelease, ip.PrivateIpAddress)
			}
		}
	})
	return r
}

// ReleaseIPs releases secondary IPs from an ENI.
func (n *Node) ReleaseIPs(ctx context.Context, r *ipam.ReleaseAction) error {
	n.mutex.RLock()
	key, primary := n.clientKey, n.usesPrimaryENI()
	n.mutex.RUnlock()
	client, err := n.manager.allocator.getOrCreateClient(ctx, key)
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
	if n.usesPrimaryENI() {
		return maxSecondaryIPsPerENI
	}
	return maxSecondaryENIsPerInstance * maxSecondaryIPsPerENI
}

func (n *Node) GetMinimumAllocatableIPv4() int { return maxSecondaryIPsPerENI }

func (n *Node) IsPrefixDelegated() bool { return false }
