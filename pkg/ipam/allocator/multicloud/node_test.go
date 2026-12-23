// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	awsTypes "github.com/cilium/cilium/pkg/aws/eni/types"
	"github.com/cilium/cilium/pkg/ipam"
	ipamTypes "github.com/cilium/cilium/pkg/ipam/types"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/multicloud/metadata"
)

func testInterfaceNode(provider string, enis ...*ENI) *Node {
	mgr := newInstancesManager(slog.Default(), &AllocatorMultiCloud{})
	obj := &v2.CiliumNode{}
	obj.Spec.InstanceID = "i-1"
	obj.Spec.MultiCloud.CloudProvider = provider
	obj.Spec.MultiCloud.Region = "test"
	n := mgr.CreateNode(obj, nil).(*Node)
	instances := ipamTypes.NewInstanceMap()
	for _, e := range enis {
		instances.Update(obj.Spec.InstanceID, ipamTypes.InterfaceRevision{Resource: e})
	}
	mgr.regions[n.clientKey] = regionCache{instances: instances, ready: true}
	return n
}

func TestFirstInterfaceIndex(t *testing.T) {
	n := testInterfaceNode(metadata.CloudProviderTencent,
		&ENI{NetworkInterfaceID: "primary", Primary: true, PrivateIPAddresses: []PrivateIP{
			{PrivateIpAddress: "10.0.0.1", Primary: true}, {PrivateIpAddress: "10.0.0.2"}, {PrivateIpAddress: "10.0.0.3"},
		}},
		&ENI{NetworkInterfaceID: "one", Number: 1, PrivateIPAddresses: []PrivateIP{{PrivateIpAddress: "10.0.1.1", Primary: true}, {PrivateIpAddress: "10.0.1.2"}}},
		&ENI{NetworkInterfaceID: "two", Number: 2, PrivateIPAddresses: []PrivateIP{{PrivateIpAddress: "10.0.2.1", Primary: true}, {PrivateIpAddress: "10.0.2.2"}}})
	n.k8sObj.Spec.IPAM.Pool = ipamTypes.AllocationMap{"10.0.0.2": {Resource: "primary"}}
	log := slog.Default()
	for _, tc := range []struct {
		first    int
		selected string
		ips      []string
	}{
		{-1, "", []string{"10.0.1.2", "10.0.2.2"}},
		{0, "primary", []string{"10.0.0.2", "10.0.1.2", "10.0.2.2"}},
		{1, "one", []string{"10.0.1.2", "10.0.2.2"}},
		{2, "two", []string{"10.0.2.2"}},
	} {
		if tc.first >= 0 {
			n.k8sObj.Spec.ENI.FirstInterfaceIndex = &tc.first
		}
		pool, _, err := n.ResyncInterfacesAndIPs(t.Context(), log)
		require.NoError(t, err)
		require.Len(t, pool, len(tc.ips))
		for _, ip := range tc.ips {
			require.Contains(t, pool, ip)
		}
		a, err := n.PrepareIPAllocation(log)
		require.NoError(t, err)
		if tc.selected != "" {
			require.Equal(t, tc.selected, a.InterfaceID)
		} else {
			require.Contains(t, []string{"one", "two"}, a.InterfaceID)
		}
		r := n.PrepareIPRelease(1, log)
		require.Len(t, r.IPsToRelease, 1)
		require.Contains(t, tc.ips, r.IPsToRelease[0])
	}
	_, _, _, err := n.ipClient(t.Context(), "one")
	require.ErrorContains(t, err, "no longer eligible")
	three := 3
	n.k8sObj.Spec.ENI.FirstInterfaceIndex = &three
	_, _, err = n.ResyncInterfacesAndIPs(t.Context(), log)
	require.ErrorContains(t, err, "no eligible ENI")
}

func TestFirstInterfaceProviderDefaults(t *testing.T) {
	zero, one, two := 0, 1, 2
	primary := &ENI{Primary: true}
	secondary := &ENI{}
	n := testInterfaceNode(metadata.CloudProviderTencent)
	require.False(t, n.eligible(primary))
	require.True(t, n.eligible(secondary))
	require.True(t, n.mayCreateENI())

	n = testInterfaceNode(metadata.CloudProviderGCP)
	single := gcpBuildENI("vm", &gcpNIC{Name: "nic0"}, true)
	require.True(t, n.eligible(single))
	require.False(t, n.eligible(gcpBuildENI("vm", &gcpNIC{Name: "nic0"}, false)))
	n.k8sObj.Spec.ENI.FirstInterfaceIndex = &one
	require.False(t, n.eligible(single))
	n.k8sObj.Spec.ENI.FirstInterfaceIndex = &two
	require.True(t, n.eligible(gcpBuildENI("vm", &gcpNIC{Name: "nic2"}, false)))
	require.False(t, n.mayCreateENI())

	n = testInterfaceNode(metadata.CloudProviderAzure)
	n.k8sObj.Spec.ENI.FirstInterfaceIndex = &one
	require.True(t, n.eligible(secondary))
	n.k8sObj.Spec.ENI.FirstInterfaceIndex = &two
	require.False(t, n.eligible(secondary))

	n = testInterfaceNode(metadata.CloudProviderOpenStack)
	require.True(t, n.eligible(secondary))
	n.k8sObj.Spec.ENI.FirstInterfaceIndex = &one
	require.False(t, n.eligible(secondary))

	n = testInterfaceNode(metadata.CloudProviderAWS)
	e := convertAWSENI(&awsTypes.ENI{IP: "10.0.0.1", Addresses: []string{"10.0.0.1", "10.0.0.2"}, ID: "eni0"})
	require.False(t, n.eligible(e))
	n.k8sObj.Spec.ENI.FirstInterfaceIndex = &zero
	require.True(t, n.eligible(e))
	require.Len(t, e.PrivateIPAddresses, 2)
	require.False(t, n.managesIP(e, e.PrivateIPAddresses[1]))
	n.pending = map[string]string{"10.0.0.2": "eni0"}
	require.True(t, n.managesIP(e, e.PrivateIPAddresses[1]))
	require.False(t, n.managesIP(e, e.PrivateIPAddresses[0]))
	n.k8sObj.Spec.ENI.FirstInterfaceIndex = &two
	require.True(t, n.eligible(convertAWSENI(&awsTypes.ENI{Number: 2})))
	require.True(t, n.mayCreateENI())
}

type recordingClient struct {
	CloudAPI
	created, assigned int
}

func (c *recordingClient) CreateNetworkInterface(_ context.Context, count int, _, _ string, _ []string) (string, *ENI, error) {
	c.created = count
	return "new", &ENI{NetworkInterfaceID: "new"}, nil
}
func (*recordingClient) WaitENIAvailable(context.Context, string) error               { return nil }
func (*recordingClient) WaitENIAttached(context.Context, string) error                { return nil }
func (*recordingClient) AttachNetworkInterface(context.Context, string, string) error { return nil }
func (c *recordingClient) AssignPrivateIpAddresses(_ context.Context, _ string, count int) ([]string, error) {
	c.assigned = count
	return []string{"10.0.0.4"}, nil
}

func TestSecondaryIPLimit(t *testing.T) {
	n := testInterfaceNode(metadata.CloudProviderTencent, &ENI{NetworkInterfaceID: "one", SecurityGroups: []string{"sg"}, PrivateIPAddresses: []PrivateIP{
		{PrivateIpAddress: "10.0.0.1", Primary: true}, {PrivateIpAddress: "10.0.0.2"}, {PrivateIpAddress: "10.0.0.3"},
	}})
	require.Equal(t, 6, n.secondaryIPLimit())
	c := &recordingClient{}
	n.manager.allocator.clients = map[ClientKey]CloudAPI{n.clientKey: c}
	n.k8sObj.Spec.MultiCloud.MaxIPv4PerInterface = 4
	require.Equal(t, 6, n.GetMinimumAllocatableIPv4())
	require.Equal(t, 12, n.GetMaximumAllocatableIPv4())
	a, err := n.PrepareIPAllocation(slog.Default())
	require.NoError(t, err)
	require.Equal(t, 1, a.IPv4.AvailableForAllocation)
	a.IPv4.MaxIPsToAllocate = 7
	require.NoError(t, n.AllocateIPs(t.Context(), a))
	require.Equal(t, 1, c.assigned)
	for _, want := range []int{2, 7} {
		action := &ipam.AllocationAction{}
		action.IPv4.MaxIPsToAllocate = want
		count, _, err := n.CreateInterface(t.Context(), action, slog.Default())
		require.NoError(t, err)
		require.Equal(t, min(want, 3), count)
		require.Equal(t, count, c.created)
	}
}

func TestSecondaryENILimit(t *testing.T) {
	n := testInterfaceNode(metadata.CloudProviderTencent,
		&ENI{NetworkInterfaceID: "primary", Primary: true, PrivateIPAddresses: []PrivateIP{{PrivateIpAddress: "10.0.0.2"}}},
		&ENI{NetworkInterfaceID: "one", Number: 1, PrivateIPAddresses: []PrivateIP{{PrivateIpAddress: "10.0.1.2"}}})
	require.Equal(t, 24, n.GetMaximumAllocatableIPv4())
	n.k8sObj.Spec.MultiCloud.MaxIPv4PerInterface = 2
	n.k8sObj.Spec.MultiCloud.MaxInterfaces = 3
	require.Equal(t, 2, n.GetMaximumAllocatableIPv4())
	zero := 0
	n.k8sObj.Spec.ENI.FirstInterfaceIndex = &zero
	require.Equal(t, 3, n.GetMaximumAllocatableIPv4())
	a, err := n.PrepareIPAllocation(slog.Default())
	require.NoError(t, err)
	require.Equal(t, 1, a.EmptyInterfaceSlots)
	n.manager.updateENI(n.instanceID, &ENI{NetworkInterfaceID: "two", Number: 2, PrivateIPAddresses: []PrivateIP{{PrivateIpAddress: "10.0.2.2"}}})
	_, _, err = n.CreateInterface(t.Context(), a, slog.Default())
	require.ErrorContains(t, err, "secondary ENI limit reached")
	a, err = n.PrepareIPAllocation(slog.Default())
	require.NoError(t, err)
	require.Zero(t, a.EmptyInterfaceSlots)
}

func TestInstanceTotals(t *testing.T) {
	n := testInterfaceNode(metadata.CloudProviderAWS, &ENI{Primary: true, NetworkInterfaceID: "primary"})
	n.k8sObj.Spec.MultiCloud.MaxInterfaces = 4
	n.k8sObj.Spec.MultiCloud.MaxIPv4PerInterface = 10
	for first, want := range []int{36, 27, 18, 9, 0} {
		n.k8sObj.Spec.ENI.FirstInterfaceIndex = &first
		require.Equal(t, want, n.GetMaximumAllocatableIPv4())
		require.Equal(t, first < 4, n.mayCreateENI())
	}
	zero := 0
	n.k8sObj.Spec.ENI.FirstInterfaceIndex = &zero
	n.k8sObj.Spec.MultiCloud.MaxInterfaces = 1
	require.False(t, n.mayCreateENI())
	require.Equal(t, 9, n.GetMaximumAllocatableIPv4())
	a, err := n.PrepareIPAllocation(slog.Default())
	require.NoError(t, err)
	require.Equal(t, 9, a.IPv4.AvailableForAllocation)
	require.Zero(t, a.EmptyInterfaceSlots)
}

func TestSameInstanceResize(t *testing.T) {
	n := testInterfaceNode(metadata.CloudProviderTencent, &ENI{NetworkInterfaceID: "one", Number: 1, PrivateIPAddresses: []PrivateIP{{PrivateIpAddress: "10.0.0.2"}}})
	c := &recordingClient{}
	n.manager.allocator.clients = map[ClientKey]CloudAPI{n.clientKey: c}
	// A CiliumNode from a previous agent has no explicit limits.
	require.Equal(t, 24, n.GetMaximumAllocatableIPv4())
	update := n.k8sObj.DeepCopy()
	update.Spec.MultiCloud.InstanceType = "large"
	update.Spec.MultiCloud.MaxInterfaces = 5
	update.Spec.MultiCloud.MaxIPv4PerInterface = 10
	n.UpdatedNode(update)
	require.Equal(t, 36, n.GetMaximumAllocatableIPv4())
	plan, err := n.PrepareIPAllocation(slog.Default())
	require.NoError(t, err)
	require.Equal(t, 8, plan.IPv4.AvailableForAllocation)
	plan.IPv4.MaxIPsToAllocate = 8
	small := update.DeepCopy()
	small.Spec.MultiCloud.InstanceType = "small"
	small.Spec.MultiCloud.MaxInterfaces = 2
	small.Spec.MultiCloud.MaxIPv4PerInterface = 3
	n.UpdatedNode(small)
	require.Equal(t, small.Spec.InstanceID, n.instanceID)
	require.Equal(t, 2, n.GetMaximumAllocatableIPv4())
	require.NoError(t, n.AllocateIPs(t.Context(), plan))
	require.Equal(t, 1, c.assigned)
	_, _, err = n.CreateInterface(t.Context(), plan, slog.Default())
	require.ErrorContains(t, err, "secondary ENI limit reached")
	require.Zero(t, c.created)
}

func TestSingleInterfaceByConfiguration(t *testing.T) {
	primary := &ENI{NetworkInterfaceID: "primary", Primary: true, PrivateIPAddresses: []PrivateIP{
		{PrivateIpAddress: "10.0.0.1", Primary: true}, {PrivateIpAddress: "10.0.0.2"}, {PrivateIpAddress: "10.0.0.3"},
	}}
	secondary := &ENI{NetworkInterfaceID: "secondary", Number: 1, PrivateIPAddresses: []PrivateIP{{PrivateIpAddress: "10.0.1.2"}}}
	n := testInterfaceNode(metadata.CloudProviderTencent, primary, secondary)
	zero := 0
	n.k8sObj.Spec.ENI.FirstInterfaceIndex = &zero
	n.k8sObj.Spec.MultiCloud.MaxInterfaces = 1
	n.k8sObj.Spec.IPAM.Pool = ipamTypes.AllocationMap{"10.0.0.2": {Resource: "primary"}}
	require.True(t, n.eligible(primary))
	require.False(t, n.eligible(secondary))
	require.False(t, n.mayCreateENI())
	require.Equal(t, 6, n.GetMaximumAllocatableIPv4())
	pool, _, err := n.ResyncInterfacesAndIPs(t.Context(), slog.Default())
	require.NoError(t, err)
	require.Equal(t, n.k8sObj.Spec.IPAM.Pool, pool)
	require.Error(t, n.validatePrimaryRelease(primary, []string{"10.0.0.3"}))
	require.NoError(t, n.validatePrimaryRelease(primary, []string{"10.0.0.2"}))
}
