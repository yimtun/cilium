// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/vpc"

	mc "github.com/cilium/cilium/pkg/multicloud/eni/types"
)

type alibabaEIPs struct {
	*alibabaClient
	// The controller serializes reconciliation. Use the exact attachment it
	// checked this pass as the precondition for UnassociateEipAddress.
	snapshot map[string]address
}

func alibabaEIPTags(e vpc.EipAddress) Tags {
	tags := Tags{}
	for _, tag := range e.Tags.Tag {
		tags[tag.Key] = tag.Value
	}
	return tags
}

func alibabaAddress(e vpc.EipAddress, tags Tags) address {
	a := address{id: e.AllocationId, public: e.IpAddress, pool: tags["pool"], owner: tags["owner"],
		private: e.PrivateIpAddress, instance: e.InstanceId, state: "UNKNOWN",
		disabled: e.ServiceManaged != 0 || len(e.OperationLocks.LockReason) > 0 || (e.BusinessStatus != "" && e.BusinessStatus != "Normal")}
	if e.InstanceType == "NetworkInterface" {
		a.eni = e.InstanceId
	}
	switch e.Status {
	case "Available":
		a.state = "UNBIND"
	case "Associating":
		a.state = "BINDING"
	case "Unassociating":
		a.state = "UNBINDING"
	case "InUse":
		if a.eni != "" && a.private != "" && (e.Mode == "" || e.Mode == "NAT") {
			a.state = "BIND"
		}
	}
	return a
}

func (c *alibabaEIPs) list(ctx context.Context, cluster string) (map[string]address, error) {
	c.snapshot = nil
	result := map[string]address{}
	total := -1
	for page := 1; ; page++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		req := vpc.CreateDescribeEipAddressesRequest()
		req.Tag = &[]vpc.DescribeEipAddressesTag{{Key: "managed-by", Value: "cilium-multicloud"}, {Key: "cluster", Value: cluster}}
		req.PageNumber, req.PageSize = requests.NewInteger(page), requests.NewInteger(100)
		resp, err := c.vpcClient.DescribeEipAddresses(req)
		if err != nil {
			return nil, err
		}
		if resp == nil || resp.PageNumber != page || resp.TotalCount < 0 || (page > 1 && total != resp.TotalCount) {
			return nil, fmt.Errorf("inconsistent DescribeEipAddresses page %d", page)
		}
		total = resp.TotalCount
		entries := resp.EipAddresses.EipAddress
		for _, e := range entries {
			tags := alibabaEIPTags(e)
			id := e.AllocationId
			if id == "" || result[id].id != "" || e.IpAddress == "" || !tags.managedBy(cluster) {
				return nil, fmt.Errorf("unexpected or duplicate Alibaba EIP %q", id)
			}
			result[id] = alibabaAddress(e, tags)
		}
		if len(result) == total {
			c.snapshot = result
			return result, nil
		}
		if len(entries) == 0 || len(result) > total {
			return nil, fmt.Errorf("incomplete DescribeEipAddresses page %d", page)
		}
	}
}

func (c *alibabaEIPs) GetEIPTags(ctx context.Context, id string) (Tags, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req := vpc.CreateDescribeEipAddressesRequest()
	req.AllocationId = id
	resp, err := c.vpcClient.DescribeEipAddresses(req)
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.TotalCount != 1 || len(resp.EipAddresses.EipAddress) != 1 || resp.EipAddresses.EipAddress[0].AllocationId != id {
		return nil, fmt.Errorf("expected one matching Alibaba EIP for %q", id)
	}
	return alibabaEIPTags(resp.EipAddresses.EipAddress[0]), nil
}

func (c *alibabaEIPs) SetEIPTags(ctx context.Context, id string, tags Tags) error {
	if len(tags) == 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	req := vpc.CreateTagResourcesRequest()
	req.ResourceType, req.ResourceId = "EIP", &[]string{id}
	values := make([]vpc.TagResourcesTag, 0, len(tags))
	for _, key := range slices.Sorted(maps.Keys(tags)) {
		values = append(values, vpc.TagResourcesTag{Key: key, Value: tags[key]})
	}
	req.Tag = &values
	_, err := c.vpcClient.TagResources(req)
	return err
}

func (c *alibabaEIPs) DeleteEIPTags(ctx context.Context, id string, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	req := vpc.CreateUnTagResourcesRequest()
	req.ResourceType, req.ResourceId, req.TagKey = "EIP", &[]string{id}, &keys
	req.All = requests.NewBoolean(false)
	_, err := c.vpcClient.UnTagResources(req)
	return err
}

func (c *alibabaEIPs) verifyDetached(ctx context.Context, b mc.EIPBinding, ip, instance string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.ENIID == "" || b.EIPID == "" || instance == "" || ip == "" {
		return fmt.Errorf("incomplete Alibaba EIP binding")
	}
	req := ecs.CreateDescribeNetworkInterfacesRequest()
	req.NetworkInterfaceId = &[]string{b.ENIID}
	resp, err := c.ecsClient.DescribeNetworkInterfaces(req)
	if err != nil {
		return err
	}
	if resp == nil || len(resp.NetworkInterfaceSets.NetworkInterfaceSet) != 1 {
		return fmt.Errorf("expected one Alibaba ENI for %s", b.ENIID)
	}
	nic := resp.NetworkInterfaceSets.NetworkInterfaceSet[0]
	if nic.NetworkInterfaceId != b.ENIID || nic.InstanceId != instance || nic.Status != "InUse" ||
		(nic.Type != "Primary" && nic.Type != "Secondary") || nic.PrivateIpAddress == "" || nic.PrivateIpAddress == ip {
		return fmt.Errorf("cannot verify ENI %s on %s for %s", b.ENIID, instance, ip)
	}
	for _, p := range nic.PrivateIpSets.PrivateIpSet {
		if p.PrivateIpAddress == ip && !p.Primary && p.AssociatedPublicIp.AllocationId == "" && p.AssociatedPublicIp.PublicIpAddress == "" {
			return nil
		}
	}
	return fmt.Errorf("secondary IP %s unavailable on %s", ip, b.ENIID)
}

func (c *alibabaEIPs) associate(ctx context.Context, b mc.EIPBinding, ip, instance string) (associationCheck, error) {
	if err := c.verifyDetached(ctx, b, ip, instance); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req := vpc.CreateAssociateEipAddressRequest()
	req.AllocationId, req.InstanceType, req.InstanceId, req.PrivateIpAddress = b.EIPID, "NetworkInterface", b.ENIID, ip
	req.Mode = "NAT"
	// A RequestId is not a task handle. Only a later InUse snapshot confirms the binding.
	_, err := c.vpcClient.AssociateEipAddress(req)
	return nil, err
}

func (c *alibabaEIPs) disassociate(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a := c.snapshot[id]
	if a.state != "BIND" || a.owner == "" || a.eni == "" || a.private == "" {
		return fmt.Errorf("no confirmed Alibaba ENI attachment for %s", id)
	}
	req := vpc.CreateUnassociateEipAddressRequest()
	req.AllocationId, req.InstanceType, req.InstanceId, req.PrivateIpAddress = id, "NetworkInterface", a.eni, a.private
	_, err := c.vpcClient.UnassociateEipAddress(req)
	return err
}
