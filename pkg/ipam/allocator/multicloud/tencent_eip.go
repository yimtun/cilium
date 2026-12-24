// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tchttp "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/http"
	tcProfile "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"
	vpc "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/vpc/v20170312"

	mc "github.com/cilium/cilium/pkg/multicloud/eni/types"
)

type tencentEIPs struct {
	*tencentClient
	tags        *common.Client
	region, uin string
}

func newTencentEIPs(c *tencentClient, region, uin string) *tencentEIPs {
	prof := tcProfile.NewClientProfile()
	prof.HttpProfile.Endpoint = "tag.tencentcloudapi.com"
	return &tencentEIPs{c, common.NewCommonClient(c.vpcClient.GetCredential(), region, prof), region, uin}
}

func (c *tencentEIPs) list(ctx context.Context, cluster string) (map[string]address, error) {
	result := map[string]address{}
	req := vpc.NewDescribeAddressesRequest()
	req.Filters = []*vpc.Filter{
		{Name: strPtr("tag:managed-by"), Values: []*string{strPtr("cilium-multicloud")}},
		{Name: strPtr("tag:cluster"), Values: []*string{&cluster}},
	}
	limit, offset := int64(100), int64(0)
	for {
		req.Limit, req.Offset = &limit, &offset
		resp, err := c.vpcClient.DescribeAddressesWithContext(ctx, req)
		if err != nil {
			return nil, err
		}
		if resp == nil || resp.Response == nil || resp.Response.TotalCount == nil {
			return nil, fmt.Errorf("incomplete DescribeAddresses response")
		}
		for _, a := range resp.Response.AddressSet {
			if a == nil {
				return nil, fmt.Errorf("missing EIP")
			}
			id := stringValue(a.AddressId)
			if id == "" || result[id].id != "" {
				return nil, fmt.Errorf("invalid or duplicate EIP ID %q", id)
			}
			tags := tencentEIPTags(a)
			if !tags.managedBy(cluster) || stringValue(a.AddressType) != "EIP" || stringValue(a.AddressIp) == "" {
				return nil, fmt.Errorf("unexpected address in managed pool %q", id)
			}
			state := stringValue(a.AddressStatus)
			// Tencent can report an ENI association separately from BIND.
			// address.matches still verifies the ENI, private IP and owner.
			if state == "BIND_ENI" {
				state = "BIND"
			}
			result[id] = address{id: id, public: stringValue(a.AddressIp), pool: tags["pool"], owner: tags["owner"], state: state, eni: stringValue(a.NetworkInterfaceId), private: stringValue(a.PrivateAddressIp), instance: stringValue(a.InstanceId), disabled: (a.IsArrears != nil && *a.IsArrears) || (a.IsBlocked != nil && *a.IsBlocked) || (a.CascadeRelease != nil && *a.CascadeRelease) || (a.IsEipDirectConnection != nil && *a.IsEipDirectConnection)}
		}
		offset += int64(len(resp.Response.AddressSet))
		if offset == *resp.Response.TotalCount {
			return result, nil
		}
		if len(resp.Response.AddressSet) == 0 || offset > *resp.Response.TotalCount {
			return nil, fmt.Errorf("inconsistent DescribeAddresses pagination")
		}
	}
}

func tencentEIPTags(a *vpc.Address) Tags {
	tags := Tags{}
	for _, tag := range a.TagSet {
		if tag != nil {
			tags[stringValue(tag.Key)] = stringValue(tag.Value)
		}
	}
	return tags
}

func (c *tencentEIPs) GetEIPTags(ctx context.Context, id string) (Tags, error) {
	req := vpc.NewDescribeAddressesRequest()
	req.AddressIds = []*string{&id}
	resp, err := c.vpcClient.DescribeAddressesWithContext(ctx, req)
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Response == nil || len(resp.Response.AddressSet) != 1 ||
		resp.Response.AddressSet[0] == nil || stringValue(resp.Response.AddressSet[0].AddressId) != id {
		return nil, fmt.Errorf("expected one matching EIP for %q", id)
	}
	return tencentEIPTags(resp.Response.AddressSet[0]), nil
}

func (c *tencentEIPs) SetEIPTags(ctx context.Context, id string, tags Tags) error {
	values := make([]map[string]string, 0, len(tags))
	for _, key := range slices.Sorted(maps.Keys(tags)) {
		values = append(values, map[string]string{"TagKey": key, "TagValue": tags[key]})
	}
	return c.modifyTags(ctx, id, "ReplaceTags", values)
}

func (c *tencentEIPs) DeleteEIPTags(ctx context.Context, id string, keys []string) error {
	values := make([]map[string]string, 0, len(keys))
	for _, key := range keys {
		values = append(values, map[string]string{"TagKey": key})
	}
	return c.modifyTags(ctx, id, "DeleteTags", values)
}

func (c *tencentEIPs) modifyTags(ctx context.Context, id, action string, values []map[string]string) error {
	if len(values) == 0 {
		return nil
	}
	if len(values) > 10 {
		return fmt.Errorf("Tencent ModifyResourceTags supports at most 10 tags per request")
	}
	req := tchttp.NewCommonRequest("tag", "2018-08-13", "ModifyResourceTags")
	req.SetContext(ctx)
	if err := req.SetActionParameters(map[string]any{
		"Resource": fmt.Sprintf("qcs::vpc:%s:uin/%s:eip/%s", c.region, c.uin, id),
		action:     values,
	}); err != nil {
		return err
	}
	return c.tags.Send(req, tchttp.NewCommonResponse())
}

func (c *tencentEIPs) associate(ctx context.Context, b mc.EIPBinding, ip, instance string) error {
	vm, err := c.GetInstance(ctx, instance)
	if err != nil {
		return err
	}
	eni, _ := vm.Interfaces[b.ENIID].Resource.(*ENI)
	if eni != nil {
		for _, p := range eni.PrivateIPAddresses {
			if p.PrivateIpAddress == ip && !p.Primary && p.AddressID == "" && p.PublicIP == "" {
				req := vpc.NewAssociateAddressRequest()
				req.AddressId, req.NetworkInterfaceId, req.PrivateIpAddress = &b.EIPID, &b.ENIID, &ip
				_, err = c.vpcClient.AssociateAddressWithContext(ctx, req)
				return err
			}
		}
	}
	return fmt.Errorf("secondary IP %s unavailable on %s", ip, b.ENIID)
}

func (c *tencentEIPs) disassociate(ctx context.Context, id string) error {
	req := vpc.NewDisassociateAddressRequest()
	req.AddressId = &id
	req.ReallocateNormalPublicIp = common.BoolPtr(false)
	_, err := c.vpcClient.DisassociateAddressWithContext(ctx, req)
	return err
}
