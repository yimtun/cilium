// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"context"
	"fmt"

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
			tags := map[string]string{}
			for _, tag := range a.TagSet {
				if tag != nil {
					tags[stringValue(tag.Key)] = stringValue(tag.Value)
				}
			}
			if tags["managed-by"] != "cilium-multicloud" || tags["cluster"] != cluster || tags["pool"] == "" || stringValue(a.AddressType) != "EIP" || stringValue(a.AddressIp) == "" {
				return nil, fmt.Errorf("unexpected address in managed pool %q", id)
			}
			result[id] = address{id: id, public: stringValue(a.AddressIp), pool: tags["pool"], owner: tags["owner"], state: stringValue(a.AddressStatus), eni: stringValue(a.NetworkInterfaceId), private: stringValue(a.PrivateAddressIp), instance: stringValue(a.InstanceId), disabled: (a.IsArrears != nil && *a.IsArrears) || (a.IsBlocked != nil && *a.IsBlocked) || (a.CascadeRelease != nil && *a.CascadeRelease) || (a.IsEipDirectConnection != nil && *a.IsEipDirectConnection)}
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

func (c *tencentEIPs) claim(ctx context.Context, id, owner string) error {
	req := tchttp.NewCommonRequest("tag", "2018-08-13", "ModifyResourceTags")
	req.SetContext(ctx)
	if err := req.SetActionParameters(map[string]any{
		"Resource":    fmt.Sprintf("qcs::vpc:%s:uin/%s:eip/%s", c.region, c.uin, id),
		"ReplaceTags": []map[string]string{{"TagKey": "owner", "TagValue": owner}},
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
