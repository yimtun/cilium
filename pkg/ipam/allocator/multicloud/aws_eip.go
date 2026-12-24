// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"

	mc "github.com/cilium/cilium/pkg/multicloud/eni/types"
)

type awsEIPs struct {
	ec2 *ec2.Client
	// Only disassociate the exact association checked by this reconciliation.
	associations map[string]string
}

func awsEIPTags(e types.Address) Tags {
	tags := Tags{}
	for _, t := range e.Tags {
		tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
	}
	return tags
}

func (c *awsEIPs) list(ctx context.Context, cluster string) (map[string]address, error) {
	c.associations = nil
	out, err := c.ec2.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{Filters: []types.Filter{
		{Name: aws.String("tag:managed-by"), Values: []string{"cilium-multicloud"}},
		{Name: aws.String("tag:cluster"), Values: []string{cluster}},
	}})
	if err != nil {
		return nil, err
	}
	result := map[string]address{}
	associations := map[string]string{}
	for _, e := range out.Addresses {
		tags := awsEIPTags(e)
		a := address{id: aws.ToString(e.AllocationId), public: aws.ToString(e.PublicIp), pool: tags["pool"], owner: tags["owner"],
			eni: aws.ToString(e.NetworkInterfaceId), private: aws.ToString(e.PrivateIpAddress), instance: aws.ToString(e.InstanceId),
			state: "UNKNOWN", disabled: e.ServiceManaged != "" || e.CarrierIp != nil || e.CustomerOwnedIp != nil}
		if a.id == "" || result[a.id].id != "" || a.public == "" || e.Domain != types.DomainTypeVpc || !tags.managedBy(cluster) {
			return nil, fmt.Errorf("unexpected or duplicate AWS EIP %q", a.id)
		}
		id := aws.ToString(e.AssociationId)
		switch {
		case id == "" && a.eni == "" && a.private == "" && a.instance == "" && e.NetworkInterfaceOwnerId == nil:
			a.state = "UNBIND"
		case id != "" && a.eni != "" && a.private != "" && !a.disabled:
			a.state = "BIND"
			if a.owner != "" {
				associations[a.id] = id
			}
		}
		result[a.id] = a
	}
	c.associations = associations
	return result, nil
}

func (c *awsEIPs) GetEIPTags(ctx context.Context, id string) (Tags, error) {
	out, err := c.ec2.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{AllocationIds: []string{id}})
	if err != nil {
		return nil, err
	}
	if len(out.Addresses) != 1 || aws.ToString(out.Addresses[0].AllocationId) != id || id == "" {
		return nil, fmt.Errorf("expected one matching AWS EIP for %q", id)
	}
	return awsEIPTags(out.Addresses[0]), nil
}

func (c *awsEIPs) SetEIPTags(ctx context.Context, id string, tags Tags) error {
	if len(tags) == 0 {
		return nil
	}
	req := &ec2.CreateTagsInput{Resources: []string{id}}
	for _, key := range slices.Sorted(maps.Keys(tags)) {
		req.Tags = append(req.Tags, types.Tag{Key: aws.String(key), Value: aws.String(tags[key])})
	}
	_, err := c.ec2.CreateTags(ctx, req)
	return err
}

func (c *awsEIPs) DeleteEIPTags(ctx context.Context, id string, keys []string) error {
	// An empty tag list would delete all user tags.
	if len(keys) == 0 {
		return nil
	}
	req := &ec2.DeleteTagsInput{Resources: []string{id}}
	for _, key := range keys {
		req.Tags = append(req.Tags, types.Tag{Key: aws.String(key)})
	}
	_, err := c.ec2.DeleteTags(ctx, req)
	return err
}

func (c *awsEIPs) verifyDetached(ctx context.Context, b mc.EIPBinding, ip, instance string) error {
	if b.ENIID == "" || b.EIPID == "" || ip == "" || instance == "" {
		return fmt.Errorf("incomplete AWS EIP binding")
	}
	out, err := c.ec2.DescribeNetworkInterfaces(ctx, &ec2.DescribeNetworkInterfacesInput{NetworkInterfaceIds: []string{b.ENIID}})
	if err != nil {
		return err
	}
	if len(out.NetworkInterfaces) != 1 {
		return fmt.Errorf("expected one AWS ENI for %s", b.ENIID)
	}
	nic := out.NetworkInterfaces[0]
	if aws.ToString(nic.NetworkInterfaceId) != b.ENIID || nic.Status != types.NetworkInterfaceStatusInUse ||
		nic.Attachment == nil || nic.Attachment.Status != types.AttachmentStatusAttached || aws.ToString(nic.Attachment.InstanceId) != instance ||
		aws.ToString(nic.PrivateIpAddress) == "" || aws.ToString(nic.PrivateIpAddress) == ip {
		return fmt.Errorf("cannot verify AWS ENI %s on %s for %s", b.ENIID, instance, ip)
	}
	// Device index zero is valid. Only the target private IP must be secondary.
	for _, p := range nic.PrivateIpAddresses {
		if aws.ToString(p.PrivateIpAddress) == ip && p.Primary != nil && !*p.Primary && p.Association == nil {
			return nil
		}
	}
	return fmt.Errorf("secondary IP %s unavailable on %s", ip, b.ENIID)
}

func (c *awsEIPs) associate(ctx context.Context, b mc.EIPBinding, ip, instance string) (associationCheck, error) {
	if err := c.verifyDetached(ctx, b, ip, instance); err != nil {
		return nil, err
	}
	_, err := c.ec2.AssociateAddress(ctx, &ec2.AssociateAddressInput{
		AllocationId: aws.String(b.EIPID), NetworkInterfaceId: aws.String(b.ENIID),
		PrivateIpAddress: aws.String(ip), AllowReassociation: aws.Bool(false),
	})
	// A subsequent DescribeAddresses confirms the binding.
	return nil, err
}

func (c *awsEIPs) disassociate(ctx context.Context, id string) error {
	association := c.associations[id]
	if association == "" {
		return fmt.Errorf("no confirmed AWS association for %s", id)
	}
	_, err := c.ec2.DisassociateAddress(ctx, &ec2.DisassociateAddressInput{AssociationId: aws.String(association)})
	return err
}
