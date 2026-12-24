// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	ec2sdk "github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2Types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	ec2shim "github.com/cilium/cilium/pkg/aws/ec2"
	awsTypes "github.com/cilium/cilium/pkg/aws/eni/types"
	ipPkg "github.com/cilium/cilium/pkg/ip"
	ipamTypes "github.com/cilium/cilium/pkg/ipam/types"
)

type awsClient struct {
	client *ec2shim.Client
	rawEC2 *ec2sdk.Client
}

type awsNoopMetrics struct{}

func (awsNoopMetrics) ObserveRateLimit(_ string, _ time.Duration) {}
func (awsNoopMetrics) ObserveAPICall(_, _ string, _ float64)      {}

func newAWSClient(ctx context.Context, key ClientKey) (CloudAPI, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(key.Region))
	if err != nil {
		return nil, fmt.Errorf("aws: load config: %w", err)
	}
	rawEC2 := ec2sdk.NewFromConfig(cfg)
	shimClient := ec2shim.NewClient(
		slog.Default(),
		rawEC2,
		awsNoopMetrics{},
		4.0, 20,
		nil, nil,
		nil,
		false,
		0,
	)
	return &awsClient{client: shimClient, rawEC2: rawEC2}, nil
}

// The generic ENI address list loses per-IP public associations. Read them
// from the same EC2 snapshot so IPAM can exclude unrelated public addresses.
func (c *awsClient) forEachENI(ctx context.Context, instanceID string, visit func(string, *ENI)) error {
	nics, err := c.client.ListNetworkInterfaces(ctx, instanceID)
	if err != nil {
		return err
	}
	for _, nic := range nics {
		if nic.Attachment == nil || nic.Attachment.Status != ec2Types.AttachmentStatusAttached {
			continue
		}
		id := aws.ToString(nic.Attachment.InstanceId)
		if id == "" || (instanceID != "" && id != instanceID) {
			continue
		}
		if nic.Attachment.DeviceIndex == nil || aws.ToString(nic.NetworkInterfaceId) == "" || aws.ToString(nic.PrivateIpAddress) == "" {
			return fmt.Errorf("aws: incomplete ENI on %s", id)
		}
		eni := awsAttachedENI(nic)
		// Preserve the generic EC2 parser's handling of delegated prefixes.
		for _, prefix := range nic.Ipv4Prefixes {
			ips, err := ipPkg.PrefixToIps(aws.ToString(prefix.Ipv4Prefix), 0)
			if err != nil {
				return fmt.Errorf("aws: invalid prefix on %s: %w", eni.NetworkInterfaceID, err)
			}
			for _, addr := range ips {
				eni.PrivateIPAddresses = append(eni.PrivateIPAddresses, PrivateIP{PrivateIpAddress: addr})
			}
		}
		visit(id, eni)
	}
	return nil
}

func awsAttachedENI(nic ec2Types.NetworkInterface) *ENI {
	index := int(*nic.Attachment.DeviceIndex)
	e := &ENI{NetworkInterfaceID: *nic.NetworkInterfaceId, Number: index, Primary: index == 0}
	for _, p := range nic.PrivateIpAddresses {
		addr := aws.ToString(p.PrivateIpAddress)
		ip := PrivateIP{PrivateIpAddress: addr, Primary: p.Primary == nil || *p.Primary || addr == *nic.PrivateIpAddress}
		if ip.PrivateIpAddress == "" {
			continue
		}
		if a := p.Association; a != nil {
			ip.AddressID = aws.ToString(a.AllocationId)
			ip.PublicIP = aws.ToString(a.PublicIp)
			if ip.AddressID == "" && ip.PublicIP == "" {
				continue
			}
		}
		e.PrivateIPAddresses = append(e.PrivateIPAddresses, ip)
	}
	return e
}

func (c *awsClient) GetInstances(ctx context.Context) (*ipamTypes.InstanceMap, error) {
	dst := ipamTypes.NewInstanceMap()
	err := c.forEachENI(ctx, "", func(id string, eni *ENI) {
		dst.Update(id, ipamTypes.InterfaceRevision{Resource: eni})
	})
	if err != nil {
		return nil, err
	}
	return dst, nil
}

func (c *awsClient) GetInstance(ctx context.Context, instanceID string) (*ipamTypes.Instance, error) {
	dst := &ipamTypes.Instance{Interfaces: make(map[string]ipamTypes.InterfaceRevision)}
	err := c.forEachENI(ctx, instanceID, func(_ string, eni *ENI) {
		dst.Interfaces[eni.NetworkInterfaceID] = ipamTypes.InterfaceRevision{Resource: eni}
	})
	if err != nil {
		return nil, err
	}
	return dst, nil
}

func (c *awsClient) GetSecurityGroups(ctx context.Context, instanceID, primaryIP string) ([]string, error) {
	out, err := c.rawEC2.DescribeInstances(ctx, &ec2sdk.DescribeInstancesInput{
		InstanceIds: []string{instanceID},
	})
	if err != nil {
		return nil, err
	}
	if len(out.Reservations) == 0 || len(out.Reservations[0].Instances) == 0 {
		return nil, fmt.Errorf("aws: instance %s not found", instanceID)
	}
	for _, iface := range out.Reservations[0].Instances[0].NetworkInterfaces {
		if iface.Attachment == nil || iface.Attachment.DeviceIndex == nil || *iface.Attachment.DeviceIndex != 0 {
			continue
		}
		var sgs []string
		for _, sg := range iface.Groups {
			if sg.GroupId != nil {
				sgs = append(sgs, *sg.GroupId)
			}
		}
		return sgs, nil
	}
	return nil, fmt.Errorf("aws: primary ENI not found for instance %s", instanceID)
}

func (c *awsClient) CreateNetworkInterface(ctx context.Context, ipCount int, _, subnetID string, securityGroupIDs []string) (string, *ENI, error) {
	eniID, awsENI, err := c.client.CreateNetworkInterface(ctx, int32(ipCount), subnetID, "cilium-multicloud", securityGroupIDs, false)
	if err != nil {
		return "", nil, err
	}
	return eniID, convertAWSENI(awsENI), nil
}

func (c *awsClient) WaitENIAvailable(_ context.Context, _ string) error {
	// AWS ENIs are immediately available after creation.
	return nil
}

func (c *awsClient) AttachNetworkInterface(ctx context.Context, instanceID, eniID string) error {
	_, err := c.attachAt(ctx, instanceID, eniID, 1)
	return err
}

func (c *awsClient) attachAt(ctx context.Context, instanceID, eniID string, first int32) (int, error) {
	index, err := c.nextDeviceIndex(ctx, instanceID, first)
	if err != nil {
		return 0, fmt.Errorf("aws: find next device index: %w", err)
	}
	_, err = c.client.AttachNetworkInterface(ctx, index, instanceID, eniID)
	return int(index), err
}

func (c *awsClient) WaitENIAttached(ctx context.Context, eniID string) error {
	for i := 0; i < 30; i++ {
		out, err := c.rawEC2.DescribeNetworkInterfaces(ctx, &ec2sdk.DescribeNetworkInterfacesInput{
			NetworkInterfaceIds: []string{eniID},
		})
		if err != nil {
			return err
		}
		if len(out.NetworkInterfaces) > 0 && out.NetworkInterfaces[0].Status == ec2Types.NetworkInterfaceStatusInUse {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return fmt.Errorf("aws: ENI %s not in use after retries", eniID)
}

func (c *awsClient) AssignPrivateIpAddresses(ctx context.Context, eniID string, count int) ([]string, error) {
	return c.client.AssignPrivateIpAddresses(ctx, eniID, int32(count))
}

func (c *awsClient) UnassignPrivateIpAddresses(ctx context.Context, eniID string, ips []string) error {
	return c.client.UnassignPrivateIpAddresses(ctx, eniID, ips)
}

// nextDeviceIndex describes the instance's current ENIs and returns the first
// unoccupied device index at or above the requested minimum.
func (c *awsClient) nextDeviceIndex(ctx context.Context, instanceID string, first int32) (int32, error) {
	out, err := c.rawEC2.DescribeInstances(ctx, &ec2sdk.DescribeInstancesInput{
		InstanceIds: []string{instanceID},
	})
	if err != nil {
		return 0, err
	}
	if len(out.Reservations) == 0 || len(out.Reservations[0].Instances) == 0 {
		return first, nil
	}
	used := make(map[int32]bool)
	for _, iface := range out.Reservations[0].Instances[0].NetworkInterfaces {
		if iface.Attachment != nil && iface.Attachment.DeviceIndex != nil {
			used[*iface.Attachment.DeviceIndex] = true
		}
	}
	for i := first; i > 0; i++ {
		if !used[i] {
			return i, nil
		}
	}
	return 0, fmt.Errorf("no available device index")
}

func convertAWSENI(src *awsTypes.ENI) *ENI {
	if src == nil {
		return nil
	}
	ips := []PrivateIP{{PrivateIpAddress: src.IP, Primary: true}}
	for _, addr := range src.Addresses {
		if addr == src.IP {
			continue
		}
		ips = append(ips, PrivateIP{PrivateIpAddress: addr, Primary: false})
	}
	return &ENI{
		NetworkInterfaceID: src.ID,
		Primary:            src.Number == 0,
		Number:             src.Number,
		PrivateIPAddresses: ips,
	}
}
