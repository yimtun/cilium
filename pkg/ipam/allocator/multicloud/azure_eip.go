// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"context"
	"fmt"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v9"

	mc "github.com/cilium/cilium/pkg/multicloud/eni/types"
)

type azureEIPs struct {
	*azureClient
	region, cluster string
	// Only the exact IP configuration observed by this reconcile may be detached.
	snapshot map[string]azureAttachment
}

type azureAttachment struct {
	address
	config string
}

func azValue[T any](p *T) T {
	if p != nil {
		return *p
	}
	var zero T
	return zero
}

func (c *azureEIPs) resourceID(kind, name string) string {
	return fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Network/%s/%s", c.subscriptionID, c.resourceGroup, kind, name)
}

func azureTags(p *armnetwork.PublicIPAddress) Tags {
	t := Tags{}
	for k, v := range p.Tags {
		t[strings.ToLower(k)] = azValue(v)
	}
	return t
}

func (c *azureEIPs) valid(p *armnetwork.PublicIPAddress) bool {
	return p != nil && azValue(p.Name) != "" && strings.EqualFold(azValue(p.ID), c.resourceID("publicIPAddresses", *p.Name)) &&
		strings.EqualFold(azValue(p.Location), c.region) && azureTags(p).managedBy(c.cluster) &&
		p.SKU != nil && azValue(p.SKU.Name) == armnetwork.PublicIPAddressSKUNameStandard && p.Properties != nil &&
		azValue(p.Properties.PublicIPAddressVersion) == armnetwork.IPVersionIPv4 &&
		azValue(p.Properties.PublicIPAllocationMethod) == armnetwork.IPAllocationMethodStatic && azValue(p.Properties.IPAddress) != ""
}

func (c *azureEIPs) publicIP(ctx context.Context, id string) (*armnetwork.PublicIPAddress, error) {
	name := id[strings.LastIndex(id, "/")+1:]
	if name == "" || !strings.EqualFold(id, c.resourceID("publicIPAddresses", name)) {
		return nil, fmt.Errorf("azure: invalid public IP ID %q", id)
	}
	out, err := c.publicIPs.Get(ctx, c.resourceGroup, name, nil)
	if err != nil {
		return nil, err
	}
	if !c.valid(&out.PublicIPAddress) || !strings.EqualFold(azValue(out.ID), id) {
		return nil, fmt.Errorf("azure: unexpected public IP %s", id)
	}
	return &out.PublicIPAddress, nil
}

func (c *azureEIPs) GetEIPTags(ctx context.Context, id string) (Tags, error) {
	p, err := c.publicIP(ctx, id)
	if err != nil {
		return nil, err
	}
	return azureTags(p), nil
}

func (c *azureEIPs) SetEIPTags(ctx context.Context, id string, tags Tags) error {
	return c.updateTags(ctx, id, tags, nil)
}

func (c *azureEIPs) DeleteEIPTags(ctx context.Context, id string, keys []string) error {
	return c.updateTags(ctx, id, nil, keys)
}

// UpdateTags takes the complete tag map. Preserve unrelated keys and their casing.
func (c *azureEIPs) updateTags(ctx context.Context, id string, set Tags, remove []string) error {
	if len(set)+len(remove) == 0 {
		return nil
	}
	p, err := c.publicIP(ctx, id)
	if err != nil {
		return err
	}
	tags := p.Tags
	for _, k := range remove {
		for old := range tags {
			if strings.EqualFold(old, k) {
				delete(tags, old)
			}
		}
	}
	for k, v := range set {
		for old := range tags {
			if strings.EqualFold(old, k) {
				k = old
				break
			}
		}
		tags[k] = to.Ptr(v)
	}
	_, err = c.publicIPs.UpdateTags(ctx, c.resourceGroup, *p.Name, armnetwork.TagsObject{Tags: tags}, nil)
	return err
}

func azureAvailable(p *armnetwork.PublicIPAddress) bool {
	props := p.Properties
	return azValue(props.ProvisioningState) == armnetwork.ProvisioningStateSucceeded && props.NatGateway == nil && props.LinkedPublicIPAddress == nil && props.ServicePublicIPAddress == nil
}

func (c *azureEIPs) list(ctx context.Context, cluster string) (map[string]address, error) {
	c.snapshot = nil
	if cluster != c.cluster {
		return nil, fmt.Errorf("azure: unexpected cluster %q", cluster)
	}
	result := map[string]address{}
	snapshot := map[string]azureAttachment{}
	nics := map[string]*armnetwork.Interface{}
	pager := c.publicIPs.NewListPager(c.resourceGroup, nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range page.Value {
			if p == nil || !strings.EqualFold(azValue(p.Location), c.region) {
				continue
			}
			tags := azureTags(p)
			if tags["managed-by"] != "cilium-multicloud" || tags["cluster"] != cluster {
				continue
			}
			id := strings.ToLower(azValue(p.ID))
			if !c.valid(p) || result[id].id != "" {
				return nil, fmt.Errorf("azure: invalid or duplicate managed IP %s", id)
			}
			a := address{id: id, public: *p.Properties.IPAddress, pool: tags["pool"], owner: tags["owner"], state: "UNKNOWN", disabled: !azureAvailable(p)}
			if !a.disabled {
				if link := p.Properties.IPConfiguration; link == nil {
					a.state = "UNBIND"
				} else {
					// The public IP only points to a configuration ID. Check the reverse
					// reference, the private address and the VM on the NIC itself.
					config := azValue(link.ID)
					parts := strings.Split(config, "/")
					if len(parts) == 11 && strings.EqualFold(parts[9], "ipConfigurations") && parts[8] != "" && parts[10] != "" && strings.EqualFold(config, c.resourceID("networkInterfaces", parts[8])+"/ipConfigurations/"+parts[10]) {
						name := parts[8]
						nic := nics[name]
						if nic == nil {
							nic, err = c.nic(ctx, name, "")
							if err != nil {
								return nil, err
							}
							nics[name] = nic
						}
						for _, cfg := range nic.Properties.IPConfigurations {
							if cfg == nil || !strings.EqualFold(azValue(cfg.ID), config) || !azureSecondary(cfg) {
								continue
							}
							ref := cfg.Properties.PublicIPAddress
							if ref != nil && strings.EqualFold(azValue(ref.ID), id) {
								a.state = "BIND"
								a.eni = *nic.Name
								a.private = *cfg.Properties.PrivateIPAddress
								a.instance = azureVMName(*nic.Properties.VirtualMachine.ID)
								if a.owner != "" {
									snapshot[id] = azureAttachment{a, config}
								}
							}
						}
					}
				}
			}
			result[id] = a
		}
	}
	c.snapshot = snapshot
	return result, nil
}

func azureSecondary(cfg *armnetwork.InterfaceIPConfiguration) bool {
	return cfg != nil && cfg.Properties != nil && cfg.Properties.Primary != nil && !*cfg.Properties.Primary &&
		azValue(cfg.Properties.PrivateIPAddress) != "" && azValue(cfg.ID) != ""
}

func (c *azureEIPs) nic(ctx context.Context, name, vm string) (*armnetwork.Interface, error) {
	out, err := c.interfaces.Get(ctx, c.resourceGroup, name, nil)
	if err != nil {
		return nil, err
	}
	n := &out.Interface
	p := n.Properties
	if !strings.EqualFold(azValue(n.ID), c.resourceID("networkInterfaces", name)) || !strings.EqualFold(azValue(n.Name), name) ||
		!strings.EqualFold(azValue(n.Location), c.region) || p == nil || azValue(p.ProvisioningState) != armnetwork.ProvisioningStateSucceeded ||
		p.VirtualMachine == nil || azValue(p.VirtualMachine.ID) == "" || (vm != "" && !strings.EqualFold(azureVMName(*p.VirtualMachine.ID), vm)) {
		return nil, fmt.Errorf("azure: cannot verify NIC %s on %s", name, vm)
	}
	return n, nil
}

func (c *azureEIPs) target(ctx context.Context, b mc.EIPBinding, ip, vm string) (*armnetwork.Interface, *armnetwork.InterfaceIPConfiguration, error) {
	if b.ENIID == "" || b.EIPID == "" || ip == "" || vm == "" {
		return nil, nil, fmt.Errorf("azure: incomplete binding")
	}
	n, err := c.nic(ctx, b.ENIID, vm)
	if err != nil {
		return nil, nil, err
	}
	for _, cfg := range n.Properties.IPConfigurations {
		if azureSecondary(cfg) && *cfg.Properties.PrivateIPAddress == ip {
			return n, cfg, nil
		}
	}
	return nil, nil, fmt.Errorf("azure: missing secondary IP %s on %s", ip, b.ENIID)
}

func (c *azureEIPs) verifyDetached(ctx context.Context, b mc.EIPBinding, ip, vm string) error {
	_, cfg, err := c.target(ctx, b, ip, vm)
	if err != nil {
		return err
	}
	if cfg.Properties.PublicIPAddress != nil {
		return fmt.Errorf("azure: %s still has a public IP", ip)
	}
	return nil
}

func (c *azureEIPs) save(ctx context.Context, n *armnetwork.Interface) error {
	poller, err := c.interfaces.BeginCreateOrUpdate(ctx, c.resourceGroup, *n.Name, *n, nil)
	if err != nil {
		return err
	}
	_, err = poller.PollUntilDone(ctx, nil)
	return err
}

func (c *azureEIPs) associate(ctx context.Context, b mc.EIPBinding, ip, vm string) (associationCheck, error) {
	defer c.lockNIC(b.ENIID)()
	n, cfg, err := c.target(ctx, b, ip, vm)
	if err != nil {
		return nil, err
	}
	p, err := c.publicIP(ctx, b.EIPID)
	if err != nil {
		return nil, err
	}
	tags := azureTags(p)
	if cfg.Properties.PublicIPAddress != nil || !azureAvailable(p) || p.Properties.IPConfiguration != nil || b.OwnerTag == "" || tags["owner"] != b.OwnerTag || tags["pool"] != b.Pool || *p.Properties.IPAddress != b.PublicIP {
		return nil, fmt.Errorf("azure: binding changed for %s on %s", b.EIPID, ip)
	}
	cfg.Properties.PublicIPAddress = &armnetwork.PublicIPAddress{ID: p.ID}
	return nil, c.save(ctx, n)
}

func (c *azureEIPs) disassociate(ctx context.Context, id string) error {
	a, ok := c.snapshot[id]
	if !ok {
		return fmt.Errorf("azure: no confirmed attachment for %s", id)
	}
	defer c.lockNIC(a.eni)()
	n, cfg, err := c.target(ctx, mc.EIPBinding{ENIID: a.eni, EIPID: id}, a.private, a.instance)
	if err != nil {
		return err
	}
	p, err := c.publicIP(ctx, id)
	if err != nil {
		return err
	}
	ref := cfg.Properties.PublicIPAddress
	tags := azureTags(p)
	if !azureAvailable(p) || tags["owner"] != a.owner || tags["pool"] != a.pool || *p.Properties.IPAddress != a.public ||
		p.Properties.IPConfiguration == nil || !strings.EqualFold(azValue(p.Properties.IPConfiguration.ID), a.config) ||
		!strings.EqualFold(*cfg.ID, a.config) || ref == nil || !strings.EqualFold(azValue(ref.ID), id) {
		return fmt.Errorf("azure: attachment changed for %s", id)
	}
	cfg.Properties.PublicIPAddress = nil
	return c.save(ctx, n)
}
