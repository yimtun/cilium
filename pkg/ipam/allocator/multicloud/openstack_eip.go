// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/google/uuid"

	mc "github.com/cilium/cilium/pkg/multicloud/eni/types"
)

type openstackEIPs struct {
	*openstackClient
	cluster string
	// The controller reconciles serially. Only mutate the revision it inspected.
	snapshot map[string]openstackFloatingIP
}

type openstackFloatingIP struct {
	ID          string            `json:"id"`
	Project     string            `json:"project_id"`
	Public      string            `json:"floating_ip_address"`
	Port        string            `json:"port_id"`
	Fixed       string            `json:"fixed_ip_address"`
	Router      string            `json:"router_id"`
	Status      string            `json:"status"`
	Tags        []string          `json:"tags"`
	Revision    int               `json:"revision_number"`
	Forwardings []json.RawMessage `json:"port_forwardings"`
}

// Nova reports an AZ. Never write floating IPs through a fallback catalog
// endpoint or rely on an admin token's potentially cross-project visibility.
func (c *openstackEIPs) scope(ctx context.Context) (base, project string, err error) {
	if _, _, err := c.auth(ctx); err != nil {
		return "", "", err
	}
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	if c.scopedProject == "" || c.region == "" || c.endpointRegion != c.region {
		return "", "", fmt.Errorf("openstack: missing project or no Neutron endpoint in %q", c.region)
	}
	return c.neutronURL + "/v2.0/floatingips", c.scopedProject, nil
}

func (f openstackFloatingIP) tags(cluster, project string) (Tags, error) {
	ip, err := netip.ParseAddr(f.Public)
	if uuid.Validate(f.ID) != nil || f.Project != project || err != nil || !ip.Is4() || f.Revision < 1 {
		return nil, fmt.Errorf("openstack: invalid floating IP %q or project mismatch", f.ID)
	}
	tags := Tags{}
	for _, raw := range f.Tags {
		key, value, ok := strings.Cut(raw, "=")
		if !ok {
			continue
		}
		if _, exists := tags[key]; exists || key == "owner" && value == "" {
			return nil, fmt.Errorf("openstack: ambiguous tag %q on %s", key, f.ID)
		}
		tags[key] = value
	}
	if !tags.managedBy(cluster) {
		return nil, fmt.Errorf("openstack: unmanaged floating IP %s", f.ID)
	}
	return tags, nil
}

func (f openstackFloatingIP) address(tags Tags) address {
	a := address{id: f.ID, public: f.Public, owner: tags["owner"], pool: tags["pool"],
		eni: f.Port, private: f.Fixed, state: "UNKNOWN", disabled: len(f.Forwardings) > 0 || f.Status == "ERROR"}
	switch {
	case f.Port == "" && f.Fixed == "" && f.Router == "" && f.Status == "DOWN" && !a.disabled:
		a.state = "UNBIND"
	case f.Port != "" && f.Fixed != "" && len(f.Forwardings) == 0:
		// A DOWN port still has an association that must be released.
		a.state = "BIND"
		a.disabled = f.Status != "ACTIVE"
	}
	return a
}

func (c *openstackEIPs) list(ctx context.Context, cluster string) (map[string]address, error) {
	c.snapshot = nil
	base, project, err := c.scope(ctx)
	if err != nil {
		return nil, err
	}
	query := url.Values{"project_id": {project}, "tags": {"managed-by=cilium-multicloud,cluster=" + cluster}}
	result := map[string]address{}
	snapshot := map[string]openstackFloatingIP{}
	for range openstackMaxPages {
		var page struct {
			IPs   []openstackFloatingIP `json:"floatingips"`
			Links []struct {
				Rel string `json:"rel"`
			} `json:"floatingips_links"`
		}
		if err := c.do(ctx, http.MethodGet, base+"?"+query.Encode(), nil, nil, &page); err != nil {
			return nil, err
		}
		if page.IPs == nil {
			return nil, fmt.Errorf("openstack: missing floatingips in response")
		}
		next := false
		for _, link := range page.Links {
			next = next || link.Rel == "next"
		}
		for _, f := range page.IPs {
			tags, err := f.tags(c.cluster, project)
			if err != nil {
				return nil, err
			}
			if _, ok := result[f.ID]; ok {
				return nil, fmt.Errorf("openstack: duplicate floating IP %s", f.ID)
			}
			result[f.ID] = f.address(tags)
			snapshot[f.ID] = f
		}
		if !next {
			c.snapshot = snapshot
			return result, nil
		}
		if len(page.IPs) == 0 {
			break
		}
		// Keep the trusted endpoint and filters when advancing the Neutron marker.
		query.Set("marker", page.IPs[len(page.IPs)-1].ID)
	}
	return nil, fmt.Errorf("openstack: incomplete floating IP pagination")
}

func (c *openstackEIPs) read(ctx context.Context, id string) (openstackFloatingIP, Tags, error) {
	var out struct {
		IP openstackFloatingIP `json:"floatingip"`
	}
	if uuid.Validate(id) != nil {
		return out.IP, nil, fmt.Errorf("openstack: invalid floating IP ID %q", id)
	}
	base, project, err := c.scope(ctx)
	if err != nil {
		return out.IP, nil, err
	}
	if err := c.do(ctx, http.MethodGet, base+"/"+id, nil, nil, &out); err != nil {
		return out.IP, nil, err
	}
	if out.IP.ID != id {
		return out.IP, nil, fmt.Errorf("openstack: unexpected floating IP for %s", id)
	}
	tags, err := out.IP.tags(c.cluster, project)
	return out.IP, tags, err
}

func (c *openstackEIPs) bindPort(ctx context.Context, f openstackFloatingIP, fields map[string]any) error {
	base, project, err := c.scope(ctx)
	if err != nil {
		return err
	}
	if f.Project != project {
		return fmt.Errorf("openstack: project changed for %s", f.ID)
	}
	body, err := json.Marshal(map[string]any{"floatingip": fields})
	if err != nil {
		return err
	}
	headers := map[string]string{"If-Match": fmt.Sprintf("revision_number=%d", f.Revision)}
	return c.do(ctx, http.MethodPut, base+"/"+f.ID, body, headers, nil)
}

func (c *openstackEIPs) GetEIPTags(ctx context.Context, id string) (Tags, error) {
	_, tags, err := c.read(ctx, id)
	return tags, err
}

func (c *openstackEIPs) SetEIPTags(ctx context.Context, id string, tags Tags) error {
	return c.updateTags(ctx, id, tags, nil)
}

func (c *openstackEIPs) DeleteEIPTags(ctx context.Context, id string, keys []string) error {
	return c.updateTags(ctx, id, nil, keys)
}

// Neutron stores a set of strings. Preserve opaque tags and unrelated keys.
func (c *openstackEIPs) updateTags(ctx context.Context, id string, set Tags, remove []string) error {
	if len(set)+len(remove) == 0 {
		return nil
	}
	f, tags, err := c.read(ctx, id)
	if err != nil {
		return err
	}
	if slices.Contains(remove, "owner") && tags["owner"] != "" && !f.address(tags).free() {
		return fmt.Errorf("openstack: cannot remove owner from associated floating IP %s", id)
	}
	if owner, ok := set["owner"]; ok && (owner == "" || owner != tags["owner"]) {
		if owner == "" || tags["owner"] != "" || !f.address(tags).free() {
			return fmt.Errorf("openstack: cannot claim floating IP %s", id)
		}
		if old, seen := c.snapshot[id]; seen && old.Revision != f.Revision {
			return fmt.Errorf("openstack: stale claim for %s", id)
		}
	}
	base, project, err := c.scope(ctx)
	if err != nil {
		return err
	}
	if f.Project != project {
		return fmt.Errorf("openstack: project changed for %s", id)
	}
	// Tags are subresources, not fields of the revision-guarded FIP update.
	// Touch individual tags only. The controller confirms ownership on its
	// next read before binding, rejecting conflicting owner tags.
	tagURL := func(key, value string) string {
		return base + "/" + id + "/tags/" + url.PathEscape(key+"="+value)
	}
	for key := range set {
		if key == "" || strings.Contains(key, "=") {
			return fmt.Errorf("openstack: invalid tag key %q", key)
		}
	}
	for _, key := range append(slices.Sorted(maps.Keys(set)), remove...) {
		old, exists := tags[key]
		value, keep := set[key]
		if exists && keep && old == value {
			continue
		}
		if exists {
			if err := c.do(ctx, http.MethodDelete, tagURL(key, old), nil, nil, nil); err != nil {
				return err
			}
			delete(tags, key)
		}
		if keep {
			if err := c.do(ctx, http.MethodPut, tagURL(key, value), nil, nil, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *openstackEIPs) verifyDetached(ctx context.Context, b mc.EIPBinding, ip, instance string) error {
	base, project, err := c.scope(ctx)
	if err != nil {
		return err
	}
	if uuid.Validate(b.ENIID) != nil || instance == "" || ip == "" {
		return fmt.Errorf("openstack: incomplete port binding")
	}
	port, err := c.getPort(ctx, b.ENIID)
	if err != nil {
		return err
	}
	primary := nodeIPOf(port)
	for _, tag := range port.Tags {
		if addr, ok := strings.CutPrefix(tag, nodeIPTag); ok && addr != primary {
			return fmt.Errorf("openstack: ambiguous node IP on port %s", port.ID)
		}
	}
	hasIP := func(ip string) bool {
		return slices.ContainsFunc(port.FixedIPs, func(p openstackFixedIP) bool { return p.IPAddress == ip })
	}
	if port.ID != b.ENIID || !isComputePort(port) || port.DeviceID != instance || port.ProjectID != project ||
		primary == "" || primary == ip || !hasIP(primary) || !hasIP(ip) {
		return fmt.Errorf("openstack: cannot verify secondary IP %s on port %s of %s", ip, b.ENIID, instance)
	}
	// Include foreign/unmanaged FIPs, but not the node's own FIP on this port.
	q := url.Values{"port_id": {port.ID}, "fixed_ip_address": {ip}}
	var out struct {
		IPs []openstackFloatingIP `json:"floatingips"`
	}
	if err := c.do(ctx, http.MethodGet, base+"?"+q.Encode(), nil, nil, &out); err != nil {
		return err
	}
	if out.IPs == nil || len(out.IPs) != 0 {
		return fmt.Errorf("openstack: secondary IP %s not confirmed detached", ip)
	}
	return nil
}

func (c *openstackEIPs) associate(ctx context.Context, b mc.EIPBinding, ip, instance string) (associationCheck, error) {
	if err := c.verifyDetached(ctx, b, ip, instance); err != nil {
		return nil, err
	}
	f, tags, err := c.read(ctx, b.EIPID)
	if err != nil {
		return nil, err
	}
	a := f.address(tags)
	if !a.free() || a.owner == "" || a.owner != b.OwnerTag || a.pool != b.Pool || a.public != b.PublicIP {
		return nil, fmt.Errorf("openstack: floating IP %s unavailable or ownership changed", b.EIPID)
	}
	return nil, c.bindPort(ctx, f, map[string]any{"port_id": b.ENIID, "fixed_ip_address": ip})
}

func (c *openstackEIPs) disassociate(ctx context.Context, id string) error {
	old, ok := c.snapshot[id]
	if !ok || old.Port == "" || old.Fixed == "" {
		return fmt.Errorf("openstack: no observed association for %s", id)
	}
	f, tags, err := c.read(ctx, id)
	if err != nil {
		return err
	}
	previous, err := old.tags(c.cluster, f.Project)
	if err != nil {
		return err
	}
	if f.Revision != old.Revision || f.address(tags) != old.address(previous) || tags["owner"] == "" || len(f.Forwardings) > 0 {
		return fmt.Errorf("openstack: association changed for %s", id)
	}
	return c.bindPort(ctx, f, map[string]any{"port_id": nil})
}
