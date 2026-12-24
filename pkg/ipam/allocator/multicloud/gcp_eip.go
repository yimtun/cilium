// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	mc "github.com/cilium/cilium/pkg/multicloud/eni/types"
	"github.com/cilium/cilium/pkg/time"
)

// Regional EXTERNAL protocol forwarding delivers the EIP to a target VM.
// The Agent translates it to an alias /32. The rule records the exact lease
// so that an unrelated forwarding rule is never selected for deletion.
type gcpEIPs struct {
	*gcpClient
	region    string
	resources map[string]regionalAddress
}
type regionalAddress struct {
	Name, Address, AddressType, NetworkTier, Status, LabelFingerprint string
	Labels                                                            map[string]string
	Users                                                             []string
}

const gcpEIPProtocol = "L3_DEFAULT"

type forwardingRule struct {
	Name, Description, IPAddress, IPProtocol, PortRange, Target, LoadBalancingScheme string
	AllPorts                                                                         bool
	Ports                                                                            []string
}

// Keep existing TCP leases valid until normal disassociation. Recreating a
// forwarding rule during an operator upgrade would interrupt active traffic.
func (f forwardingRule) matchesProtocol() bool {
	if len(f.Ports) != 0 {
		return false
	}
	switch f.IPProtocol {
	case gcpEIPProtocol:
		return f.AllPorts && f.PortRange == ""
	case "TCP":
		return !f.AllPorts && f.PortRange == "1-65535"
	default:
		return false
	}
}

func (g *gcpEIPs) base() string          { return "/projects/" + g.project + "/regions/" + g.region }
func (g *gcpEIPs) zoneBase() string      { return "/projects/" + g.project + "/zones/" + g.zone }
func (g *gcpEIPs) rule(ip string) string { return "cilium-eip-" + strings.ReplaceAll(ip, ".", "-") }

// The target instance is shared by all NICs. The lease identifies the
// specific interface that owns the Pod alias, not the forwarding ingress.
func parseGCPLeaseENI(eni string) (string, string, error) {
	id, nic, err := gcpParseENIID(eni)
	vm, vmErr := strconv.ParseUint(id, 10, 64)
	index, nicErr := strconv.ParseUint(strings.TrimPrefix(nic, "nic"), 10, 32)
	if err != nil || vmErr != nil || vm == 0 || nicErr != nil || fmt.Sprintf("%d:nic%d", vm, index) != eni {
		return "", "", fmt.Errorf("invalid GCP EIP interface %q", eni)
	}
	return id, nic, nil
}

func (g *gcpEIPs) list(ctx context.Context, cluster string) (map[string]address, error) {
	result := map[string]address{}
	g.resources = map[string]regionalAddress{}
	token := ""
	for {
		var page struct {
			Items         []regionalAddress
			NextPageToken string
		}
		if err := g.doGet(ctx, g.base()+"/addresses?pageToken="+url.QueryEscape(token), &page); err != nil {
			return nil, err
		}
		for _, r := range page.Items {
			l := Tags(r.Labels)
			if !l.managedBy(cluster) {
				continue
			}
			ip, err := netip.ParseAddr(r.Address)
			if err != nil || !ip.Is4() || r.AddressType != "EXTERNAL" || r.NetworkTier != "PREMIUM" || r.Name == "" {
				return nil, fmt.Errorf("invalid regional EIP %s", r.Name)
			}
			a := address{id: r.Name, public: r.Address, pool: l["pool"], owner: l["owner"], state: "BUSY"}
			path := g.base() + "/forwardingRules/" + g.rule(r.Address)
			if r.Status == "RESERVED" && len(r.Users) == 0 {
				a.state = "UNBIND"
			} else if r.Status == "IN_USE" && len(r.Users) == 1 && computePath(r.Users[0]) == path {
				var f forwardingRule
				if err := g.doGet(ctx, path, &f); err != nil {
					return nil, err
				}
				fields := strings.Fields(f.Description)
				if len(fields) == 5 && fields[0] == "cilium-multicloud" && fields[1] == cluster && fields[2] == a.owner && f.IPAddress == a.public && f.matchesProtocol() && f.LoadBalancingScheme == "EXTERNAL" {
					id, _, err := parseGCPLeaseENI(fields[3])
					if err != nil {
						return nil, fmt.Errorf("invalid target %s", fields[3])
					}
					if computePath(f.Target) == g.target(id) {
						a.state, a.eni, a.private = "BIND", fields[3], fields[4]
					}
				}
			}
			g.resources[r.Name], result[r.Name] = r, a
		}
		token = page.NextPageToken
		if token == "" {
			return result, nil
		}
	}
}

func (g *gcpEIPs) mutate(ctx context.Context, method, path string, body any) error {
	return g.mutateAt(ctx, g.base(), method, path, body)
}
func (g *gcpEIPs) submit(ctx context.Context, scope, method, path string, body any) (gcpOperation, error) {
	var op gcpOperation
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			return op, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, gcpComputeBase+scope+path, &buf)
	if err != nil {
		return op, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.httpCli.Do(req)
	if err != nil {
		return op, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return op, fmt.Errorf("GCP %s %s returned %s", method, path, resp.Status)
	}
	if err = json.NewDecoder(resp.Body).Decode(&op); err != nil {
		return op, err
	}
	return op, nil
}

func (g *gcpEIPs) mutateAt(ctx context.Context, scope, method, path string, body any) error {
	op, err := g.submit(ctx, scope, method, path, body)
	if err != nil {
		return err
	}
	for i := 0; i < 30; i++ {
		if op.Status == "DONE" {
			if op.Error != nil {
				return fmt.Errorf("GCP operation %s failed: %v", op.Name, op.Error.Errors)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
		if err = g.doGet(ctx, scope+"/operations/"+op.Name, &op); err != nil {
			return err
		}
	}
	return fmt.Errorf("GCP operation %s still pending", op.Name)
}

func (g *gcpEIPs) getAddress(ctx context.Context, id string) (regionalAddress, error) {
	var r regionalAddress
	err := g.doGet(ctx, g.base()+"/addresses/"+url.PathEscape(id), &r)
	if err == nil && (id == "" || r.Name != id) {
		err = fmt.Errorf("expected GCP address %q, got %q", id, r.Name)
	}
	return r, err
}

func (g *gcpEIPs) GetEIPTags(ctx context.Context, id string) (Tags, error) {
	r, err := g.getAddress(ctx, id)
	if err != nil {
		return nil, err
	}
	if r.Labels == nil {
		return Tags{}, nil
	}
	return r.Labels, nil
}

func (g *gcpEIPs) SetEIPTags(ctx context.Context, id string, tags Tags) error {
	return g.updateLabels(ctx, id, tags, nil)
}

func (g *gcpEIPs) DeleteEIPTags(ctx context.Context, id string, keys []string) error {
	return g.updateLabels(ctx, id, nil, keys)
}

func (g *gcpEIPs) updateLabels(ctx context.Context, id string, tags Tags, keys []string) error {
	if len(tags)+len(keys) == 0 {
		return nil
	}
	// Claim against the exact inventory snapshot used to select this EIP.
	// A concurrent label change must invalidate the claim.
	r, listed := g.resources[id]
	_, claiming := tags["owner"]
	if !claiming || !listed {
		var err error
		r, err = g.getAddress(ctx, id)
		if err != nil {
			return err
		}
	}
	if r.LabelFingerprint == "" || (claiming && r.Labels["owner"] != "" && r.Labels["owner"] != tags["owner"]) {
		return fmt.Errorf("cannot label address %s", id)
	}
	labels := Tags{}
	maps.Copy(labels, r.Labels)
	maps.Copy(labels, tags)
	for _, key := range keys {
		delete(labels, key)
	}
	if maps.Equal(labels, r.Labels) {
		return nil
	}
	return g.mutate(ctx, http.MethodPost, "/addresses/"+url.PathEscape(id)+"/setLabels", map[string]any{"labels": labels, "labelFingerprint": r.LabelFingerprint})
}

func (g *gcpEIPs) associate(ctx context.Context, b mc.EIPBinding, ip, instance string) (associationCheck, error) {
	if err := g.prepare(ctx, b, ip, instance); err != nil {
		return nil, err
	}
	target := g.target(instance)
	op, err := g.submit(ctx, g.base(), http.MethodPost, "/forwardingRules", map[string]any{
		"name": g.rule(b.PublicIP), "IPAddress": b.PublicIP, "IPProtocol": gcpEIPProtocol, "allPorts": true,
		"target": gcpComputeBase + target, "loadBalancingScheme": "EXTERNAL", "networkTier": "PREMIUM",
		"description": strings.Join([]string{"cilium-multicloud", b.Cluster, b.OwnerTag, b.ENIID, ip}, " "),
	})
	if err != nil {
		return nil, err
	}
	if op.Status == "DONE" {
		if op.Error != nil {
			return nil, fmt.Errorf("GCP association %s failed: %v", op.Name, op.Error.Errors)
		}
		return nil, nil
	}
	if op.Name == "" {
		return nil, fmt.Errorf("missing GCP association operation name")
	}
	id := op.Name
	return func(ctx context.Context) (bool, error) {
		return g.associationDone(ctx, id)
	}, nil
}

func (g *gcpEIPs) associationDone(ctx context.Context, id string) (bool, error) {
	if id == "" || id == "." || id == ".." || strings.Contains(id, "/") {
		return false, fmt.Errorf("invalid GCP association operation name")
	}
	var op gcpOperation
	if err := g.doGet(ctx, g.base()+"/operations/"+url.PathEscape(id), &op); err != nil {
		return false, err
	}
	if op.Name != id {
		return false, fmt.Errorf("unconfirmed GCP operation %s", id)
	}
	switch op.Status {
	case "DONE":
		if op.Error != nil {
			return true, fmt.Errorf("GCP association %s failed: %v", id, op.Error.Errors)
		}
		return true, nil
	case "PENDING", "RUNNING":
		return false, nil
	default:
		return false, fmt.Errorf("unknown state for GCP operation %s", id)
	}
}

func (g *gcpEIPs) verifyDetached(ctx context.Context, b mc.EIPBinding, _, _ string) error {
	var rule forwardingRule
	err := g.doGet(ctx, g.base()+"/forwardingRules/"+g.rule(b.PublicIP), &rule)
	if errors.Is(err, errGCPNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("forwarding rule for %s still exists", b.PublicIP)
}

func (g *gcpEIPs) disassociate(ctx context.Context, id string) error {
	return g.mutate(ctx, http.MethodDelete, "/forwardingRules/"+g.rule(g.resources[id].Address), nil)
}
