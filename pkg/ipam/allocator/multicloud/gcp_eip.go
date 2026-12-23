// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
			l := r.Labels
			if l["managed-by"] != "cilium-multicloud" || l["cluster"] != cluster || l["pool"] == "" {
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
func (g *gcpEIPs) mutateAt(ctx context.Context, scope, method, path string, body any) error {
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, gcpComputeBase+scope+path, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("GCP %s %s returned %s", method, path, resp.Status)
	}
	var op gcpOperation
	if err = json.NewDecoder(resp.Body).Decode(&op); err != nil {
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

func (g *gcpEIPs) claim(ctx context.Context, id, owner string) error {
	r := g.resources[id]
	if r.LabelFingerprint == "" || r.Labels["owner"] != "" {
		return fmt.Errorf("cannot label address %s", id)
	}
	r.Labels["owner"] = owner
	return g.mutate(ctx, http.MethodPost, "/addresses/"+id+"/setLabels", map[string]any{"labels": r.Labels, "labelFingerprint": r.LabelFingerprint})
}

func (g *gcpEIPs) associate(ctx context.Context, b mc.EIPBinding, ip, instance string) error {
	if err := g.prepare(ctx, b, ip, instance); err != nil {
		return err
	}
	target := g.target(instance)
	return g.mutate(ctx, http.MethodPost, "/forwardingRules", map[string]any{
		"name": g.rule(b.PublicIP), "IPAddress": b.PublicIP, "IPProtocol": gcpEIPProtocol, "allPorts": true,
		"target": gcpComputeBase + target, "loadBalancingScheme": "EXTERNAL", "networkTier": "PREMIUM",
		"description": strings.Join([]string{"cilium-multicloud", b.Cluster, b.OwnerTag, b.ENIID, ip}, " "),
	})
}

func (g *gcpEIPs) disassociate(ctx context.Context, id string) error {
	return g.mutate(ctx, http.MethodDelete, "/forwardingRules/"+g.rule(g.resources[id].Address), nil)
}
