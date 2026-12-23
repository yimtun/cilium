// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"

	mc "github.com/cilium/cilium/pkg/multicloud/eni/types"
)

// Resource self-links can use either canonical Compute hostname.
func computePath(link string) string {
	for _, prefix := range []string{gcpComputeBase, "https://www.googleapis.com/compute/v1"} {
		if strings.HasPrefix(link, prefix+"/") {
			return strings.TrimPrefix(link, prefix)
		}
	}
	return link
}

func (g *gcpEIPs) global() string            { return "/projects/" + g.project + "/global" }
func (g *gcpEIPs) target(id string) string   { return g.zoneBase() + "/targetInstances/cilium-eip-" + id }
func (g *gcpEIPs) firewall(ip string) string { return g.global() + "/firewalls/" + g.rule(ip) }

func (g *gcpEIPs) enableForwarding(ctx context.Context, vm *gcpInstance) error {
	if vm.CanIPForward {
		return nil
	}
	if os.Getenv("CILIUM_GCP_EIP_ENABLE_FORWARDING") != "true" {
		return fmt.Errorf("VM %s requires canIpForward or explicit CILIUM_GCP_EIP_ENABLE_FORWARDING=true", vm.Name)
	}
	// instances.update replaces the resource. Preserve all properties and
	// the optimistic-concurrency fingerprint. Never allow a restart.
	path := "/instances/" + vm.Name
	var body map[string]json.RawMessage
	if err := g.doGet(ctx, g.zoneBase()+path, &body); err != nil {
		return err
	}
	var id, fp string
	if json.Unmarshal(body["id"], &id) != nil || id != vm.ID || json.Unmarshal(body["fingerprint"], &fp) != nil || fp == "" {
		return fmt.Errorf("missing fingerprint or changed instance %s", vm.Name)
	}
	body["canIpForward"] = json.RawMessage("true")
	if err := g.mutateAt(ctx, g.zoneBase(), http.MethodPut, path+"?mostDisruptiveAllowedAction=REFRESH", body); err != nil {
		return err
	}
	var updated gcpInstance
	if err := g.doGet(ctx, g.zoneBase()+path, &updated); err != nil {
		return err
	}
	if updated.ID != vm.ID || !updated.CanIPForward {
		return fmt.Errorf("canIpForward not confirmed on %s", vm.Name)
	}
	return nil
}

type eipTarget struct{ Instance, Description string }

func (g *gcpEIPs) ensureTarget(ctx context.Context, cluster string, vm *gcpInstance) error {
	path := g.target(vm.ID)
	instance := g.zoneBase() + "/instances/" + vm.Name
	description := "cilium-multicloud " + cluster + " " + vm.ID
	var t eipTarget
	err := g.doGet(ctx, path, &t)
	if errors.Is(err, errGCPNotFound) {
		if err = g.mutateAt(ctx, g.zoneBase(), http.MethodPost, "/targetInstances", map[string]string{
			"name": "cilium-eip-" + vm.ID, "description": description, "instance": gcpComputeBase + instance,
		}); err != nil {
			return err
		}
		err = g.doGet(ctx, path, &t)
	}
	if err != nil {
		return err
	}
	if t.Description != description || computePath(t.Instance) != instance {
		return fmt.Errorf("foreign GCP target %s", path)
	}
	return nil
}

type firewallAllow struct {
	Protocol string   `json:"IPProtocol"`
	Ports    []string `json:"ports"`
}
type peerFirewall struct {
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	Direction    string          `json:"direction"`
	Network      string          `json:"network"`
	Sources      []string        `json:"sourceRanges"`
	Destinations []string        `json:"destinationRanges"`
	Allowed      []firewallAllow `json:"allowed"`
	Disabled     bool            `json:"disabled"`
}

func (g *gcpEIPs) ensureFirewall(ctx context.Context, b mc.EIPBinding, network string) error {
	if network == "" {
		return fmt.Errorf("missing nic0 network for %s", b.ENIID)
	}
	var sources []string
	for _, r := range g.resources {
		if r.Labels["pool"] == b.Pool && r.Labels["owner"] != "" {
			sources = append(sources, r.Address+"/32")
		}
	}
	if len(sources) == 0 {
		return fmt.Errorf("no tagged peer sources for %s", b.Pool)
	}
	slices.Sort(sources)
	desired := peerFirewall{
		Name: g.rule(b.PublicIP), Description: "cilium-multicloud " + b.Cluster + " " + b.OwnerTag + " " + b.EIPID,
		Direction: "INGRESS", Network: network, Sources: sources, Destinations: []string{b.PublicIP + "/32"},
		Allowed: []firewallAllow{{Protocol: "tcp", Ports: []string{"9093"}}},
	}
	path := g.firewall(b.PublicIP)
	var existing peerFirewall
	err := g.doGet(ctx, path, &existing)
	if errors.Is(err, errGCPNotFound) {
		return g.mutateAt(ctx, g.global(), http.MethodPost, "/firewalls", desired)
	}
	if err != nil {
		return err
	}
	if existing.Description != desired.Description || computePath(existing.Network) != computePath(network) {
		return fmt.Errorf("foreign GCP firewall %s", path)
	}
	slices.Sort(existing.Sources)
	if existing.Direction != "INGRESS" || existing.Disabled || len(existing.Allowed) != 1 || existing.Allowed[0].Protocol != "tcp" ||
		!slices.Equal(existing.Allowed[0].Ports, desired.Allowed[0].Ports) || !slices.Equal(existing.Destinations, desired.Destinations) {
		return fmt.Errorf("unexpected GCP firewall policy on %s", path)
	}
	if !slices.Equal(existing.Sources, sources) {
		return g.mutateAt(ctx, g.global(), http.MethodPatch, "/firewalls/"+desired.Name, map[string]any{"sourceRanges": sources})
	}
	return nil
}

func (g *gcpEIPs) prepare(ctx context.Context, b mc.EIPBinding, ip, instance string) error {
	id, name, err := parseGCPLeaseENI(b.ENIID)
	if err != nil || id != instance {
		return fmt.Errorf("GCP interface %q does not match instance %q", b.ENIID, instance)
	}
	vm, nic, err := g.fetchInstance(ctx, instance, name)
	if err != nil {
		return err
	}
	if vm.ID != instance || !slices.ContainsFunc(nic.AliasIpRanges, func(a gcpAlias) bool { return strings.TrimSuffix(a.IPCidrRange, "/32") == ip }) {
		return fmt.Errorf("GCP requires matching %s alias /32 on %s", ip, b.ENIID)
	}
	// Default target instances receive traffic on nic0. Only allow aliases
	// in that VPC; never open a firewall in an unrelated Pod network.
	ingress := slices.IndexFunc(vm.NetworkInterfaces, func(n gcpNIC) bool { return n.Name == "nic0" })
	if ingress < 0 || nic.Network == "" || computePath(vm.NetworkInterfaces[ingress].Network) != computePath(nic.Network) {
		return fmt.Errorf("GCP EIP interface %s must share the nic0 VPC", b.ENIID)
	}
	if err = g.enableForwarding(ctx, vm); err != nil {
		return err
	}
	if err = g.ensureTarget(ctx, b.Cluster, vm); err != nil {
		return err
	}
	return g.ensureFirewall(ctx, b, vm.NetworkInterfaces[ingress].Network)
}

// Called only after the address has been observed free. Keep the shared
// target while any other managed address still points to this VM.
func (g *gcpEIPs) cleanup(ctx context.Context, b mc.EIPBinding, addresses map[string]address) error {
	var fw peerFirewall
	path := g.firewall(b.PublicIP)
	if err := g.doGet(ctx, path, &fw); err == nil {
		if fw.Description != "cilium-multicloud "+b.Cluster+" "+b.OwnerTag+" "+b.EIPID {
			return fmt.Errorf("refusing to remove foreign firewall %s", path)
		}
		if err = g.mutateAt(ctx, g.global(), http.MethodDelete, "/firewalls/"+g.rule(b.PublicIP), nil); err != nil {
			return err
		}
	} else if !errors.Is(err, errGCPNotFound) {
		return err
	}
	id, _, err := parseGCPLeaseENI(b.ENIID)
	if err != nil {
		return err
	}
	for _, a := range addresses {
		if a.eni == "" {
			continue
		}
		other, _, err := parseGCPLeaseENI(a.eni)
		if err != nil {
			return err
		}
		if other == id {
			return nil
		}
	}
	var t eipTarget
	err = g.doGet(ctx, g.target(id), &t)
	if errors.Is(err, errGCPNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if t.Description != "cilium-multicloud "+b.Cluster+" "+id {
		return fmt.Errorf("refusing to remove foreign target for %s", id)
	}
	return g.mutateAt(ctx, g.zoneBase(), http.MethodDelete, "/targetInstances/cilium-eip-"+id, nil)
}
