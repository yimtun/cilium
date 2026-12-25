// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	apps "k8s.io/client-go/kubernetes/typed/apps/v1"
	pods "k8s.io/client-go/kubernetes/typed/core/v1"

	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	nodes "github.com/cilium/cilium/pkg/k8s/client/clientset/versioned/typed/cilium.io/v2"
	mc "github.com/cilium/cilium/pkg/multicloud/eni/types"
	"github.com/cilium/cilium/pkg/multicloud/metadata"
	"github.com/cilium/cilium/pkg/time"
)

const (
	prefix    = "multicloud.cilium.io/"
	reserved  = "Reserved"
	claiming  = "Claiming"
	binding   = "Binding"
	bound     = "Bound"
	releasing = "Releasing"
)

type address struct {
	id, public, pool, owner, state, eni, private, instance string
	disabled                                               bool
}

func (a address) free() bool {
	return a.state == "UNBIND" && a.eni == "" && a.private == "" && a.instance == ""
}
func (a address) matches(b mc.EIPBinding, ip string) bool {
	return a.state == "BIND" && a.eni == b.ENIID && a.private == ip && a.owner == b.OwnerTag
}

// Tags is the provider-independent representation of EIP metadata.
type Tags map[string]string

func (tags Tags) managedBy(cluster string) bool {
	return tags["managed-by"] == "cilium-multicloud" && tags["cluster"] == cluster && tags["pool"] != ""
}

// EIPTagAPI is implemented by EIP adapters only. Set merges keys, Delete
// removes only the named keys. Empty updates are no-ops.
type EIPTagAPI interface {
	GetEIPTags(ctx context.Context, id string) (Tags, error)
	SetEIPTags(ctx context.Context, id string, tags Tags) error
	DeleteEIPTags(ctx context.Context, id string, keys []string) error
}

type eipAPI interface {
	EIPTagAPI
	list(context.Context, string) (map[string]address, error)
	// Providers without pollable operations return a nil check.
	associate(context.Context, mc.EIPBinding, string, string) (associationCheck, error)
	disassociate(context.Context, string) error
	// Cross-check a free address against its original attachment.
	verifyDetached(context.Context, mc.EIPBinding, string, string) error
}

// associationCheck captures the provider's task handle, never the request
// context. A terminal failure returns (true, err), a read error (false, err).
// Completion permits a fresh inventory read, never publication of Bound.
type associationCheck func(context.Context) (done bool, err error)

// Some providers require additional resources around the association.
type eipResources interface {
	prepare(context.Context, mc.EIPBinding, string, string) error
	cleanup(context.Context, mc.EIPBinding, map[string]address) error
}

// An abandoned Binding can represent a request that never reached the
// provider or one that is still propagating. Require successive fresh cloud
// reads spanning this interval before starting the normal release handshake.
const bindingQuietPeriod = time.Minute

type bindingKey struct {
	podUID, ownerTag, eip, eni, ip string
}

func keyForBinding(b mc.EIPBinding, ip string) bindingKey {
	return bindingKey{b.PodUID, b.OwnerTag, b.EIPID, b.ENIID, ip}
}

// EIPController is run serially by the elected operator. Only one writer
// may manage a regional tag pool. Cloud tags are not a compare-and-swap.
type EIPController struct {
	cluster, namespace string
	key                ClientKey
	api                eipAPI
	pods               pods.PodInterface
	sets               apps.StatefulSetInterface
	nodes              nodes.CiliumNodeInterface
	// Both caches are local to this leader. After restart the persisted
	// Binding guard remains and abandoned bindings must requalify.
	unboundSince map[bindingKey]time.Time
	operations   map[bindingKey]associationCheck
}

func (a *AllocatorMultiCloud) NewEIPController(ctx context.Context, coreClient pods.CoreV1Interface, appsClient apps.AppsV1Interface, n nodes.CiliumNodeInterface) (*EIPController, error) {
	cluster := os.Getenv("CILIUM_EIP_CLUSTER")
	if cluster == "" {
		return nil, nil
	}
	ns, region, uin := os.Getenv("CILIUM_EIP_NAMESPACE"), os.Getenv("CILIUM_EIP_REGION"), os.Getenv("TENCENTCLOUD_UIN")
	provider := os.Getenv("CILIUM_EIP_PROVIDER")
	if len(validation.IsDNS1123Label(cluster))+len(validation.IsDNS1123Label(ns)) != 0 {
		return nil, fmt.Errorf("set CILIUM_EIP_CLUSTER and CILIUM_EIP_NAMESPACE to DNS labels")
	}
	if provider == metadata.CloudProviderOpenStack {
		// Keystone catalog regions are case-sensitive (e.g. RegionOne).
		catalog := os.Getenv("OS_REGION_NAME")
		if catalog == "" || (region != "" && region != catalog) {
			return nil, fmt.Errorf("set OS_REGION_NAME and use the same OpenStack region for CILIUM_EIP_REGION")
		}
		region = catalog
	} else if len(validation.IsDNS1123Label(region)) != 0 {
		return nil, fmt.Errorf("set CILIUM_EIP_REGION to a DNS label")
	}
	switch provider {
	case "", metadata.CloudProviderTencent:
		provider = metadata.CloudProviderTencent
		if _, err := strconv.ParseUint(uin, 10, 64); err != nil {
			return nil, fmt.Errorf("set TENCENTCLOUD_UIN to the numeric account UIN")
		}
	case metadata.CloudProviderGCP, metadata.CloudProviderAliyun, metadata.CloudProviderAWS, metadata.CloudProviderAzure, metadata.CloudProviderOpenStack:
	default:
		return nil, fmt.Errorf("unsupported EIP provider %s", provider)
	}
	key := ClientKey{CloudProvider: provider, Region: region}
	client, err := a.getOrCreateClient(ctx, key)
	if err != nil {
		return nil, err
	}
	var api eipAPI
	switch v := client.(type) {
	case *openstackClient:
		api = &openstackEIPs{openstackClient: v, cluster: cluster}
	case *azureClient:
		api = &azureEIPs{azureClient: v, cluster: cluster, region: region}
	case *awsClient:
		api = &awsEIPs{ec2: v.rawEC2}
	case *tencentClient:
		api = newTencentEIPs(v, region, uin)
	case *alibabaClient:
		api = &alibabaEIPs{alibabaClient: v}
	case *gcpClient:
		if !strings.HasPrefix(v.zone, region+"-") {
			return nil, fmt.Errorf("GCP_ZONE outside EIP region")
		}
		api = &gcpEIPs{gcpClient: v, region: region}
	default:
		return nil, fmt.Errorf("unexpected EIP client %T", client)
	}
	return &EIPController{
		cluster: cluster, namespace: ns, key: key, api: api,
		pods: coreClient.Pods(ns), sets: appsClient.StatefulSets(ns), nodes: n,
	}, nil
}

func wanted(p *core.Pod) bool {
	return p != nil && p.DeletionTimestamp == nil && !p.Spec.HostNetwork && p.Status.Phase != core.PodFailed && p.Status.Phase != core.PodSucceeded && p.Annotations[prefix+"static-eip"] == "true" && ownerTag(p) != ""
}

func ownerTag(p *core.Pod) string {
	r := metav1.GetControllerOf(p)
	if r == nil || r.Kind != "StatefulSet" || r.APIVersion != "apps/v1" || r.UID == "" {
		return ""
	}
	ordinal, ok := strings.CutPrefix(p.Name, r.Name+"-")
	i, err := strconv.ParseUint(ordinal, 10, 32)
	if !ok || err != nil || strconv.FormatUint(i, 10) != ordinal {
		return ""
	}
	return string(r.UID) + "-" + ordinal
}

func usable(n *v2.CiliumNode, ip, eni, owner string) bool {
	used := n.Status.IPAM.Used[ip].Owner
	_, pending := n.Status.IPAM.ReleaseIPs[ip]
	return !pending && eni != "" && ip != "" && ip != getInternalIP(n) && n.Spec.IPAM.Pool[ip].Resource == eni && (used == owner || used == owner+" [restored]")
}

type inventory struct {
	addresses     map[string]address
	taken, owners map[string]bool
	started       time.Time
	previous      map[bindingKey]time.Time
}

// Never silently substitute a new EIP for a busy or ambiguous existing owner.
func (s inventory) selectAddress(pool, owner string) address {
	if s.owners[owner] {
		return address{}
	}
	var existing, free address
	for _, a := range s.addresses {
		if a.owner == owner {
			if existing.id != "" || a.pool != pool || !a.free() || a.disabled || s.taken[a.id] {
				return address{}
			}
			existing = a
		} else if a.owner == "" && a.pool == pool && a.free() && !a.disabled && !s.taken[a.id] && (free.id == "" || a.id < free.id) {
			free = a
		}
	}
	if existing.id != "" {
		return existing
	}
	return free
}

func (c *EIPController) reserve(ctx context.Context, n *v2.CiliumNode, p *core.Pod, s inventory) error {
	ip, pool, tag := p.Status.PodIP, p.Annotations[prefix+"eip-pool"], ownerTag(p)
	if tag == "" || len(validation.IsDNS1123Label(pool)) != 0 {
		return fmt.Errorf("invalid StatefulSet or EIP pool for %s", p.Name)
	}
	eni, owner := n.Spec.IPAM.Pool[ip].Resource, p.Namespace+"/"+p.Name
	if !usable(n, ip, eni, owner) || s.owners[tag] {
		return nil
	}
	if _, held := n.Status.MultiCloud.EIPs[ip]; held {
		return nil
	}
	ref := metav1.GetControllerOf(p)
	set, err := c.sets.Get(ctx, ref.Name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if set.UID != ref.UID || set.DeletionTimestamp != nil {
		return fmt.Errorf("stale StatefulSet for %s", p.Name)
	}
	a := s.selectAddress(pool, tag)
	if a.id == "" {
		return fmt.Errorf("no unique available EIP in pool %s for %s", pool, p.Name)
	}
	if n.Status.MultiCloud.EIPs == nil {
		n.Status.MultiCloud.EIPs = map[string]mc.EIPBinding{}
	}
	n.Status.MultiCloud.EIPs[ip] = mc.EIPBinding{Cluster: c.cluster, Owner: owner, OwnerTag: tag, PodUID: string(p.UID), Pool: pool, ENIID: eni, EIPID: a.id, PublicIP: a.public, Phase: reserved}
	s.taken[a.id], s.owners[tag] = true, true
	return nil
}

// Each reconcile rebuilds unboundSince from scratch. A failed read, busy
// address, changed lease, renewed request or leader restart resets the wait.
// Use the start of the cloud read, not the end of a possibly slow reconcile.
func (c *EIPController) recoverBinding(ctx context.Context, n *v2.CiliumNode, ip string, b mc.EIPBinding, s inventory) error {
	key := keyForBinding(b, ip)
	since, seen := s.previous[key]
	if !seen || s.started.Sub(since) < bindingQuietPeriod {
		if !seen {
			since = time.Now()
		}
		if c.unboundSince == nil {
			c.unboundSince = make(map[bindingKey]time.Time)
		}
		c.unboundSince[key] = since
		return nil
	}
	if err := c.api.verifyDetached(ctx, b, ip, n.InstanceID()); err != nil {
		return fmt.Errorf("confirming detachment of %s: %w", b.EIPID, err)
	}
	// Persist the transition before acting. A late matching association
	// will be detached on the next pass; GCP still needs its NAT cleanup.
	b.Phase = releasing
	n.Status.MultiCloud.EIPs[ip] = b
	return nil
}

// All transitions preceding a cloud mutation must survive a status write
// and be read back in a subsequent pass. Never publish on API acceptance.
func (c *EIPController) advance(ctx context.Context, n *v2.CiliumNode, ip string, b mc.EIPBinding, p *core.Pod, s inventory) (bool, error) {
	a := s.addresses[b.EIPID]
	holds := n.Status.MultiCloud.EIPs
	if a.id == "" || a.id != b.EIPID || b.OwnerTag == "" || b.ENIID == "" || a.public != b.PublicIP || a.pool != b.Pool || a.owner != "" && a.owner != b.OwnerTag {
		return false, fmt.Errorf("EIP %s missing or ownership changed", b.EIPID)
	}
	// A stale free snapshot must neither trigger another request nor count
	// towards recovery while a known operation could still attach this IP.
	key := keyForBinding(b, ip)
	if check := c.operations[key]; check != nil {
		if a.matches(b, ip) {
			delete(c.operations, key)
		} else if a.free() {
			done, err := check(ctx)
			if done {
				delete(c.operations, key)
			}
			// Even after completion, wait for a newer address snapshot.
			return false, err
		}
	}
	if wanted(p) && p.Status.PodIP == "" {
		return false, nil
	}
	active := wanted(p) && p.Spec.NodeName == n.Name && p.Status.PodIP == ip && ownerTag(p) == b.OwnerTag && p.Annotations[prefix+"eip-pool"] == b.Pool
	if !active || b.Phase == releasing {
		if a.free() {
			if (b.Phase == binding || b.Phase == releasing) && a.owner == "" {
				return false, fmt.Errorf("EIP %s lost owner tag during %s", b.EIPID, b.Phase)
			}
			if b.Phase == binding {
				return false, c.recoverBinding(ctx, n, ip, b, s)
			}
			if b.Phase == releasing {
				// A late association may be visible on the attachment before
				// the address inventory catches up. Keep the guard until both
				// agree, including after a leader change during release.
				if err := c.api.verifyDetached(ctx, b, ip, n.InstanceID()); err != nil {
					return false, fmt.Errorf("confirming release of %s: %w", a.id, err)
				}
			}
			if b.Phase == claiming && a.owner == "" {
				// Finish a possibly in-flight claim before dropping its reservation.
				return false, c.api.SetEIPTags(ctx, a.id, Tags{"owner": b.OwnerTag})
			}
			if resources, ok := c.api.(eipResources); ok && a.owner == b.OwnerTag {
				if err := resources.cleanup(ctx, b, s.addresses); err != nil {
					return false, err
				}
			}
			if c.key.CloudProvider == metadata.CloudProviderGCP {
				if b.NATPeers != "" {
					b.Phase, b.NATPeers, b.Acknowledged, b.NATUpdatedAt = releasing, "", false, 0
					holds[ip] = b
					return false, nil
				}
				if !b.Acknowledged && b.Phase == releasing {
					return false, nil
				}
			}
			delete(holds, ip)
			return false, nil
		}
		if a.state == "UNBINDING" || a.state == "BINDING" {
			return false, nil
		}
		if !a.matches(b, ip) {
			return false, fmt.Errorf("waiting for %s to settle", a.id)
		}
		if b.Phase == releasing {
			return false, c.api.disassociate(ctx, a.id)
		}
		b.Phase = releasing
		holds[ip] = b
		return false, nil
	}
	if c.key.CloudProvider == metadata.CloudProviderGCP && !b.Acknowledged && b.NATUpdatedAt != 0 {
		return false, fmt.Errorf("GCP NAT failed on %s for %s", n.Name, ip)
	}
	if !b.Acknowledged || b.Owner != p.Namespace+"/"+p.Name || !usable(n, ip, b.ENIID, b.Owner) {
		return false, nil
	}
	if a.disabled {
		return false, fmt.Errorf("EIP %s disabled", a.id)
	}
	if c.key.CloudProvider == metadata.CloudProviderGCP && a.owner == b.OwnerTag {
		if age := time.Now().Unix() - b.NATUpdatedAt; age > 90 || age < -30 {
			return false, fmt.Errorf("stale GCP NAT acknowledgement for %s", ip)
		}
		var peers []string
		for _, other := range s.addresses {
			if other.pool == b.Pool && !other.disabled && other.owner != "" {
				peers = append(peers, other.public)
			}
		}
		slices.Sort(peers)
		if desired := strings.Join(peers, ","); desired != b.NATPeers {
			b.NATPeers, b.Acknowledged, b.NATUpdatedAt = desired, false, 0
			holds[ip] = b
			return false, nil
		}
	}
	if a.matches(b, ip) {
		if resources, ok := c.api.(eipResources); ok {
			if err := resources.prepare(ctx, b, ip, n.InstanceID()); err != nil {
				return false, err
			}
		}
		b.Phase = bound
		holds[ip] = b
		return true, nil
	}
	if a.state == "BINDING" || a.state == "UNBINDING" {
		return false, nil
	}
	if !a.free() {
		return false, fmt.Errorf("EIP %s busy (%s)", a.id, a.state)
	}
	if a.owner == "" {
		switch b.Phase {
		case reserved:
			b.Phase = claiming
		case claiming:
			return false, c.api.SetEIPTags(ctx, a.id, Tags{"owner": b.OwnerTag})
		default:
			return false, fmt.Errorf("EIP %s lost owner tag", a.id)
		}
	} else if b.Phase == binding {
		check, err := c.api.associate(ctx, b, ip, n.InstanceID())
		if err != nil {
			return false, err
		}
		if check != nil {
			if c.operations == nil {
				c.operations = make(map[bindingKey]associationCheck)
			}
			c.operations[key] = check
		}
		return false, nil
	} else {
		// Provision prerequisites before marking a possible in-flight
		// association. A failed preflight must not strand the IP guard.
		if resources, ok := c.api.(eipResources); ok {
			if err := resources.prepare(ctx, b, ip, n.InstanceID()); err != nil {
				return false, err
			}
		}
		b.Phase = binding
	}
	holds[ip] = b
	return false, nil
}

func (c *EIPController) publish(ctx context.Context, p *core.Pod, phase string, b mc.EIPBinding) error {
	ann := map[string]any{prefix + "eip-status": phase, prefix + "eip": nil, prefix + "eip-id": nil}
	if phase == bound {
		ann[prefix+"eip"], ann[prefix+"eip-id"] = b.PublicIP, b.EIPID
	}
	if p.Annotations[prefix+"eip-status"] == phase && p.Annotations[prefix+"eip"] == b.PublicIP && p.Annotations[prefix+"eip-id"] == b.EIPID {
		return nil
	}
	data, err := json.Marshal(map[string]any{"metadata": map[string]any{"uid": p.UID, "resourceVersion": p.ResourceVersion, "annotations": ann}})
	if err != nil {
		return err
	}
	_, err = c.pods.Patch(ctx, p.Name, types.MergePatchType, data, metav1.PatchOptions{})
	return err
}

func (c *EIPController) Reconcile(ctx context.Context) error {
	previous := c.unboundSince
	c.unboundSince = nil
	pl, err := c.pods.List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	nl, err := c.nodes.List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	requests := map[string][]*core.Pod{}
	byUID := map[string]*core.Pod{}
	phases := map[*core.Pod]string{}
	ready := map[*core.Pod]mc.EIPBinding{}
	for i := range pl.Items {
		p := &pl.Items[i]
		byUID[string(p.UID)] = p
		if wanted(p) {
			phases[p] = "Pending"
			requests[p.Spec.NodeName] = append(requests[p.Spec.NodeName], p)
		} else if p.DeletionTimestamp == nil && p.Annotations[prefix+"eip-status"] != "" && p.Annotations[prefix+"eip-status"] != "Released" {
			phases[p] = "Released"
		}
	}
	s := inventory{taken: map[string]bool{}, owners: map[string]bool{}}
	for i := range nl.Items {
		for _, b := range nl.Items[i].Status.MultiCloud.EIPs {
			if s.taken[b.EIPID] || s.owners[b.OwnerTag] {
				return fmt.Errorf("duplicate reservation %s", b.EIPID)
			}
			s.taken[b.EIPID], s.owners[b.OwnerTag] = true, true
		}
	}
	// A node or reservation can disappear outside advance.
	maps.DeleteFunc(c.operations, func(key bindingKey, _ associationCheck) bool {
		return !s.taken[key.eip]
	})
	var errs []error
	if len(requests)+len(s.taken) > 0 {
		s.previous, s.started = previous, time.Now()
		s.addresses, err = c.api.list(ctx, c.cluster)
		if err != nil {
			errs = append(errs, err)
			for p := range phases {
				if wanted(p) {
					errs = append(errs, c.publish(ctx, p, "Failed", mc.EIPBinding{}))
				}
			}
			return errors.Join(errs...)
		}
	}
	for i := range nl.Items {
		n := &nl.Items[i]
		if key, ok := clientKeyFor(n); !ok || key != c.key || n.DeletionTimestamp != nil {
			continue
		}
		old := maps.Clone(n.Status.MultiCloud.EIPs)
		for ip, b := range old {
			if b.Cluster != c.cluster || !strings.HasPrefix(b.Owner, c.namespace+"/") {
				continue
			}
			p := byUID[b.PodUID]
			ok, err := c.advance(ctx, n, ip, b, p, s)
			if err != nil {
				errs = append(errs, err)
			}
			if wanted(p) {
				switch {
				case err != nil:
					phases[p] = "Failed"
				case ok:
					phases[p] = bound
					ready[p] = b
				default:
					phases[p] = binding
				}
			}
		}
		for _, p := range requests[n.Name] {
			if err := c.reserve(ctx, n, p, s); err != nil {
				errs = append(errs, err)
				phases[p] = "Failed"
			}
		}
		if !maps.Equal(old, n.Status.MultiCloud.EIPs) {
			if _, err := c.nodes.UpdateStatus(ctx, n, metav1.UpdateOptions{}); err != nil {
				return errors.Join(err, errors.Join(errs...))
			}
		}
	}
	for p, phase := range phases {
		if err := c.publish(ctx, p, phase, ready[p]); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
