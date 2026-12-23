// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package eipnat

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
)

// GCP's default target instance receives EIP packets on nic0. Select the
// main route before per-interface source routing, while the source is still
// the Pod IP. Only destinations eligible for EIP SNAT should be redirected.
type GCPRouting struct {
	Backend
	Exclude []netip.Prefix
}

const (
	eipPriority = 108 // before NodePort (109) and ENI source routing (110/111)
	eipProtocol = 193 // identify rules across agent restarts
)

type routeKey struct {
	src, dst netip.Prefix
}

func (g GCPRouting) routes(r Rules) (map[routeKey]bool, error) {
	want := map[routeKey]bool{}
	if len(r.ViaPrimary) == 0 {
		return want, nil
	}
	var b netipx.IPSetBuilder
	b.AddPrefix(netip.PrefixFrom(netip.IPv4Unspecified(), 0))
	exclude := g.Exclude
	if exclude == nil {
		exclude = Exclusions(nil)
	}
	for _, p := range exclude {
		b.RemovePrefix(p)
	}
	set, err := b.IPSet()
	if err != nil {
		return nil, err
	}
	prefixes := set.Prefixes()
	for _, ip := range r.ViaPrimary {
		for _, p := range prefixes {
			want[routeKey{netip.PrefixFrom(ip, 32), p}] = true
		}
	}
	return want, nil
}

func ownedRoute(r netlink.Rule) (routeKey, bool) {
	if r.Priority != eipPriority || r.Protocol != eipProtocol || r.Table != unix.RT_TABLE_MAIN || r.Src == nil || r.Dst == nil {
		return routeKey{}, false
	}
	src, ok := netipx.FromStdIPNet(r.Src)
	dst, valid := netipx.FromStdIPNet(r.Dst)
	return routeKey{src, dst}, ok && valid && src.Bits() == 32 && dst.Bits() > 0
}

func (g GCPRouting) Apply(ctx context.Context, r Rules) (err error) {
	want, err := g.routes(r)
	if err != nil {
		return err
	}
	existing, err := netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("list GCP EIP routes: %w", err)
	}
	var stale []netlink.Rule
	for _, rule := range existing {
		key, owned := ownedRoute(rule)
		if !owned {
			continue
		}
		if want[key] {
			delete(want, key)
		} else {
			stale = append(stale, rule)
		}
	}
	// Install routes before publishing NAT. On teardown, remove NAT first.
	// A failed operation leaves the lease unacknowledged for reconciliation.
	// On a failed install, leave pre-existing routes intact and undo
	// only this attempt's additions. Do not roll back after NAT is live.
	var added []*netlink.Rule
	defer func() {
		if err != nil {
			for _, rule := range added {
				if delErr := netlink.RuleDel(rule); delErr != nil {
					err = errors.Join(err, fmt.Errorf("undo GCP EIP rule %s: %w", rule, delErr))
				}
			}
		}
	}()
	for key := range want {
		if err := ctx.Err(); err != nil {
			return err
		}
		rule := netlink.NewRule()
		rule.Priority, rule.Protocol, rule.Table = eipPriority, eipProtocol, unix.RT_TABLE_MAIN
		rule.Src, rule.Dst = netipx.PrefixIPNet(key.src), netipx.PrefixIPNet(key.dst)
		if err := netlink.RuleAdd(rule); err != nil {
			return fmt.Errorf("add GCP EIP rule %s: %w", rule, err)
		}
		added = append(added, rule)
	}
	if err := g.Backend.Apply(ctx, r); err != nil {
		return err
	}
	added = nil
	for _, rule := range stale {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := netlink.RuleDel(&rule); err != nil {
			return fmt.Errorf("remove GCP EIP rule %s: %w", rule, err)
		}
	}
	return nil
}
