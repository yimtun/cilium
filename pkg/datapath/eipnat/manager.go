// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package eipnat reconciles the complete set of local Pod EIP translations.
package eipnat

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/time"
)

// Rules maps private and public IPv4 addresses in both directions.
// Both indexes belong to the same generation. Backends never infer the
// destination Pod from a transport port (including ephemeral reply ports).
type Rules struct {
	ByPod      map[netip.Addr]netip.Addr
	ByEIP      map[netip.Addr]netip.Addr
	ViaPrimary []netip.Addr
}

// Backend owns only its own datapath entries. Apply is serialized, idempotent
// and receives a read-only full snapshot. Empty means remove all owned entries.
// A map backend must reconcile stale keys and both directions before success.
type Backend interface {
	Apply(context.Context, Rules) error
}

// Mapping includes the lease identity to fence delayed results on IP reuse.
// A reservation stays inactive until the operator requests translation.
type Mapping struct {
	Lease           string
	PodIP, PublicIP netip.Addr
	Active          bool
	ViaPrimary      bool
}

func compile(state []Mapping) (Rules, error) {
	out := Rules{ByPod: map[netip.Addr]netip.Addr{}, ByEIP: map[netip.Addr]netip.Addr{}}
	valid := func(a netip.Addr) bool { return a.Is4() && a.IsGlobalUnicast() }
	seen := make(map[netip.Addr]bool, 2*len(state))
	for _, m := range state {
		if !valid(m.PodIP) || !valid(m.PublicIP) || m.PodIP == m.PublicIP ||
			seen[m.PodIP] || seen[m.PublicIP] {
			return Rules{}, fmt.Errorf("invalid or duplicate EIP mapping for %s", m.PodIP)
		}
		seen[m.PodIP], seen[m.PublicIP] = true, true
		if !m.Active {
			continue
		}
		if m.ViaPrimary {
			out.ViaPrimary = append(out.ViaPrimary, m.PodIP)
		}
		out.ByPod[m.PodIP] = m.PublicIP
		out.ByEIP[m.PublicIP] = m.PodIP
	}
	return out, nil
}

type Result struct {
	UpdatedAt int64
	Err       error
}

type Manager struct {
	backend    Backend
	notify     func(Result)
	wake       chan struct{}
	mu         lock.Mutex
	generation uint64
	state      []Mapping
	result     Result
}

func New(backend Backend, notify func(Result)) *Manager {
	return &Manager{backend: backend, notify: notify, wake: make(chan struct{}, 1)}
}

// UpdateDesiredState never waits for the datapath. The caller transfers
// ownership of the snapshot, sorted by Pod IP. An initial empty update
// also reconciles leftovers from a previous process.
func (m *Manager) UpdateDesiredState(state []Mapping) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.generation != 0 && slices.Equal(m.state, state) {
		return
	}
	m.state = state
	m.generation++
	m.result = Result{}
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Result is pending (UpdatedAt zero) until the current snapshot is applied.
func (m *Manager) Result() Result {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.result
}

func (m *Manager) Run(ctx context.Context) {
	var next <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-next:
		}
		m.mu.Lock()
		generation, state := m.generation, m.state
		m.mu.Unlock()
		rules, err := compile(state)
		if err == nil {
			op, cancel := context.WithTimeout(ctx, 10*time.Second)
			err = m.backend.Apply(op, rules)
			cancel()
		}
		if ctx.Err() != nil {
			return
		}
		result := Result{UpdatedAt: time.Now().Unix(), Err: err}
		m.mu.Lock()
		if generation != m.generation {
			m.mu.Unlock()
			continue
		}
		m.result = result
		m.mu.Unlock()
		m.notify(result)
		switch {
		case err != nil:
			next = time.After(5 * time.Second)
		case len(state) > 0:
			next = time.After(30 * time.Second)
		default:
			next = nil
		}
	}
}
