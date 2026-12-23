// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package eipnat

import (
	"context"
	"encoding/binary"
	"fmt"
	"maps"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/pkg/u8proto"
)

// The datapath loader pins this shared map from bpf/lib/mc_eip.h.
// Never create a private substitute when no datapath has been loaded.
const MapName = "cilium_mc_eip4"
const maxEntries = 65536

type BPF struct{ Path string }

type mapKey struct {
	Generation    uint32
	Address, Peer [4]byte
	Kind          uint32
}
type mapValue struct {
	Address  [4]byte
	Port     [2]byte
	Protocol u8proto.U8proto
	Pad      uint8
}

func entries(r Rules, gen uint32) (map[mapKey]mapValue, error) {
	out := map[mapKey]mapValue{}
	for pod, public := range r.ByPod {
		policy := r.Policy[pod]
		if policy.Protocol != u8proto.TCP {
			return nil, fmt.Errorf("unsupported EIP protocol %d", policy.Protocol)
		}
		out[mapKey{Generation: gen, Address: pod.As4(), Kind: 1}] = mapValue{Address: public.As4()}
		out[mapKey{Generation: gen, Address: public.As4(), Kind: 2}] = mapValue{Address: pod.As4()}
		value := mapValue{Protocol: policy.Protocol}
		binary.BigEndian.PutUint16(value.Port[:], policy.Port)
		for _, peer := range policy.Peers {
			out[mapKey{Generation: gen, Address: public.As4(), Peer: peer.As4(), Kind: 3}] = value
		}
	}
	if len(out) > (maxEntries-1)/2 {
		return nil, fmt.Errorf("EIP NAT snapshot too large: %d", len(out))
	}
	return out, nil
}

func (b BPF) Apply(ctx context.Context, r Rules) error {
	m, err := ebpf.LoadPinnedMap(b.Path, nil)
	if err != nil {
		return fmt.Errorf("load EIP NAT map: %w", err)
	}
	defer m.Close()
	if m.Type() != ebpf.Hash || m.KeySize() != 16 || m.ValueSize() != 8 || m.MaxEntries() != maxEntries {
		return fmt.Errorf("incompatible EIP NAT map %s", b.Path)
	}
	return publish(ctx, m, r)
}

// Stage a complete generation before publishing it in a single BPF update.
// A restart or a failed write leaves the last complete generation selected.
func publish(ctx context.Context, m *ebpf.Map, r Rules) error {
	var control mapValue
	var key mapKey
	var value mapValue
	existing := map[mapKey]mapValue{}
	iter := m.Iterate()
	for iter.Next(&key, &value) {
		if key == (mapKey{}) {
			control = value
		} else {
			existing[key] = value
		}
	}
	if err := iter.Err(); err != nil {
		return err
	}
	current := binary.NativeEndian.Uint32(control.Address[:])
	for k := range existing {
		if k.Generation != current {
			if err := m.Delete(k); err != nil {
				return err
			}
			delete(existing, k)
		}
	}
	desired, err := entries(r, current)
	if err != nil {
		return err
	}
	if maps.Equal(existing, desired) {
		return nil
	}
	generation := current + 1
	if generation == 0 {
		generation = 1
	}
	for k, v := range desired {
		if err = ctx.Err(); err != nil {
			return err
		}
		k.Generation = generation
		if err = m.Put(k, v); err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	binary.NativeEndian.PutUint32(control.Address[:], generation)
	if err = m.Put(mapKey{}, control); err != nil {
		return err
	}
	for k := range existing {
		if err = m.Delete(k); err != nil {
			return err
		}
	}
	return nil
}
