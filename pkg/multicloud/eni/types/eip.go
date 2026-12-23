// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package types

import "maps"

// Status is scoped to a single node. A reservation blocks IP reuse until
// the operator observes the cloud address detached.
type Status struct {
	EIPs map[string]EIPBinding `json:"eips,omitempty"`
}

// EIPBinding is keyed by private IPv4. Owner is namespace/pod, OwnerTag is
// stable for a StatefulSet ordinal, and PodUID fences individual incarnations.
type EIPBinding struct {
	Cluster      string `json:"cluster"`
	Pool         string `json:"pool"`
	Owner        string `json:"owner"`
	PodUID       string `json:"pod-uid"`
	OwnerTag     string `json:"owner-tag"`
	ENIID        string `json:"eni-id"`
	EIPID        string `json:"eip-id"`
	PublicIP     string `json:"public-ip"`
	Phase        string `json:"phase"`
	NATUpdatedAt int64  `json:"nat-updated-at,omitempty"`
	NATPeers     string `json:"nat-peers,omitempty"`
	Acknowledged bool   `json:"acknowledged,omitempty"`
}

func (s *Status) DeepCopyInto(out *Status)     { out.EIPs = maps.Clone(s.EIPs) }
func (s *Status) DeepEqual(other *Status) bool { return other != nil && maps.Equal(s.EIPs, other.EIPs) }
