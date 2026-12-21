// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"github.com/cilium/cilium/pkg/ipam"
	"github.com/cilium/cilium/pkg/ipam/allocator"
	ipamMetrics "github.com/cilium/cilium/pkg/ipam/metrics"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/time"
)

var subsysLogAttr = []any{logfields.LogSubsys, "ipam-allocator-multicloud"}

// AllocatorMultiCloud implements the IPAM allocator for IPAMMultiCloud mode.
// It maintains one CloudAPI client per (cloudProvider, region) pair,
// created lazily as CiliumNodes appear.
type AllocatorMultiCloud struct {
	ParallelAllocWorkers int64

	rootLogger *slog.Logger
	logger     *slog.Logger

	mu      sync.RWMutex
	clients map[ClientKey]CloudAPI
}

// Init initialises logging and the client map. Cloud clients are created lazily
// in getOrCreateClient when the first CiliumNode for a given key appears.
func (a *AllocatorMultiCloud) Init(ctx context.Context, logger *slog.Logger) error {
	a.rootLogger = logger
	a.logger = logger.With(subsysLogAttr...)
	a.clients = make(map[ClientKey]CloudAPI)
	return nil
}

// Start creates the shared InstancesManager and NodeManager.
func (a *AllocatorMultiCloud) Start(ctx context.Context, getterUpdater ipam.CiliumNodeGetterUpdater, metrics *ipamMetrics.Metrics) (allocator.NodeEventHandler, error) {
	a.logger.Info("Starting MultiCloud ENI allocator")

	instancesManager := newInstancesManager(a.rootLogger, a)
	nodeManager, err := ipam.NewNodeManager(
		a.logger,
		instancesManager,
		&nodeUpdater{CiliumNodeGetterUpdater: getterUpdater, instances: instancesManager},
		metrics,
		a.ParallelAllocWorkers,
		true,
		0,
		false,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to initialise MultiCloud node manager: %w", err)
	}

	if err := nodeManager.Start(ctx); err != nil {
		return nil, err
	}
	return &nodeHandler{
		NodeManager: nodeManager,
		instances:   instancesManager,
		initial:     make(map[string]*v2.CiliumNode),
	}, nil
}

// The node watcher delivers events serially. Buffer its initial list until
// resource.Sync so the first pool calculation can use one snapshot per region.
type nodeHandler struct {
	*ipam.NodeManager
	instances *InstancesManager
	initial   map[string]*v2.CiliumNode
}

func (h *nodeHandler) Upsert(obj *v2.CiliumNode) {
	key, valid := clientKeyFor(obj)
	if h.initial != nil {
		if valid {
			h.initial[obj.Name] = obj
		} else {
			delete(h.initial, obj.Name)
		}
		return
	}
	if node := h.Get(obj.Name); node != nil {
		// Instance-sync triggers capture the original instance ID.
		ops := node.Ops().(*Node)
		if ops.instanceID == obj.InstanceID() && ops.clientKey == key {
			h.NodeManager.Upsert(obj)
			return
		}
		h.NodeManager.Delete(node.ResourceCopy())
	}
	if !valid {
		// A later agent update supplies the instance ID and cloud metadata.
		return
	}
	h.instances.ensureRegion(key)
	h.NodeManager.Upsert(obj)
}

func (h *nodeHandler) Delete(obj *v2.CiliumNode) {
	if h.initial != nil {
		delete(h.initial, obj.Name)
		return
	}
	h.NodeManager.Delete(obj)
}

func (h *nodeHandler) Resync(ctx context.Context, _ time.Time) {
	if h.initial == nil {
		return
	}
	initial := h.initial
	h.initial = nil
	h.instances.syncInitial(ctx, initial)
	for _, obj := range initial {
		if ctx.Err() != nil {
			return
		}
		h.NodeManager.Upsert(obj)
	}
}

// NodeManager also schedules Kubernetes updates after a failed calculation.
// An empty local pool must never replace the last published pool in that case.
type nodeUpdater struct {
	ipam.CiliumNodeGetterUpdater
	instances *InstancesManager
}

func (u *nodeUpdater) Update(old, obj *v2.CiliumNode) (*v2.CiliumNode, error) {
	if _, err := u.instances.snapshot(old); err != nil {
		return nil, nil
	}
	return u.CiliumNodeGetterUpdater.Update(old, obj)
}

func (u *nodeUpdater) UpdateStatus(old, obj *v2.CiliumNode) (*v2.CiliumNode, error) {
	if _, err := u.instances.snapshot(old); err != nil {
		return nil, nil
	}
	return u.CiliumNodeGetterUpdater.UpdateStatus(old, obj)
}

// getOrCreateClient returns an existing client for the key, or creates one.
// Safe for concurrent use.
func (a *AllocatorMultiCloud) getOrCreateClient(ctx context.Context, key ClientKey) (CloudAPI, error) {
	a.mu.RLock()
	c, ok := a.clients[key]
	a.mu.RUnlock()
	if ok {
		return c, nil
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if c, ok = a.clients[key]; ok {
		return c, nil
	}

	c, err := newCloudClient(ctx, key)
	if err != nil {
		return nil, err
	}
	a.clients[key] = c
	a.logger.Info("Created cloud API client",
		"cloudProvider", key.CloudProvider,
		"region", key.Region,
	)
	return c, nil
}
