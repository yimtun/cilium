// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/cilium/cilium/pkg/ipam"
	ipamTypes "github.com/cilium/cilium/pkg/ipam/types"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/multicloud/metadata"
	"github.com/cilium/cilium/pkg/time"
)

// regionCache retains the last successful snapshot when a refresh fails.
// Only a successful regional refresh can enable mutations again.
type regionCache struct {
	instances *ipamTypes.InstanceMap
	ready     bool
}

// InstancesManager implements ipam.AllocationImplementation.
type InstancesManager struct {
	logger    *slog.Logger
	allocator *AllocatorMultiCloud

	resyncLock lock.RWMutex

	mutex       lock.RWMutex
	regions     map[ClientKey]regionCache
	nodeToKey   map[string]ClientKey
	initialSync time.Time
}

func newInstancesManager(logger *slog.Logger, alloc *AllocatorMultiCloud) *InstancesManager {
	return &InstancesManager{
		logger:    logger.With(subsysLogAttr...),
		allocator: alloc,
		regions:   make(map[ClientKey]regionCache),
		nodeToKey: make(map[string]ClientKey),
	}
}

func clientKeyFor(obj *v2.CiliumNode) (ClientKey, bool) {
	if obj.InstanceID() == "" {
		return ClientKey{}, false
	}
	spec := obj.Spec.MultiCloud
	key := ClientKey{CloudProvider: spec.CloudProvider, Region: spec.Region}
	// Azure IMDS can return mixed-case locations while EIP regions are lowercase.
	if key.CloudProvider == metadata.CloudProviderAzure {
		key.Region = strings.ToLower(key.Region)
	}
	// Nova metadata reports an availability zone, not the Keystone region.
	// Use the same catalog selection as newOpenStackClient without mutating the CRD.
	if key.CloudProvider == metadata.CloudProviderOpenStack {
		if region := os.Getenv("OS_REGION_NAME"); region != "" {
			key.Region = region
		}
	}
	return key, key.CloudProvider != "" && key.CloudProvider != metadata.CloudProviderUnknown &&
		(key.Region != "" || key.CloudProvider == metadata.CloudProviderOpenStack)
}

func (m *InstancesManager) CreateNode(obj *v2.CiliumNode, _ *ipam.Node) ipam.NodeOperations {
	key, valid := clientKeyFor(obj)
	if valid {
		m.mutex.Lock()
		m.nodeToKey[obj.InstanceID()] = key
		m.mutex.Unlock()
	}

	return &Node{
		k8sObj:     obj,
		manager:    m,
		instanceID: obj.InstanceID(),
		clientKey:  key,
	}
}

// GetPoolQuota returns available IPs per subnet pool (not used in ENI mode).
func (m *InstancesManager) GetPoolQuota() ipamTypes.PoolQuotaMap {
	return ipamTypes.PoolQuotaMap{}
}

func (m *InstancesManager) syncInitial(ctx context.Context, initial map[string]*v2.CiliumNode) {
	keys := make(map[ClientKey]struct{})
	for _, obj := range initial {
		key, _ := clientKeyFor(obj)
		keys[key] = struct{}{}
	}
	if len(keys) == 0 {
		return
	}
	m.syncRegions(ctx, keys)
	m.mutex.Lock()
	m.initialSync = time.Now()
	m.mutex.Unlock()
}

// Resync retries every active region, including failed client initializations.
// Readiness is regional: returning a cloud error here would stop all providers.
func (m *InstancesManager) Resync(ctx context.Context) (time.Time, error) {
	m.mutex.RLock()
	// The interval controller runs immediately on startup. If the watcher
	// just loaded the same regions, reuse its snapshot. A zero timestamp
	// keeps this no-op from acknowledging any later cloud mutations.
	if time.Since(m.initialSync) < time.Second {
		m.mutex.RUnlock()
		return time.Time{}, ctx.Err()
	}
	keys := make(map[ClientKey]struct{})
	for _, key := range m.nodeToKey {
		keys[key] = struct{}{}
	}
	m.mutex.RUnlock()

	start := time.Now()
	m.syncRegions(ctx, keys)
	return start, ctx.Err()
}

// ensureRegion handles a region first seen after the initial list. Leave a
// failed attempt for the periodic resync instead of retrying once per node.
func (m *InstancesManager) ensureRegion(key ClientKey) {
	m.mutex.RLock()
	_, known := m.regions[key]
	m.mutex.RUnlock()
	if !known {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		m.syncRegions(ctx, map[ClientKey]struct{}{key: {}})
	}
}

func (m *InstancesManager) syncRegions(ctx context.Context, keys map[ClientKey]struct{}) {
	m.resyncLock.Lock()
	defer m.resyncLock.Unlock()

	for key := range keys {
		if ctx.Err() != nil {
			return
		}
		client, err := m.allocator.getOrCreateClient(ctx, key)
		var instances *ipamTypes.InstanceMap
		if err == nil {
			instances, err = client.GetInstances(ctx)
			if err == nil && instances == nil {
				err = fmt.Errorf("cloud API returned a nil instance map")
			}
		}
		m.mutex.Lock()
		region := m.regions[key]
		region.ready = err == nil
		if region.ready {
			region.instances = instances
		}
		m.regions[key] = region
		m.mutex.Unlock()

		if err != nil {
			m.logger.Warn("Pausing IPAM until ENI synchronization succeeds",
				"cloudProvider", key.CloudProvider,
				"region", key.Region,
				logfields.Error, err,
			)
			continue
		}
		m.logger.Info("Synchronized ENI information",
			"cloudProvider", key.CloudProvider,
			"region", key.Region,
			logfields.NumInstances, instances.NumInstances(),
		)
	}
}

// snapshot distinguishes an empty ENI list from a region we could not read.
func (m *InstancesManager) snapshot(obj *v2.CiliumNode) (*ipamTypes.InstanceMap, error) {
	key, valid := clientKeyFor(obj)
	id := obj.InstanceID()
	m.mutex.RLock()
	region := m.regions[key]
	registered := m.nodeToKey[id] == key
	m.mutex.RUnlock()
	if !valid || !registered || !region.ready {
		return nil, fmt.Errorf("waiting for ENI synchronization for %s in %s/%s", id, key.CloudProvider, key.Region)
	}
	// Tencent Cloud and OpenStack also return the node's primary interface.
	// Other providers may omit a new instance until its first Pod ENI exists.
	if !region.instances.Exists(id) && (key.CloudProvider == metadata.CloudProviderTencent ||
		key.CloudProvider == metadata.CloudProviderOpenStack || len(obj.Spec.IPAM.Pool) != 0 ||
		len(obj.Status.IPAM.Used) != 0 || len(obj.Spec.IPAM.Pools.Allocated) != 0) {
		return nil, fmt.Errorf("instance %s missing from ENI list", id)
	}
	// A partial list containing only the primary ENI must not cause the
	// operator to replace a previously published secondary ENI.
	for _, ip := range obj.Spec.IPAM.Pool {
		if ip.Resource == "" {
			continue
		}
		if _, ok := region.instances.GetInterface(id, ip.Resource); !ok {
			return nil, fmt.Errorf("ENI %s for instance %s missing from ENI list", ip.Resource, id)
		}
	}
	return region.instances, nil
}

// InstanceSync re-fetches a single instance after a cloud mutation.
func (m *InstancesManager) InstanceSync(ctx context.Context, instanceID string) (time.Time, error) {
	m.resyncLock.RLock()
	defer m.resyncLock.RUnlock()

	m.mutex.RLock()
	key, ok := m.nodeToKey[instanceID]
	region := m.regions[key]
	m.mutex.RUnlock()

	// NodeManager may call this before CreateNode registers the instance.
	if !ok {
		return time.Time{}, nil
	}
	if !region.ready {
		return time.Time{}, fmt.Errorf("waiting for ENI synchronization in %s/%s", key.CloudProvider, key.Region)
	}

	client, err := m.allocator.getOrCreateClient(ctx, key)
	if err != nil {
		return time.Time{}, err
	}

	resyncStart := time.Now()
	instance, err := client.GetInstance(ctx, instanceID)
	if err != nil {
		return time.Time{}, err
	}

	if instance == nil {
		return time.Time{}, fmt.Errorf("cloud API returned no instance for %s", instanceID)
	}
	m.mutex.RLock()
	if m.nodeToKey[instanceID] == key {
		region.instances.UpdateInstance(instanceID, instance)
	}
	m.mutex.RUnlock()

	m.logger.Info("Synchronized ENI information for instance",
		logfields.InstanceID, instanceID,
	)
	return resyncStart, nil
}

func (m *InstancesManager) HasInstance(instanceID string) bool {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	region := m.regions[m.nodeToKey[instanceID]]
	return region.ready && region.instances.Exists(instanceID)
}

func (m *InstancesManager) DeleteInstance(instanceID string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if instances := m.regions[m.nodeToKey[instanceID]].instances; instances != nil {
		instances.Delete(instanceID)
	}
	delete(m.nodeToKey, instanceID)
}

func (m *InstancesManager) updateENI(instanceID string, eni *ENI) {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	if region := m.regions[m.nodeToKey[instanceID]]; region.ready {
		region.instances.Update(instanceID, ipamTypes.InterfaceRevision{Resource: eni})
	}
}
