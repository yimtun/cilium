// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package nodediscovery

import (
	"testing"

	"github.com/stretchr/testify/require"

	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
)

func TestConfigureMultiCloudIPAM(t *testing.T) {
	obj := &v2.CiliumNode{}
	cfg := defaultConfig
	cfg.MulticloudFirstInterfaceIndex = 0
	cfg.IPAMPreAllocate = 2
	require.NoError(t, cfg.configureMultiCloudIPAM(obj))
	require.Equal(t, 2, obj.Spec.IPAM.PreAllocate)
	require.NotNil(t, obj.Spec.ENI.FirstInterfaceIndex)
	require.Zero(t, *obj.Spec.ENI.FirstInterfaceIndex)
	require.NoError(t, defaultConfig.configureMultiCloudIPAM(obj))
	require.Nil(t, obj.Spec.ENI.FirstInterfaceIndex)
	require.Equal(t, 6, obj.Spec.IPAM.PreAllocate)
	cfg.MulticloudFirstInterfaceIndex = -2
	require.Error(t, cfg.configureMultiCloudIPAM(obj))
	cfg.MulticloudFirstInterfaceIndex = 1
	cfg.IPAMPreAllocate = -1
	require.Error(t, cfg.configureMultiCloudIPAM(obj))
}

func TestMultiCloudNodeLimits(t *testing.T) {
	obj := &v2.CiliumNode{}
	obj.Spec.InstanceID = "vm-1"
	obj.Spec.MultiCloud.InstanceType = "large"
	cfg := defaultConfig
	cfg.MaxInterfaces = 4
	cfg.MaxIPv4PerInterface = 10
	require.NoError(t, cfg.configureMultiCloudIPAM(obj))
	require.Equal(t, 4, obj.Spec.MultiCloud.MaxInterfaces)
	require.Equal(t, 10, obj.Spec.MultiCloud.MaxIPv4PerInterface)
	require.Equal(t, "large", obj.Spec.MultiCloud.InstanceType)
	require.NoError(t, defaultConfig.configureMultiCloudIPAM(obj))
	require.Equal(t, 5, obj.Spec.MultiCloud.MaxInterfaces)
	require.Equal(t, 7, obj.Spec.MultiCloud.MaxIPv4PerInterface)
	cfg.MaxInterfaces = 0
	require.Error(t, cfg.configureMultiCloudIPAM(obj))
	cfg.MaxInterfaces = 1
	cfg.MaxIPv4PerInterface = 1
	require.Error(t, cfg.configureMultiCloudIPAM(obj))
}
