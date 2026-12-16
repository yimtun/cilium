// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package metadata

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

const openstackBase = "http://169.254.169.254/openstack"

type openstackProvider struct{}

func (o *openstackProvider) providerName() string { return CloudProviderOpenStack }

// openstackVersionRe matches a dated metadata version, e.g. "2016-06-30".
var openstackVersionRe = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}\b`)

// isOpenStackVersionList reports whether body is the metadata service's version
// index: dated versions plus "latest". Requiring both keeps a stray error page
// that happens to contain the word "latest" from being taken for OpenStack.
func isOpenStackVersionList(body string) bool {
	return strings.Contains(body, "latest") && openstackVersionRe.MatchString(body)
}

// detect probes the OpenStack-specific metadata path. The EC2-compatible paths
// must not be used here: OpenStack serves them too, and /2009-04-04/meta-data
// returns an EC2-style id ("i-00000005") rather than the instance UUID, so
// matching on those would both misidentify the cloud and yield the wrong ID.
//
// GET /openstack/ answers with the list of supported metadata versions.
func (o *openstackProvider) detect(ctx context.Context) bool {
	body, err := httpGet(ctx, openstackBase+"/", nil)
	if err != nil {
		return false
	}
	// e.g. "2012-08-10 2013-04-04 ... 2025-04-04 latest"
	return isOpenStackVersionList(body)
}

type openstackMetaData struct {
	UUID             string `json:"uuid"`
	Hostname         string `json:"hostname"`
	AvailabilityZone string `json:"availability_zone"`
	ProjectID        string `json:"project_id"`
}

type openstackNetworkData struct {
	Links []struct {
		ID                 string `json:"id"`
		VifID              string `json:"vif_id"`
		Type               string `json:"type"`
		MTU                int    `json:"mtu"`
		EthernetMACAddress string `json:"ethernet_mac_address"`
	} `json:"links"`
	Networks []struct {
		ID        string `json:"id"`
		Type      string `json:"type"`
		Link      string `json:"link"`
		NetworkID string `json:"network_id"`
	} `json:"networks"`
}

// getInstanceMetadata fills what the OpenStack metadata service can answer.
//
// Two of the four fields are weaker than on other clouds:
//
//   - Region carries the availability zone. OpenStack's metadata exposes no
//     region at all, and an AZ is a smaller unit, so a deployment spanning AZs
//     within one region will build one API client per AZ instead of per region.
//     Harmless, just more clients than strictly needed.
//   - SubnetID is left empty: the metadata service only reports network_id, and
//     the local network stack knows the CIDR but not the subnet UUID. The
//     allocator resolves it from Neutron when it needs it, and deliberately does
//     not write it back to the CRD - Spec.MultiCloud is written by the agent
//     alone, and a second writer would be clobbered on agent restart.
func (o *openstackProvider) getInstanceMetadata(ctx context.Context) (InstanceMetadata, error) {
	raw, err := httpGet(ctx, openstackBase+"/latest/meta_data.json", nil)
	if err != nil {
		return InstanceMetadata{}, fmt.Errorf("meta_data.json: %w", err)
	}
	var meta openstackMetaData
	if err := json.Unmarshal([]byte(raw), &meta); err != nil {
		return InstanceMetadata{}, fmt.Errorf("parse meta_data.json: %w", err)
	}
	if meta.UUID == "" {
		return InstanceMetadata{}, fmt.Errorf("meta_data.json: uuid is empty")
	}

	raw, err = httpGet(ctx, openstackBase+"/latest/network_data.json", nil)
	if err != nil {
		return InstanceMetadata{}, fmt.Errorf("network_data.json: %w", err)
	}
	var netData openstackNetworkData
	if err := json.Unmarshal([]byte(raw), &netData); err != nil {
		return InstanceMetadata{}, fmt.Errorf("parse network_data.json: %w", err)
	}
	if len(netData.Networks) == 0 {
		return InstanceMetadata{}, fmt.Errorf("network_data.json: no networks")
	}

	// VPCID is the Neutron network_id: always present, immutable for the life of
	// the port, and exactly what POST /v2.0/ports expects, so it is passed
	// straight through to the API without translation. A router id would be
	// closer to a VPC semantically but can be absent (provider networks),
	// ambiguous (several routers per network) or detached at any time.
	return InstanceMetadata{
		InstanceID: meta.UUID,
		Region:     meta.AvailabilityZone,
		VPCID:      netData.Networks[0].NetworkID,
		SubnetID:   "",
	}, nil
}
