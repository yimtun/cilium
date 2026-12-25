// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package multicloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	ipamTypes "github.com/cilium/cilium/pkg/ipam/types"
)

// OpenStack secondary-IP mode.
//
// The allocator uses the existing Neutron port's fixed_ips for Pod addresses.
// On ML2/OVN, these populate the logical switch port's address list so OVN can
// answer ARP for the Pod addresses.
//
// The port's cilium-node-ip tag identifies the node address. Neutron does not
// provide a primary flag or guarantee the order of fixed_ips. Record the node
// address before allocating any Pod IPs, and keep the guest's node address
// fixed so a subsequent DHCP negotiation cannot choose a Pod IP.

const (
	openstackTokenSkew    = 5 * time.Minute
	openstackHTTPTimeout  = 30 * time.Second
	openstackWriteRetries = 5
	// Bound on pages followed by listPorts, so a server that keeps handing back a
	// "next" link cannot spin the resync loop forever.
	openstackMaxPages = 100
)

type openstackClient struct {
	httpCli *http.Client

	authURL           string
	username          string
	password          string
	userDomainID      string
	userDomainName    string
	projectName       string
	projectID         string
	projectDomainID   string
	projectDomainName string
	region            string

	// tokenMu guards the cached token and the endpoints discovered alongside it.
	tokenMu        sync.Mutex
	token          string
	tokenExp       time.Time
	neutronURL     string
	scopedProject  string
	endpointRegion string

	// portMu serialises read-modify-write cycles on fixed_ips. PUT replaces the
	// list wholesale, so two concurrent allocations against the same port would
	// drop one side's addresses. If-Match on revision_number catches that too,
	// but only after a wasted round trip.
	portMu sync.Mutex
}

// newOpenStackClient reads the standard OS_* environment variables, the same
// ones an openrc file exports.
func newOpenStackClient(key ClientKey) (CloudAPI, error) {
	authURL := strings.TrimRight(os.Getenv("OS_AUTH_URL"), "/")
	username := os.Getenv("OS_USERNAME")
	password := os.Getenv("OS_PASSWORD")
	if authURL == "" || username == "" || password == "" {
		return nil, fmt.Errorf("openstack: OS_AUTH_URL, OS_USERNAME and OS_PASSWORD must be set")
	}
	// OS_AUTH_URL is written both ways in the wild: DevStack exports
	// "http://host/identity" while many openrc files carry the version segment.
	// Without /v3 the token request lands on 404.
	if !strings.HasSuffix(authURL, "/v3") {
		authURL += "/v3"
	}

	projectName := os.Getenv("OS_PROJECT_NAME")
	projectID := os.Getenv("OS_PROJECT_ID")
	if projectName == "" && projectID == "" {
		return nil, fmt.Errorf("openstack: either OS_PROJECT_NAME or OS_PROJECT_ID must be set")
	}

	// Domains may be given by id or by name; DevStack exports OS_USER_DOMAIN_ID,
	// other deployments export OS_USER_DOMAIN_NAME. Prefer the id when present,
	// it is unambiguous.

	// key.Region carries the availability zone reported by the metadata service,
	// which OpenStack does not guarantee to match a catalog region. It is used
	// only to prefer a matching endpoint, never to require one.
	region := os.Getenv("OS_REGION_NAME")
	if region == "" {
		region = key.Region
	}

	return &openstackClient{
		httpCli:           &http.Client{Timeout: openstackHTTPTimeout},
		authURL:           authURL,
		username:          username,
		password:          password,
		userDomainID:      os.Getenv("OS_USER_DOMAIN_ID"),
		userDomainName:    os.Getenv("OS_USER_DOMAIN_NAME"),
		projectName:       projectName,
		projectID:         projectID,
		projectDomainID:   os.Getenv("OS_PROJECT_DOMAIN_ID"),
		projectDomainName: os.Getenv("OS_PROJECT_DOMAIN_NAME"),
		region:            region,
	}, nil
}

// ── Keystone v3 ──────────────────────────────────────────────────────────────

type openstackCatalogEntry struct {
	Type      string `json:"type"`
	Endpoints []struct {
		URL       string `json:"url"`
		Interface string `json:"interface"`
		Region    string `json:"region"`
	} `json:"endpoints"`
}

type openstackTokenResponse struct {
	Token struct {
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
		ExpiresAt string                  `json:"expires_at"`
		Catalog   []openstackCatalogEntry `json:"catalog"`
	} `json:"token"`
}

// authenticate fetches a scoped token and resolves the Neutron endpoint from
// the returned catalog. Callers must hold tokenMu.
func (c *openstackClient) authenticate(ctx context.Context) error {
	user := map[string]any{
		"name":     c.username,
		"password": c.password,
		"domain":   domainRef(c.userDomainID, c.userDomainName),
	}
	project := map[string]any{}
	if c.projectID != "" {
		// A project id is globally unique, so it needs no domain to scope it.
		project["id"] = c.projectID
	} else {
		project["name"] = c.projectName
		project["domain"] = domainRef(c.projectDomainID, c.projectDomainName)
	}

	body, err := json.Marshal(map[string]any{
		"auth": map[string]any{
			"identity": map[string]any{
				"methods":  []string{"password"},
				"password": map[string]any{"user": user},
			},
			"scope": map[string]any{"project": project},
		},
	})
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.authURL+"/auth/tokens", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("openstack: authenticate: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("openstack: authenticate: status %d", resp.StatusCode)
	}
	token := resp.Header.Get("X-Subject-Token")
	if token == "" {
		return fmt.Errorf("openstack: authenticate: no X-Subject-Token header")
	}

	var tr openstackTokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return fmt.Errorf("openstack: decode token response: %w", err)
	}

	neutronURL, endpointRegion := c.pickEndpoint(tr.Token.Catalog, "network")
	if neutronURL == "" {
		return fmt.Errorf("openstack: no network endpoint in service catalog")
	}

	exp, err := time.Parse(time.RFC3339, tr.Token.ExpiresAt)
	if err != nil {
		// A token with an unreadable expiry is still usable; just re-authenticate
		// often rather than trusting a value we could not parse.
		exp = time.Now().Add(openstackTokenSkew * 2)
	}

	c.scopedProject = tr.Token.Project.ID
	c.endpointRegion = endpointRegion
	c.token = token
	c.tokenExp = exp
	c.neutronURL = strings.TrimRight(neutronURL, "/")
	return nil
}

// domainRef renders a Keystone domain reference, preferring the id.
// "Default" is the name of the domain whose id is "default" - the one every
// stock deployment ships with.
func domainRef(id, name string) map[string]string {
	if id != "" {
		return map[string]string{"id": id}
	}
	if name == "" {
		name = "Default"
	}
	return map[string]string{"name": name}
}

// pickEndpoint prefers the public endpoint in the configured region, then any
// public endpoint of that service. The region is best-effort because it may
// hold an availability zone rather than a real catalog region.
func (c *openstackClient) pickEndpoint(catalog []openstackCatalogEntry, svcType string) (string, string) {
	var fallback, fallbackRegion string
	for _, entry := range catalog {
		if entry.Type != svcType {
			continue
		}
		for _, ep := range entry.Endpoints {
			if ep.Interface != "public" {
				continue
			}
			if c.region != "" && ep.Region == c.region {
				return ep.URL, ep.Region
			}
			if fallback == "" {
				fallback, fallbackRegion = ep.URL, ep.Region
			}
		}
	}
	return fallback, fallbackRegion
}

// auth returns a valid token and the Neutron endpoint, refreshing if needed.
func (c *openstackClient) auth(ctx context.Context) (token, neutronURL string, err error) {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()

	if c.token == "" || time.Now().Add(openstackTokenSkew).After(c.tokenExp) {
		if err := c.authenticate(ctx); err != nil {
			return "", "", err
		}
	}
	return c.token, c.neutronURL, nil
}

// do issues an authenticated request. A 401 triggers one re-authentication and
// retry, covering a token revoked before its stated expiry.
func (c *openstackClient) do(ctx context.Context, method, url string, body []byte, extraHeaders map[string]string, out any) error {
	for attempt := 0; attempt < 2; attempt++ {
		token, _, err := c.auth(ctx)
		if err != nil {
			return err
		}

		var reader *bytes.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		} else {
			reader = bytes.NewReader(nil)
		}
		req, err := http.NewRequestWithContext(ctx, method, url, reader)
		if err != nil {
			return err
		}
		req.Header.Set("X-Auth-Token", token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}

		resp, err := c.httpCli.Do(req)
		if err != nil {
			return fmt.Errorf("openstack: %s %s: %w", method, url, err)
		}

		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			resp.Body.Close()
			c.tokenMu.Lock()
			c.token = ""
			c.tokenMu.Unlock()
			continue
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			msg := readErrorBody(resp)
			resp.Body.Close()
			return &openstackAPIError{Method: method, URL: url, Status: resp.StatusCode, Body: msg}
		}

		if out != nil {
			err = json.NewDecoder(resp.Body).Decode(out)
		}
		resp.Body.Close()
		if err != nil {
			return fmt.Errorf("openstack: decode %s %s: %w", method, url, err)
		}
		return nil
	}
	return fmt.Errorf("openstack: %s %s: still unauthorized after re-authentication", method, url)
}

type openstackAPIError struct {
	Method string
	URL    string
	Status int
	Body   string
}

func (e *openstackAPIError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("openstack: %s %s: status %d", e.Method, e.URL, e.Status)
	}
	return fmt.Sprintf("openstack: %s %s: status %d: %s", e.Method, e.URL, e.Status, e.Body)
}

func readErrorBody(resp *http.Response) string {
	var buf bytes.Buffer
	// Cap the copy: an error body is a short JSON document, and an HTML error
	// page from a misconfigured proxy should not reach the logs whole.
	if _, err := buf.ReadFrom(io.LimitReader(resp.Body, 4096)); err != nil {
		return ""
	}
	return strings.TrimSpace(buf.String())
}

// ── Neutron types ────────────────────────────────────────────────────────────

const (
	// computeOwnerPrefix covers compute:nova and compute:<availability-zone>.
	computeOwnerPrefix = "compute:"
	// nodeIPTag marks, on the node's port, which of its fixed_ips the node holds
	// itself. Recording the node address rather than the pod addresses means a
	// newly added fixed_ip is a pod address by construction - there is no window
	// where an address exists but has not been labelled yet.
	nodeIPTag = "cilium-node-ip:"
)

type openstackFixedIP struct {
	SubnetID  string `json:"subnet_id,omitempty"`
	IPAddress string `json:"ip_address,omitempty"`
}

type openstackPort struct {
	ProjectID      string             `json:"project_id"`
	ID             string             `json:"id"`
	Name           string             `json:"name"`
	NetworkID      string             `json:"network_id"`
	MACAddress     string             `json:"mac_address"`
	DeviceID       string             `json:"device_id"`
	DeviceOwner    string             `json:"device_owner"`
	Status         string             `json:"status"`
	FixedIPs       []openstackFixedIP `json:"fixed_ips"`
	SecurityGroups []string           `json:"security_groups"`
	Tags           []string           `json:"tags"`
	RevisionNumber int                `json:"revision_number"`
}

type openstackPortsResponse struct {
	Ports []openstackPort `json:"ports"`
	// Present only when Neutron has pagination enabled; absent responses simply
	// carry the whole list.
	Links []struct {
		Href string `json:"href"`
		Rel  string `json:"rel"`
	} `json:"ports_links"`
}

type openstackPortResponse struct {
	Port openstackPort `json:"port"`
}

// isComputePort reports whether a port is attached to an instance, as opposed to
// belonging to a router or a DHCP agent.
func isComputePort(p *openstackPort) bool {
	return p.DeviceID != "" && strings.HasPrefix(p.DeviceOwner, computeOwnerPrefix)
}

// nodeIPOf returns the address the node holds itself, or "" if the port has not
// been labelled yet.
func nodeIPOf(p *openstackPort) string {
	for _, t := range p.Tags {
		if after, ok := strings.CutPrefix(t, nodeIPTag); ok {
			return after
		}
	}
	return ""
}

func (p *openstackPort) firstSubnet() string {
	for _, fip := range p.FixedIPs {
		if fip.SubnetID != "" {
			return fip.SubnetID
		}
	}
	return ""
}

// buildENI turns a node port into an ENI. The tagged address is the node's own;
// every other fixed_ip is allocatable to pods.
//
// An unlabelled port yields no allocatable address at all: without the tag there
// is no way to tell the node's address apart, and handing it to a pod is far
// worse than allocating nothing. The first AssignPrivateIpAddresses labels the
// port, after which resync sees the addresses normally.
func buildENI(p *openstackPort) *ENI {
	nodeIP := nodeIPOf(p)
	eni := &ENI{
		NetworkInterfaceID: p.ID,
		SecurityGroups:     append([]string(nil), p.SecurityGroups...),
	}
	for _, fip := range p.FixedIPs {
		if fip.IPAddress == "" {
			continue
		}
		eni.PrivateIPAddresses = append(eni.PrivateIPAddresses, PrivateIP{
			PrivateIpAddress: fip.IPAddress,
			Primary:          nodeIP == "" || fip.IPAddress == nodeIP,
		})
	}
	return eni
}

// ── Neutron calls ────────────────────────────────────────────────────────────

// listPorts follows Neutron's pagination links. Deployments that set
// pagination_max_limit would otherwise silently return only the first page,
// leaving every instance past it invisible to the allocator.
func (c *openstackClient) listPorts(ctx context.Context, query string) ([]openstackPort, error) {
	_, neutronURL, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	url := neutronURL + "/v2.0/ports"
	if query != "" {
		url += "?" + query
	}

	var all []openstackPort
	for range openstackMaxPages {
		var resp openstackPortsResponse
		if err := c.do(ctx, http.MethodGet, url, nil, nil, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Ports...)

		url = ""
		for _, link := range resp.Links {
			if link.Rel == "next" && link.Href != "" {
				url = link.Href
				break
			}
		}
		if url == "" {
			return all, nil
		}
	}
	return nil, fmt.Errorf("openstack: list ports: more than %d pages", openstackMaxPages)
}

func (c *openstackClient) getPort(ctx context.Context, portID string) (*openstackPort, error) {
	_, neutronURL, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	var resp openstackPortResponse
	if err := c.do(ctx, http.MethodGet, neutronURL+"/v2.0/ports/"+portID, nil, nil, &resp); err != nil {
		return nil, err
	}
	return &resp.Port, nil
}

// addTag adds one tag. Neutron treats this as idempotent, and it touches only
// that tag rather than replacing the whole list, so it cannot race with anything
// else writing tags on the same port.
func (c *openstackClient) addTag(ctx context.Context, portID, tag string) error {
	_, neutronURL, err := c.auth(ctx)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPut,
		neutronURL+"/v2.0/ports/"+portID+"/tags/"+url.PathEscape(tag), nil, nil, nil)
}

// putFixedIPs writes the complete fixed_ips list back. revision guards against a
// concurrent modification: Neutron rejects the write with 412 if the port moved
// on. Deployments where If-Match is unsupported ignore the header, which is why
// portMu is the primary defence and this is the second one.
func (c *openstackClient) putFixedIPs(ctx context.Context, portID string, fixedIPs []openstackFixedIP, revision int) (*openstackPort, error) {
	_, neutronURL, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	if fixedIPs == nil {
		fixedIPs = []openstackFixedIP{}
	}
	body, err := json.Marshal(map[string]any{
		"port": map[string]any{"fixed_ips": fixedIPs},
	})
	if err != nil {
		return nil, err
	}
	headers := map[string]string{}
	if revision > 0 {
		headers["If-Match"] = fmt.Sprintf("revision_number=%d", revision)
	}

	var resp openstackPortResponse
	if err := c.do(ctx, http.MethodPut, neutronURL+"/v2.0/ports/"+portID, body, headers, &resp); err != nil {
		return nil, err
	}
	return &resp.Port, nil
}

func isPreconditionFailed(err error) bool {
	var apiErr *openstackAPIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.Status == http.StatusPreconditionFailed
}

// ── CloudAPI ─────────────────────────────────────────────────────────────────

func (c *openstackClient) GetInstances(ctx context.Context) (*ipamTypes.InstanceMap, error) {
	ports, err := c.listPorts(ctx, "")
	if err != nil {
		return nil, err
	}
	instances := ipamTypes.NewInstanceMap()
	for i := range ports {
		p := &ports[i]
		if !isComputePort(p) {
			continue
		}
		instances.Update(p.DeviceID, ipamTypes.InterfaceRevision{Resource: buildENI(p)})
	}
	return instances, nil
}

func (c *openstackClient) GetInstance(ctx context.Context, instanceID string) (*ipamTypes.Instance, error) {
	ports, err := c.listPorts(ctx, "device_id="+instanceID)
	if err != nil {
		return nil, err
	}
	instance := &ipamTypes.Instance{Interfaces: map[string]ipamTypes.InterfaceRevision{}}
	for i := range ports {
		p := &ports[i]
		if !isComputePort(p) {
			continue
		}
		instance.Interfaces[p.ID] = ipamTypes.InterfaceRevision{Resource: buildENI(p)}
	}
	return instance, nil
}

func (c *openstackClient) GetSecurityGroups(ctx context.Context, instanceID, primaryIP string) ([]string, error) {
	ports, err := c.listPorts(ctx, "device_id="+instanceID)
	if err != nil {
		return nil, err
	}
	for i := range ports {
		p := &ports[i]
		if !isComputePort(p) {
			continue
		}
		for _, fip := range p.FixedIPs {
			if fip.IPAddress == primaryIP {
				return append([]string(nil), p.SecurityGroups...), nil
			}
		}
	}
	return nil, fmt.Errorf("openstack: no port with IP %s found on instance %s", primaryIP, instanceID)
}

// CreateNetworkInterface is not supported. Capacity comes from adding fixed_ips
// to the interfaces the node already has; attaching a second vNIC would give the
// guest an address-less interface and buy nothing.
func (c *openstackClient) CreateNetworkInterface(_ context.Context, _ int, _, _ string, _ []string) (string, *ENI, error) {
	return "", nil, fmt.Errorf("openstack: attaching additional vNICs is not supported; " +
		"pod addresses are allocated as fixed_ips on the node's existing interface")
}

func (c *openstackClient) WaitENIAvailable(_ context.Context, _ string) error          { return nil }
func (c *openstackClient) AttachNetworkInterface(_ context.Context, _, _ string) error { return nil }
func (c *openstackClient) WaitENIAttached(_ context.Context, _ string) error           { return nil }

// ensureNodeIPTag labels the port with the address the node holds itself, if it
// is not labelled already.
//
// This can only be done while the port still carries a single fixed_ip, which is
// its state before any pod address is added. A port that already has several and
// no tag cannot be resolved from OpenStack at all - see the file header - so it
// is reported rather than guessed at.
func (c *openstackClient) ensureNodeIPTag(ctx context.Context, port *openstackPort) error {
	if nodeIPOf(port) != "" {
		return nil
	}
	if len(port.FixedIPs) != 1 || port.FixedIPs[0].IPAddress == "" {
		return fmt.Errorf("openstack: port %s carries %d addresses and no %s tag, "+
			"so the node's own address cannot be identified; tag it manually with "+
			"the address the node holds", port.ID, len(port.FixedIPs), nodeIPTag)
	}
	tag := nodeIPTag + port.FixedIPs[0].IPAddress
	if err := c.addTag(ctx, port.ID, tag); err != nil {
		return fmt.Errorf("openstack: tag port %s with %q: %w", port.ID, tag, err)
	}
	port.Tags = append(port.Tags, tag)
	return nil
}

// AssignPrivateIpAddresses appends count addresses to the port's fixed_ips.
//
// PUT replaces the list rather than appending to it, so this is a
// read-modify-write cycle. New entries carry only subnet_id, letting Neutron
// pick the addresses; the response says which ones it chose.
func (c *openstackClient) AssignPrivateIpAddresses(ctx context.Context, portID string, count int) ([]string, error) {
	if count <= 0 {
		return nil, nil
	}

	c.portMu.Lock()
	defer c.portMu.Unlock()

	for range openstackWriteRetries {
		port, err := c.getPort(ctx, portID)
		if err != nil {
			return nil, err
		}
		if err := c.ensureNodeIPTag(ctx, port); err != nil {
			return nil, err
		}
		subnetID := port.firstSubnet()
		if subnetID == "" {
			return nil, fmt.Errorf("openstack: port %s has no fixed_ip carrying a subnet_id", portID)
		}

		before := make(map[string]bool, len(port.FixedIPs))
		desired := make([]openstackFixedIP, 0, len(port.FixedIPs)+count)
		for _, fip := range port.FixedIPs {
			before[fip.IPAddress] = true
			// Send existing addresses explicitly so Neutron keeps them bound.
			desired = append(desired, openstackFixedIP{SubnetID: fip.SubnetID, IPAddress: fip.IPAddress})
		}
		for range count {
			desired = append(desired, openstackFixedIP{SubnetID: subnetID})
		}

		// Tagging happens before the write, so there is no window in which an
		// address exists without the port being labelled.
		updated, err := c.putFixedIPs(ctx, portID, desired, port.RevisionNumber)
		if err != nil {
			if isPreconditionFailed(err) {
				continue // someone else moved the port; re-read and retry
			}
			return nil, err
		}

		var assigned []string
		for _, fip := range updated.FixedIPs {
			if fip.IPAddress != "" && !before[fip.IPAddress] {
				assigned = append(assigned, fip.IPAddress)
			}
		}
		if len(assigned) != count {
			return nil, fmt.Errorf("openstack: port %s: asked for %d addresses, got %d (%v)",
				portID, count, len(assigned), assigned)
		}
		return assigned, nil
	}
	return nil, fmt.Errorf("openstack: port %s: fixed_ips kept changing under us after %d attempts",
		portID, openstackWriteRetries)
}

// UnassignPrivateIpAddresses writes back the fixed_ips minus the given
// addresses. The node's own address is pinned even if the caller asks for it:
// dropping it would strip the node of the address it is reachable on.
func (c *openstackClient) UnassignPrivateIpAddresses(ctx context.Context, portID string, ips []string) error {
	if len(ips) == 0 {
		return nil
	}

	c.portMu.Lock()
	defer c.portMu.Unlock()

	remove := make(map[string]bool, len(ips))
	for _, ip := range ips {
		remove[ip] = true
	}

	for range openstackWriteRetries {
		port, err := c.getPort(ctx, portID)
		if err != nil {
			return err
		}
		nodeIP := nodeIPOf(port)

		kept := make([]openstackFixedIP, 0, len(port.FixedIPs))
		for _, fip := range port.FixedIPs {
			if remove[fip.IPAddress] && fip.IPAddress != nodeIP {
				continue
			}
			kept = append(kept, openstackFixedIP{SubnetID: fip.SubnetID, IPAddress: fip.IPAddress})
		}
		if len(kept) == len(port.FixedIPs) {
			return nil // nothing to do
		}
		if len(kept) == 0 {
			return fmt.Errorf("openstack: port %s: refusing to remove every fixed_ip", portID)
		}

		if _, err := c.putFixedIPs(ctx, portID, kept, port.RevisionNumber); err != nil {
			if isPreconditionFailed(err) {
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("openstack: port %s: fixed_ips kept changing under us after %d attempts",
		portID, openstackWriteRetries)
}
