package types

// DefaultPreAllocate is the number of free IPv4 addresses to keep per node.
const DefaultPreAllocate = 6

// DefaultMaxInterfaces and DefaultMaxIPv4PerInterface include the primary
// interface and the primary address on each interface, respectively.
const (
	DefaultMaxInterfaces       = 5
	DefaultMaxIPv4PerInterface = 7
)

// MultiCloudSpec is the multicloud IPAM specific configuration of a node,
// populated by the cilium-agent at startup via cloud metadata detection.
type Spec struct {
	// CloudProvider is the detected cloud provider (tencentcloud, aws, alibabacloud).
	//
	// +kubebuilder:validation:Optional
	CloudProvider string `json:"cloud-provider,omitempty"`

	// InstanceType is the cloud provider's instance type, if reported.
	//
	// +kubebuilder:validation:Optional
	InstanceType string `json:"instance-type,omitempty"`

	// MaxInterfaces includes the primary network interface.
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=2147483647
	MaxInterfaces int `json:"max-interfaces,omitempty"`

	// MaxIPv4PerInterface includes the primary private IPv4 address.
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Minimum=2
	// +kubebuilder:validation:Maximum=2147483647
	MaxIPv4PerInterface int `json:"max-ipv4-per-interface,omitempty"`

	// Region is the cloud region where the node resides.
	//
	// +kubebuilder:validation:Optional
	Region string `json:"region,omitempty"`

	// VPCID is the VPC ID of the node's primary network interface.
	//
	// +kubebuilder:validation:Optional
	VPCID string `json:"vpc-id,omitempty"`

	// SubnetID is the subnet ID of the node's primary network interface (eth0).
	// For Alibaba Cloud this corresponds to the vswitch-id.
	//
	// +kubebuilder:validation:Optional
	SubnetID string `json:"subnet-id,omitempty"`
}
