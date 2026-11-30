// Package domain defines the core OS-agnostic models used across CertOps.
package domain

import "time"

// ValidityState describes the time-based validity of a certificate.
type ValidityState string

const (
	ValidityValid       ValidityState = "valid"
	ValidityExpiring    ValidityState = "expiring"
	ValidityExpired     ValidityState = "expired"
	ValidityNotYetValid ValidityState = "not_yet_valid"
)

// DeploymentState describes whether a certificate is referenced by an endpoint.
type DeploymentState string

const (
	DeploymentBound    DeploymentState = "bound"
	DeploymentUnbound  DeploymentState = "unbound"
	DeploymentDangling DeploymentState = "dangling_reference"
	DeploymentUnknown  DeploymentState = "unknown"
)

// KeyStatus describes private key availability for a certificate.
type KeyStatus string

const (
	KeyAccessible   KeyStatus = "accessible"
	KeyMissing      KeyStatus = "missing"
	KeyInaccessible KeyStatus = "inaccessible"
	KeyUnknown      KeyStatus = "unknown"
)

// Certificate represents a discovered X.509 certificate and its local metadata.
type Certificate struct {
	SHA256          string          `json:"sha256"`
	SHA1Thumbprint  string          `json:"sha1_thumbprint"`
	Subject         string          `json:"subject"`
	FriendlyName    string          `json:"friendly_name,omitempty"`
	Issuer          string          `json:"issuer"`
	SerialNumber    string          `json:"serial_number"`
	SANDNSNames     []string        `json:"san_dns_names,omitempty"`
	SANIPAddresses  []string        `json:"san_ip_addresses,omitempty"`
	NotBefore       time.Time       `json:"not_before"`
	NotAfter        time.Time       `json:"not_after"`
	PublicKeyAlgo   string          `json:"public_key_algo"`
	PublicKeyBits   int             `json:"public_key_bits"`
	SignatureAlgo   string          `json:"signature_algo"`
	HasPrivateKey   bool            `json:"has_private_key"`
	KeyExportable   bool            `json:"key_exportable"`
	KeyStatus       KeyStatus       `json:"key_status"`
	Stores          []string        `json:"stores,omitempty"`
	Validity        ValidityState   `json:"validity"`
	Deployment      DeploymentState `json:"deployment"`
}
