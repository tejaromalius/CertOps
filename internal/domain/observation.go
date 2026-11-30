package domain

import (
	"net/netip"
	"time"
)

// Endpoint represents a logical target hostname/IP/port under inspection.
type Endpoint struct {
	ID       string     `json:"id"`
	Hostname string     `json:"hostname"`
	Address  netip.Addr `json:"address,omitempty"`
	Port     uint16     `json:"port"`
	IsPublic bool       `json:"is_public"`
}

// TLSObservation records a single network/TLS probe result.
// PeerCertificates and VerifiedChains store hex-encoded SHA-256 fingerprints.
type TLSObservation struct {
	ProbeID          string        `json:"probe_id"`
	Timestamp        time.Time     `json:"timestamp"`
	Origin           string        `json:"origin"`
	Hostname         string        `json:"hostname"`
	DestinationIP    netip.Addr    `json:"destination_ip"`
	Port             uint16        `json:"port"`
	SNI              string        `json:"sni,omitempty"`
	TLSVersion       uint16        `json:"tls_version"`
	CipherSuite      uint16        `json:"cipher_suite"`
	ALPN             string        `json:"alpn,omitempty"`
	LeafFingerprint  string        `json:"leaf_fingerprint"`
	PeerCertificates []string      `json:"peer_certificates,omitempty"`
	VerifiedChains   [][]string    `json:"verified_chains,omitempty"`
	TrustProfile     string        `json:"trust_profile"`
	ValidationOK     bool          `json:"validation_ok"`
	ValidationError  string        `json:"validation_error,omitempty"`
	HTTPStatus       int           `json:"http_status,omitempty"`
	Latency          time.Duration `json:"latency"`
}
