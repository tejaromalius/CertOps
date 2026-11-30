package domain

import "net/netip"

// BindingKind identifies the HTTP.sys SSL binding precedence category.
type BindingKind string

const (
	BindingExactIP  BindingKind = "exact_ip"
	BindingSNI      BindingKind = "sni"
	BindingCCS      BindingKind = "ccs"
	BindingWildcard BindingKind = "wildcard"
)

// TLSPolicy captures HTTP.sys SSL association security flags that must survive mutations.
type TLSPolicy struct {
	AppID                     string `json:"app_id,omitempty"`
	DisableRevocationCheck    bool   `json:"disable_revocation_check"`
	UseCachedRevocation       bool   `json:"use_cached_revocation"`
	DisableUsageCheck         bool   `json:"disable_usage_check"`
	DisableHTTP2              bool   `json:"disable_http2"`
	DisableQUIC               bool   `json:"disable_quic"`
	DisableTLS12              bool   `json:"disable_tls12"`
	DisableTLS13              bool   `json:"disable_tls13"`
	DisableOCSPStapling       bool   `json:"disable_ocsp_stapling"`
	DisableSessionTickets     bool   `json:"disable_session_tickets"`
	EnableClientCertNegotiate bool   `json:"enable_client_cert_negotiate"`
}

// Binding represents an HTTP.sys SSL configuration record.
type Binding struct {
	ID             string      `json:"id"`
	Kind           BindingKind `json:"kind"`
	IPAddress      netip.Addr  `json:"ip_address,omitempty"`
	Port           uint16      `json:"port"`
	Hostname       string      `json:"hostname,omitempty"`
	CertSHA1       string      `json:"cert_sha1"`
	CertStore      string      `json:"cert_store"`
	Policy         TLSPolicy   `json:"policy"`
}

// Website represents an IIS website binding collected independently of HTTP.sys.
type Website struct {
	SiteID    int    `json:"site_id"`
	Name      string `json:"name"`
	State     string `json:"state"`
	Protocol  string `json:"protocol"`
	Address   string `json:"address"`
	Port      uint16 `json:"port"`
	Hostname  string `json:"hostname,omitempty"`
	SSLFlags  uint32 `json:"ssl_flags"`
	CertSHA1  string `json:"cert_sha1,omitempty"`
	CertStore string `json:"cert_store,omitempty"`
	AppPool   string `json:"app_pool,omitempty"`
}
