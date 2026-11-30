package domain

import "time"

// CollectionStatus records whether a collector succeeded, failed, or was excluded.
type CollectionStatus string

const (
	CollectionSuccess      CollectionStatus = "SUCCESS"
	CollectionAccessDenied CollectionStatus = "ACCESS_DENIED"
	CollectionUserExcluded CollectionStatus = "USER_EXCLUDED"
	CollectionError        CollectionStatus = "ERROR"
)

// CollectorResult holds the status and optional error message for one collector.
type CollectorResult struct {
	Status CollectionStatus `json:"status"`
	Error  string           `json:"error,omitempty"`
}

// Snapshot is a point-in-time normalized inventory of a host and its observations.
type Snapshot struct {
	ID               string                     `json:"id"`
	Host             string                     `json:"host"`
	CollectedAt      time.Time                  `json:"collected_at"`
	Certificates     []Certificate              `json:"certificates,omitempty"`
	Bindings         []Binding                  `json:"bindings,omitempty"`
	Websites         []Website                  `json:"websites,omitempty"`
	Endpoints        []Endpoint                 `json:"endpoints,omitempty"`
	Observations     []TLSObservation           `json:"observations,omitempty"`
	Renewals         []Renewal                  `json:"renewals,omitempty"`
	CollectionStatus map[string]CollectorResult `json:"collection_status,omitempty"`
}
