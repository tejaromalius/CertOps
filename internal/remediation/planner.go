package remediation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/cyberhub/certops/internal/diagnose"
	"github.com/cyberhub/certops/internal/domain"
)

// ProposeBindingRepairPlans generates ranked remediation plans for expired or shadowed bindings
// while enforcing SAN coverage for all dependent hostnames and preserving TLSPolicy.
func ProposeBindingRepairPlans(snap domain.Snapshot, incidentID string, now time.Time) ([]domain.RemediationPlan, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	snapBytes, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("hash snapshot: %w", err)
	}
	sum := sha256.Sum256(snapBytes)
	snapHash := hex.EncodeToString(sum[:])

	certBySHA1 := make(map[string]domain.Certificate, len(snap.Certificates))
	for _, c := range snap.Certificates {
		certBySHA1[strings.ToUpper(c.SHA1Thumbprint)] = c
	}

	// Collect all hostnames served on the server that could be affected by shared IP bindings.
	var siteHostnames []string
	for _, w := range snap.Websites {
		if w.Protocol == "HTTPS" && w.Hostname != "" {
			siteHostnames = append(siteHostnames, w.Hostname)
		}
	}

	var plans []domain.RemediationPlan
	for _, b := range snap.Bindings {
		boundCert, ok := certBySHA1[strings.ToUpper(b.CertSHA1)]
		if ok && !now.After(boundCert.NotAfter) {
			continue // Binding's cert is currently valid.
		}

		requiredHosts := dependentHostsForBinding(b, siteHostnames)
		for _, cand := range snap.Certificates {
			if !isUsableReplacement(cand, now) {
				continue
			}
			if !coversAllHosts(cand, requiredHosts) {
				continue // BIND-006: reject replacement lacking full hostname coverage.
			}

			store := b.CertStore
			if len(cand.Stores) > 0 {
				store = cand.Stores[0]
			}
			before := BindingMutationState{
				BindingID: b.ID,
				Kind:      b.Kind,
				IPAddress: b.IPAddress,
				Port:      b.Port,
				Hostname:  b.Hostname,
				CertSHA1:  b.CertSHA1,
				CertStore: b.CertStore,
				Policy:    b.Policy,
			}
			if ok {
				before.CertNotAfter = boundCert.NotAfter.UTC().Format(time.RFC3339)
			}

			desired := before
			desired.CertSHA1 = cand.SHA1Thumbprint
			desired.CertStore = store
			desired.CertNotAfter = cand.NotAfter.UTC().Format(time.RFC3339)

			beforeJSON, _ := json.Marshal(before)
			desiredJSON, _ := json.Marshal(desired)

			planID := fmt.Sprintf("plan-%s-%s", b.ID, cand.SHA1Thumbprint)
			plans = append(plans, domain.RemediationPlan{
				ID:            planID,
				IncidentID:    incidentID,
				SnapshotHash:  snapHash,
				CreatedAt:     now.UTC(),
				ExpiresAt:     now.UTC().Add(1 * time.Hour),
				RequiresAdmin: true,
				Operations: []domain.Operation{{
					ID:           "op-" + b.ID,
					Kind:         domain.OpUpdateBinding,
					ResourceID:   b.ID,
					BeforeState:  beforeJSON,
					DesiredState: desiredJSON,
					Risk:         "low-moderate",
				}},
			})
		}
	}

	return plans, nil
}

func dependentHostsForBinding(b domain.Binding, siteHostnames []string) []string {
	if b.Hostname != "" {
		return []string{b.Hostname}
	}
	return siteHostnames
}

func isUsableReplacement(c domain.Certificate, now time.Time) bool {
	if now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return false
	}
	return c.HasPrivateKey && c.KeyStatus == domain.KeyAccessible
}

func coversAllHosts(c domain.Certificate, hosts []string) bool {
	for _, h := range hosts {
		if !diagnose.HostnameCoveredByCert(h, c) {
			return false
		}
	}
	return true
}
