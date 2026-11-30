package backup

import (
	"strings"

	"github.com/cyberhub/certops/internal/domain"
	"github.com/cyberhub/certops/internal/graph"
)

// AuditCleanupCandidates evaluates all 6 removal preconditions from TDD Section 14.2:
// 1. No active binding references
// 2. Not a protected system/Root/CA certificate
// 3. Dependency audit is sufficiently complete (no ACCESS_DENIED on core collectors)
// 4. No unresolved renewal dependency
// 5. Verified certificate + private-key backup exists
// 6. Explicit user approval (enforced at apply time)
func AuditCleanupCandidates(snap domain.Snapshot, verifiedBackups map[string]BackupManifest) CleanupAuditResult {
	g := graph.BuildFromSnapshot(snap)

	auditComplete := true
	for name, st := range snap.CollectionStatus {
		if (name == "httpsys" || name == "iis" || name == "certstore") && st.Status != domain.CollectionSuccess {
			auditComplete = false
			break
		}
	}

	res := CleanupAuditResult{
		TotalCertificates: len(snap.Certificates),
	}

	for _, c := range snap.Certificates {
		cand := CleanupCandidate{
			SHA256:         c.SHA256,
			SHA1Thumbprint: c.SHA1Thumbprint,
			Subject:        c.Subject,
			Stores:         c.Stores,
		}

		if isProtectedStore(c.Stores) {
			cand.Decision = DecisionProtected
			cand.Reason = "protected system/CA store certificate"
			res.ProtectedCount++
			res.Candidates = append(res.Candidates, cand)
			continue
		}

		impact := graph.AssessCertificateImpact(g, c.SHA256)
		cand.BindingRefs = impact.BindingReferences + impact.WebsiteReferences
		if impact.RemovalBlocked {
			cand.Decision = DecisionRetain
			cand.Reason = impact.BlockReason
			res.ReferencedCount++
			res.Candidates = append(res.Candidates, cand)
			continue
		}

		if !auditComplete {
			cand.Decision = DecisionInvestigate
			cand.Reason = "dependency audit incomplete (collector error or access denied)"
			res.InvestigateCount++
			res.Candidates = append(res.Candidates, cand)
			continue
		}

		b, hasBackup := verifiedBackups[strings.ToUpper(c.SHA256)]
		if !hasBackup || !b.Verified {
			cand.Decision = DecisionInvestigate
			cand.Reason = "no verified independent certificate/key backup"
			res.InvestigateCount++
			res.Candidates = append(res.Candidates, cand)
			continue
		}

		cand.HasBackup = true
		cand.Decision = DecisionRemovalReady
		cand.Reason = "unreferenced, non-protected, and verified backup exists (requires explicit approval)"
		res.RecoverableCount++
		res.Candidates = append(res.Candidates, cand)
	}

	return res
}

func isProtectedStore(stores []string) bool {
	for _, s := range stores {
		if strings.EqualFold(s, "Root") || strings.EqualFold(s, "CA") {
			return true
		}
	}
	return false
}
