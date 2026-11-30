package graph

// ImpactSummary describes the blast radius of modifying or removing a certificate.
type ImpactSummary struct {
	CertNodeID        string
	BindingReferences int
	WebsiteReferences int
	Observations      int
	DeletionRisk      string // "critical", "moderate", "low"
	RemovalBlocked    bool
	BlockReason       string
}

// AssessCertificateImpact calculates all active dependencies referencing certSHA256.
func AssessCertificateImpact(g *Graph, certSHA256 string) ImpactSummary {
	cid := "cert:" + certSHA256
	summary := ImpactSummary{
		CertNodeID:   cid,
		DeletionRisk: "low",
	}

	for _, e := range g.Outgoing[cid] {
		switch e.Kind {
		case EdgeReferencedBy:
			if n, ok := g.Nodes[e.To]; ok {
				switch n.Kind {
				case NodeBinding:
					summary.BindingReferences++
				case NodeWebsite:
					summary.WebsiteReferences++
				}
			}
		case EdgeObservedOn:
			summary.Observations++
		}
	}

	if summary.BindingReferences > 0 || summary.WebsiteReferences > 0 || summary.Observations > 0 {
		summary.DeletionRisk = "critical"
		summary.RemovalBlocked = true
		summary.BlockReason = "active binding, website, or live TLS observation dependencies exist"
	}

	return summary
}
