// Package graph builds and queries the CertOps certificate dependency graph.
package graph

import (
	"fmt"
	"strings"

	"github.com/cyberhub/certops/internal/domain"
)

// NodeKind identifies the type of entity in the dependency graph.
type NodeKind string

const (
	NodeCertificate NodeKind = "certificate"
	NodeStore       NodeKind = "store"
	NodeBinding     NodeKind = "binding"
	NodeWebsite     NodeKind = "website"
	NodeEndpoint    NodeKind = "endpoint"
	NodeService     NodeKind = "service"
	NodeRenewal     NodeKind = "renewal"
	NodeBackup      NodeKind = "backup"
	NodeObservation NodeKind = "observation"
)

// EdgeKind identifies a directed relationship between two graph nodes.
type EdgeKind string

const (
	EdgeStoredIn        EdgeKind = "STORED_IN"
	EdgeReferencedBy    EdgeKind = "REFERENCED_BY"
	EdgeServes          EdgeKind = "SERVES"
	EdgeRoutesTo        EdgeKind = "ROUTES_TO"
	EdgeObservedOn      EdgeKind = "OBSERVED_ON"
	EdgeCovers          EdgeKind = "COVERS"
	EdgeManagedBy       EdgeKind = "MANAGED_BY"
	EdgeRecoverableFrom EdgeKind = "RECOVERABLE_FROM"
	EdgeOverlapsWith    EdgeKind = "OVERLAPS_WITH"
	EdgeSupersedes      EdgeKind = "SUPERSEDES"
)

// Node represents a single resource in the graph.
type Node struct {
	ID    string   `json:"id"`
	Kind  NodeKind `json:"kind"`
	Label string   `json:"label"`
}

// Edge represents a directed relationship between two nodes.
type Edge struct {
	From string   `json:"from"`
	Kind EdgeKind `json:"kind"`
	To   string   `json:"to"`
}

// Graph holds nodes and directed adjacency lists.
type Graph struct {
	Nodes    map[string]Node
	Outgoing map[string][]Edge
	Incoming map[string][]Edge
}

// New creates an empty dependency graph.
func New() *Graph {
	return &Graph{
		Nodes:    make(map[string]Node),
		Outgoing: make(map[string][]Edge),
		Incoming: make(map[string][]Edge),
	}
}

// AddNode inserts or updates a node.
func (g *Graph) AddNode(n Node) {
	g.Nodes[n.ID] = n
}

// AddEdge inserts a directed edge.
func (g *Graph) AddEdge(from string, kind EdgeKind, to string) {
	e := Edge{From: from, Kind: kind, To: to}
	g.Outgoing[from] = append(g.Outgoing[from], e)
	g.Incoming[to] = append(g.Incoming[to], e)
}

// BuildFromSnapshot constructs a dependency graph from a normalized Snapshot.
func BuildFromSnapshot(snap domain.Snapshot) *Graph {
	g := New()

	sha1ToNode := make(map[string]string)
	sha256ToNode := make(map[string]string)

	for _, c := range snap.Certificates {
		cid := "cert:" + c.SHA256
		g.AddNode(Node{ID: cid, Kind: NodeCertificate, Label: c.Subject})
		sha256ToNode[strings.ToUpper(c.SHA256)] = cid
		if c.SHA1Thumbprint != "" {
			sha1ToNode[strings.ToUpper(c.SHA1Thumbprint)] = cid
		}
		for _, s := range c.Stores {
			sid := "store:" + s
			g.AddNode(Node{ID: sid, Kind: NodeStore, Label: s})
			g.AddEdge(cid, EdgeStoredIn, sid)
		}
		for _, san := range c.SANDNSNames {
			eid := "host:" + strings.ToLower(san)
			g.AddNode(Node{ID: eid, Kind: NodeEndpoint, Label: san})
			g.AddEdge(cid, EdgeCovers, eid)
		}
	}

	for _, b := range snap.Bindings {
		bid := "binding:" + b.ID
		label := fmt.Sprintf("%s:%d", b.IPAddress, b.Port)
		if b.Hostname != "" {
			label = fmt.Sprintf("%s:%d", b.Hostname, b.Port)
		}
		g.AddNode(Node{ID: bid, Kind: NodeBinding, Label: label})
		if cid, ok := sha1ToNode[strings.ToUpper(b.CertSHA1)]; ok {
			g.AddEdge(cid, EdgeReferencedBy, bid)
		}
		if b.Hostname != "" {
			eid := "host:" + strings.ToLower(b.Hostname)
			g.AddNode(Node{ID: eid, Kind: NodeEndpoint, Label: b.Hostname})
			g.AddEdge(bid, EdgeServes, eid)
		}
	}

	for _, w := range snap.Websites {
		wid := fmt.Sprintf("site:%d", w.SiteID)
		g.AddNode(Node{ID: wid, Kind: NodeWebsite, Label: w.Name})
		if w.CertSHA1 != "" {
			if cid, ok := sha1ToNode[strings.ToUpper(w.CertSHA1)]; ok {
				g.AddEdge(cid, EdgeReferencedBy, wid)
			}
		}
		if w.Hostname != "" {
			eid := "host:" + strings.ToLower(w.Hostname)
			g.AddNode(Node{ID: eid, Kind: NodeEndpoint, Label: w.Hostname})
			g.AddEdge(wid, EdgeRoutesTo, eid)
		}
	}

	for i, obs := range snap.Observations {
		oid := fmt.Sprintf("obs:%s:%d", obs.ProbeID, i)
		g.AddNode(Node{ID: oid, Kind: NodeObservation, Label: fmt.Sprintf("%s@%s", obs.Hostname, obs.DestinationIP)})
		if cid, ok := sha256ToNode[strings.ToUpper(obs.LeafFingerprint)]; ok {
			g.AddEdge(cid, EdgeObservedOn, oid)
		}
	}

	for _, r := range snap.Renewals {
		rid := "renewal:" + r.ID
		g.AddNode(Node{ID: rid, Kind: NodeRenewal, Label: r.Name})
		for _, h := range r.Hostnames {
			eid := "host:" + strings.ToLower(h)
			g.AddNode(Node{ID: eid, Kind: NodeEndpoint, Label: h})
			g.AddEdge(rid, EdgeCovers, eid)
		}
	}

	return g
}
