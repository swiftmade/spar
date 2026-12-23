package catalog

import (
	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/recon"
)

// Renderer renders catalog copy for a check state and evidence map.
type Renderer interface {
	Render(id string, state finding.State, evidence finding.Evidence) (finding.Finding, error)
}

// Compile-time check: *Catalog implements Renderer.
var _ Renderer = (*Catalog)(nil)

// StackRenderer injects recon fingerprint fields into evidence before
// delegating to the underlying catalog.
type StackRenderer struct {
	Catalog *Catalog
	Recon   *recon.Result
}

// NewStackRenderer returns a Renderer that enriches evidence with stack
// fields from recon. Pass nil recon to emit empty stack defaults.
func NewStackRenderer(c *Catalog, r *recon.Result) Renderer {
	return &StackRenderer{Catalog: c, Recon: r}
}

func (r *StackRenderer) Render(id string, state finding.State, ev finding.Evidence) (finding.Finding, error) {
	fp := recon.Fingerprint{}
	if r.Recon != nil {
		fp = r.Recon.Fingerprint
	}
	return r.Catalog.Render(id, state, EnrichEvidenceWithStack(ev, fp))
}
