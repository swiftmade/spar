package apps

import (
	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/mask"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// Shared helpers for app packs. Keeping these in one file makes the
// canonical implementation obvious and avoids per-pack reimplementation.

// maxBodySnippet is the byte ceiling for body-shape recognizers
// (looksLike*-style functions). One value, used everywhere — previously
// each pack picked 8/16/32/64 KB ad hoc with no documented rationale.
const maxBodySnippet = 16 * 1024

// bodyHead returns the first maxBodySnippet bytes of body as a string.
// All looksLike* helpers use this so they share a single, documented cap.
func bodyHead(body []byte) string {
	if len(body) > maxBodySnippet {
		body = body[:maxBodySnippet]
	}
	return string(body)
}

// configHits is the PathProbe Extract for config files. It transforms the raw
// []ProbeHit into a slice of {Path, URL, Status, BodyPreview} entries and
// stores it under `Hits` in evidence, for `{{range .Hits}}…{{end}}` in the
// catalog templates. BodyPreview is the names of the settings, never a value:
// findings are stored and shared.
func configHits(hits []scancore.ProbeHit, ev finding.Evidence) {
	type rendered struct {
		Path        string
		URL         string
		Status      int
		BodyPreview string
	}
	out := make([]rendered, 0, len(hits))
	for _, h := range hits {
		out = append(out, rendered{
			Path:        h.Path,
			URL:         h.URL,
			Status:      h.Status,
			BodyPreview: mask.Settings(h.Body),
		})
	}
	ev["Hits"] = out
}
