package checks

import (
	"context"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// hstsCheck inspects the HTTPS home response for Strict-Transport-Security.
// It emits one finding per scan — good if present, bad if absent. Skips
// (not fails) when HTTPS itself isn't reachable; the user has a bigger
// problem in that case and other checks cover it.
type hstsCheck struct{}

func (hstsCheck) ID() string   { return "transport.hsts" }
func (hstsCheck) Name() string { return "HSTS configured" }

func (c hstsCheck) Run(_ context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil || sc.Recon.HTTP.Home == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no HTTPS home response"}, nil
	}
	home := sc.Recon.HTTP.Home["https"]
	if home == nil || home.Status == 0 {
		return scancore.CheckResult{Skipped: true, SkipReason: "HTTPS home not reachable"}, nil
	}

	var value string
	for k, v := range home.Headers {
		if strings.EqualFold(k, "Strict-Transport-Security") {
			value = v
			break
		}
	}

	status := finding.StateBad
	ev := finding.Evidence{"Host": sc.TargetHost, "URL": home.URL}
	if v := strings.TrimSpace(value); v != "" {
		status = finding.StateGood
		ev["HeaderValue"] = v
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}
