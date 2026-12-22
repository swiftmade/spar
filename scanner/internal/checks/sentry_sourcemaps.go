package checks

import (
	"context"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/recon"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// sentrySourceMaps fires when:
//   1. Sentry SDK is detected in the bundle (via wappalyzer fingerprint), AND
//   2. JavaScript source maps are publicly downloadable from the site
//      (same probe logic as the source-maps check, run against a few asset
//      URLs).
//
// Sentry's value proposition relies on having the source maps uploaded
// to Sentry — that's how the dashboard shows unminified stack traces.
// When the operator ALSO leaves the maps publicly downloadable, two
// problems compound: (a) the maps shouldn't be on the public CDN at all,
// (b) the operator is shipping bandwidth they're not getting any
// observability value from.
//
// The check is silent when Sentry isn't detected — no `good` finding on
// every non-Sentry site (no noise).
type sentrySourceMaps struct{}

func (sentrySourceMaps) ID() string   { return "sentry.source-maps-public" }
func (sentrySourceMaps) Name() string { return "Sentry detected + source maps publicly downloadable" }

func (c sentrySourceMaps) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no recon data"}, nil
	}
	if !sentryDetected(sc.Recon.Fingerprint) {
		return scancore.CheckResult{Skipped: true, SkipReason: "Sentry SDK not detected"}, nil
	}
	if sc.Recon.Assets == nil || len(sc.Recon.Assets.All) == 0 {
		return scancore.CheckResult{Skipped: true, SkipReason: "no JS assets to probe for maps"}, nil
	}

	// Try to fetch source maps for a handful of assets. We cap the probes
	// because the standalone source-maps check already covers exhaustive
	// detection; here we just need one confirmed reachable map to fire.
	var reachableMap struct {
		mapURL    string
		bundleURL string
		bytes     int
	}
	probed := 0
	for _, asset := range sc.Recon.Assets.All {
		if probed >= 8 {
			break
		}
		if asset.FetchError != "" {
			continue
		}
		candidates := []string{}
		if asset.SourceMapURL != "" {
			candidates = append(candidates, asset.SourceMapURL)
		}
		candidates = append(candidates, asset.URL+".map")
		for _, cand := range candidates {
			probed++
			resp, err := sc.HTTP.Get(ctx, cand)
			if err != nil || resp == nil || resp.FetchError != nil {
				continue
			}
			if resp.Status < 200 || resp.Status >= 300 {
				continue
			}
			if !looksLikeSourceMap(resp.Body) {
				continue
			}
			reachableMap.mapURL = cand
			reachableMap.bundleURL = asset.URL
			reachableMap.bytes = len(resp.Body)
			break
		}
		if reachableMap.mapURL != "" {
			break
		}
	}

	ev := finding.Evidence{
		"Host": sc.TargetHost,
	}
	if reachableMap.mapURL == "" {
		f, err := sc.Catalog.Render(c.ID(), finding.StateGood, ev)
		if err != nil {
			return scancore.CheckResult{}, err
		}
		f.CheckID = c.ID()
		return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
	}

	ev["MapURL"] = reachableMap.mapURL
	ev["BundleURL"] = reachableMap.bundleURL
	ev["SizeBytes"] = reachableMap.bytes
	f, err := sc.Catalog.Render(c.ID(), finding.StateWarn, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

// sentryDetected scans the fingerprint's Technologies list for Sentry. The
// SDK shows up under different names depending on the wappalyzer signature
// version ("Sentry", "Sentry SDK"); match case-insensitively on the
// canonical name.
func sentryDetected(fp recon.Fingerprint) bool {
	for _, t := range fp.Technologies {
		if strings.EqualFold(t.Name, "sentry") ||
			strings.EqualFold(t.Display, "Sentry") {
			return true
		}
	}
	return false
}
