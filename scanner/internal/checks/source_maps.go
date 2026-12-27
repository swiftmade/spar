package checks

import (
	"context"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// sourceMapsExposed fires when production source maps are reachable from a
// public URL. It checks two paths per asset:
//   1. The URL named by the `//# sourceMappingURL=...` directive at the end
//      of the file, if present.
//   2. `<asset.URL>.map` — a probe in case the directive was stripped but
//      the map shipped anyway (a common dev-vs-prod build misconfiguration).
type sourceMapsCheck struct{}

func (sourceMapsCheck) ID() string   { return "source-maps" }
func (sourceMapsCheck) Name() string { return "Source maps" }

func (c sourceMapsCheck) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil || sc.Recon.Assets == nil || len(sc.Recon.Assets.All) == 0 {
		if sc.Recon != nil && sc.Recon.HTTP.HomePage() == nil {
			return scancore.Incomplete(nil, []string{"the home page"}), nil
		}
		return scancore.CheckResult{Skipped: true, SkipReason: "no JS assets discovered"}, nil
	}

	// One finding per scan, aggregating all exposed maps. Listing twenty
	// individual findings for twenty maps would bury other issues — the user
	// action is "stop shipping source maps" regardless of how many leak.
	type exposedMap struct {
		BundleURL     string
		MapURL        string
		FromDirective bool
		SizeBytes     int
	}
	var exposed []exposedMap
	seen := map[string]bool{}
	totalBytes := 0
	var unanswered []string

	for _, asset := range sc.Recon.Assets.All {
		if asset.Unanswered {
			unanswered = append(unanswered, asset.URL)
		}
		if asset.FetchError != "" {
			continue
		}

		candidates := []struct {
			url           string
			fromDirective bool
		}{}
		if asset.SourceMapURL != "" {
			candidates = append(candidates, struct {
				url           string
				fromDirective bool
			}{asset.SourceMapURL, true})
		}
		candidates = append(candidates, struct {
			url           string
			fromDirective bool
		}{asset.URL + ".map", false})

		for _, cand := range candidates {
			if cand.url == "" || seen[cand.url] {
				continue
			}
			seen[cand.url] = true

			resp, err := sc.HTTP.Get(ctx, cand.url)
			if err != nil || !resp.Answered() {
				unanswered = append(unanswered, cand.url)
				continue
			}
			if resp.Status < 200 || resp.Status >= 300 {
				continue
			}
			if !looksLikeSourceMap(resp.Body) {
				continue
			}

			exposed = append(exposed, exposedMap{
				BundleURL:     asset.URL,
				MapURL:        cand.url,
				FromDirective: cand.fromDirective,
				SizeBytes:     len(resp.Body),
			})
			totalBytes += len(resp.Body)
		}
	}

	status := finding.StateGood
	ev := finding.Evidence{"Host": sc.TargetHost}
	if len(exposed) > 0 {
		status = finding.StateBad
		ev["Count"] = len(exposed)
		ev["TotalBytes"] = totalBytes
		ev["Maps"] = exposed
		ev["FirstMapURL"] = exposed[0].MapURL
		ev["FirstBundleURL"] = exposed[0].BundleURL
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.Conclude(f, unanswered), nil
}

// looksLikeSourceMap is a cheap content-based check. A valid source map is
// JSON whose first object has either a "version" or "mappings" key. We don't
// do full JSON parsing — false positives on this check are cheap (we re-
// fetched a file the user already ships) but missed maps hurt the report.
func looksLikeSourceMap(body []byte) bool {
	head := strings.TrimSpace(string(body))
	if !strings.HasPrefix(head, "{") {
		return false
	}
	if len(head) > 4096 {
		head = head[:4096]
	}
	return strings.Contains(head, `"version"`) || strings.Contains(head, `"mappings"`) || strings.Contains(head, `"sources"`)
}
