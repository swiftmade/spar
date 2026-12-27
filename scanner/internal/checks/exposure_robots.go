package checks

import (
	"context"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// robotsAnalysis examines /robots.txt for `Disallow:` paths that smell like
// admin / staging / hidden surfaces. Recon already fetched the file; we read
// the body from the cache.
type robotsAnalysis struct{}

func (robotsAnalysis) ID() string   { return "exposure.robots-tells" }
func (robotsAnalysis) Name() string { return "Sensitive paths in robots.txt" }

func (c robotsAnalysis) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no recon data"}, nil
	}
	robotsInfo, ok := sc.Recon.HTTP.Paths["/robots.txt"]
	if ok && !robotsInfo.Answered() {
		return scancore.Incomplete(nil, []string{"/robots.txt"}), nil
	}
	if !ok || robotsInfo.Status < 200 || robotsInfo.Status >= 300 {
		return scancore.CheckResult{Skipped: true, SkipReason: "no robots.txt"}, nil
	}
	body := []byte{}
	if resp, err := sc.HTTP.Get(ctx, robotsInfo.URL); err == nil && resp != nil {
		body = resp.Body
	}
	if len(body) == 0 {
		return scancore.CheckResult{Skipped: true, SkipReason: "robots.txt body empty"}, nil
	}

	// Pull Disallow / Allow / Sitemap lines.
	type entry struct {
		Directive string
		Path      string
	}
	var entries []entry
	for _, line := range strings.Split(string(body), "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		lower := strings.ToLower(l)
		switch {
		case strings.HasPrefix(lower, "disallow:"):
			entries = append(entries, entry{"Disallow", strings.TrimSpace(l[len("disallow:"):])})
		case strings.HasPrefix(lower, "allow:"):
			entries = append(entries, entry{"Allow", strings.TrimSpace(l[len("allow:"):])})
		case strings.HasPrefix(lower, "sitemap:"):
			entries = append(entries, entry{"Sitemap", strings.TrimSpace(l[len("sitemap:"):])})
		}
	}

	// Flag any Disallow that smells "internal." We're loose here because the
	// goal is *surfacing* paths for the user — not over-filtering them out.
	type tell struct {
		Path   string
		Reason string
	}
	var tells []tell
	for _, e := range entries {
		if e.Directive != "Disallow" {
			continue
		}
		if e.Path == "" || e.Path == "/" {
			continue
		}
		reason := classifyRobotsPath(e.Path)
		if reason == "" {
			continue
		}
		tells = append(tells, tell{Path: e.Path, Reason: reason})
	}

	status := finding.StateGood
	ev := finding.Evidence{"Host": sc.TargetHost, "EntryCount": len(entries)}
	if len(tells) > 0 {
		status = finding.StateWarn
		ev["Tells"] = tells
		ev["TellCount"] = len(tells)
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

func classifyRobotsPath(p string) string {
	low := strings.ToLower(p)
	switch {
	case strings.Contains(low, "admin"):
		return "admin path disclosed"
	case strings.Contains(low, "staging"), strings.Contains(low, "stage"):
		return "staging path disclosed"
	case strings.Contains(low, "dev"), strings.Contains(low, "test"):
		return "dev/test path disclosed"
	case strings.Contains(low, "private"), strings.Contains(low, "internal"):
		return "internal path disclosed"
	case strings.Contains(low, "backup"), strings.Contains(low, "old"), strings.Contains(low, ".bak"):
		return "backup-shaped path disclosed"
	case strings.Contains(low, "/wp-admin"):
		return "WordPress admin disclosed (already known, but worth surfacing)"
	case strings.Contains(low, "/api/internal"):
		return "internal API path disclosed"
	case strings.Contains(low, "/cgi-bin"):
		return "CGI path disclosed"
	}
	return ""
}
