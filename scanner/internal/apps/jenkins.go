package apps

import (
	"context"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

func jenkinsChecks() []scancore.Check {
	return []scancore.Check{
		&jenkinsExposed{},
	}
}

// jenkinsExposed fires when the pack runs (Jenkins detected by wappalyzer
// via the X-Jenkins header etc.) AND the root or /login page renders a
// Jenkins UI without authentication challenge. Exposed Jenkins is real-
// world incident-grade: anonymous read access to the build history is the
// common case, and many configs allow build execution / script console.
type jenkinsExposed struct{}

func (jenkinsExposed) ID() string   { return "jenkins.exposed" }
func (jenkinsExposed) Name() string { return "Public Jenkins" }

func (c jenkinsExposed) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	// Check the home + login page. We don't probe /script (admin script
	// console) — that's the kind of endpoint we deliberately avoid touching
	// per ground rule #8.
	paths := []string{"/", "/login"}

	var hitPath, hitURL string
	var hitStatus int
	anonReadable := false
	var unanswered []string
	for _, p := range paths {
		url := sc.TargetURL() + p
		resp, err := sc.HTTP.Get(ctx, url)
		if err != nil || !resp.Answered() {
			unanswered = append(unanswered, p)
			continue
		}
		if !looksLikeJenkins(resp.Body, resp.Header) {
			continue
		}
		hitPath, hitURL, hitStatus = p, url, resp.Status
		// If the root renders without a login form, anonymous read is on.
		if p == "/" && !strings.Contains(string(resp.Body), "login") {
			anonReadable = true
		}
		break
	}

	status := finding.StateGood
	ev := finding.Evidence{"Host": sc.TargetHost}
	if hitPath != "" {
		// Even seeing the login page implies a public Jenkins instance —
		// that alone is worth a warn. Anonymous read = bad.
		if anonReadable {
			status = finding.StateBad
			ev["AnonymousReadable"] = true
		} else {
			status = finding.StateWarn
		}
		ev["URL"] = hitURL
		ev["Path"] = hitPath
		ev["Status"] = hitStatus
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.Conclude(f, unanswered), nil
}

// looksLikeJenkins matches the canonical signals Jenkins emits: the
// X-Jenkins / X-Hudson headers (preferred — they're the authoritative
// fingerprint), and as a fallback the title/branding in the HTML.
func looksLikeJenkins(body []byte, headers map[string][]string) bool {
	for k := range headers {
		ku := strings.ToLower(k)
		if ku == "x-jenkins" || ku == "x-jenkins-session" || ku == "x-hudson" {
			return true
		}
	}
	s := string(body[:min(maxBodySnippet, len(body))])
	return strings.Contains(s, "<title>Dashboard [Jenkins]") ||
		strings.Contains(s, "id=\"jenkins\"") ||
		strings.Contains(s, "Jenkins ver.")
}
