package checks

import (
	"context"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/recon"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// headerCheck is the shared shape for "is this response header present?"
// checks. CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
// all use this — each instance plugs in a different header + catalog id.
// Per-header validation (e.g. parsing CSP directives) can be added inline
// when we have a use case; today we just check presence.
type headerCheck struct {
	id            string
	name          string
	header        string // canonical header name to look for
	allowCSP      bool   // if true, also accept a CSP frame-ancestors directive (XFO substitute)
	missingStatus finding.State // override; default is "bad" when zero
}

func (c headerCheck) ID() string   { return c.id }
func (c headerCheck) Name() string { return c.name }

func (c headerCheck) Run(_ context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	home := pickHomeResponse(sc.Recon)
	if home == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no usable home response"}, nil
	}

	value := lookupHeader(home, c.header)
	if value == "" && c.allowCSP {
		csp := lookupHeader(home, "Content-Security-Policy")
		if strings.Contains(strings.ToLower(csp), "frame-ancestors") {
			value = csp // we treat the CSP directive as a substitute
		}
	}

	missingStatus := c.missingStatus
	if missingStatus == "" {
		missingStatus = finding.StateBad
	}
	status := missingStatus
	ev := finding.Evidence{
		"Host":       sc.TargetHost,
		"URL":        home.URL,
		"HeaderName": c.header,
	}
	if v := strings.TrimSpace(value); v != "" {
		status = finding.StateGood
		ev["HeaderValue"] = v
	}

	f, err := sc.Catalog.Render(c.id, status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

// pickHomeResponse returns the home response we trust most — https, else http.
func pickHomeResponse(r *recon.Result) *recon.ResponseInfo {
	if r == nil || r.HTTP.Home == nil {
		return nil
	}
	if h := r.HTTP.Home["https"]; h != nil && h.Status > 0 {
		return h
	}
	if h := r.HTTP.Home["http"]; h != nil && h.Status > 0 {
		return h
	}
	return nil
}

// lookupHeader does a case-insensitive lookup against ResponseInfo.Headers
// (which is keyed by Go's canonical MIME header form).
func lookupHeader(home *recon.ResponseInfo, name string) string {
	for k, v := range home.Headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

// Header-check instances. Wired into the registry.
var (
	checkCSP = headerCheck{
		id:     "headers.csp",
		name:   "Content-Security-Policy",
		header: "Content-Security-Policy",
	}
	checkXFO = headerCheck{
		id:       "headers.x-frame-options",
		name:     "Clickjacking protection",
		header:   "X-Frame-Options",
		allowCSP: true, // CSP frame-ancestors is the modern equivalent
	}
	checkXCTO = headerCheck{
		id:     "headers.x-content-type-options",
		name:   "X-Content-Type-Options: nosniff",
		header: "X-Content-Type-Options",
	}
	checkReferrerPolicy = headerCheck{
		id:     "headers.referrer-policy",
		name:   "Referrer-Policy",
		header: "Referrer-Policy",
	}
	checkPermissionsPolicy = headerCheck{
		id:            "headers.permissions-policy",
		name:          "Permissions-Policy",
		header:        "Permissions-Policy",
		missingStatus: finding.StateWarn, // widely adopted but not universal
	}
	checkCOOP = headerCheck{
		id:            "headers.coop",
		name:          "Cross-Origin-Opener-Policy",
		header:        "Cross-Origin-Opener-Policy",
		missingStatus: finding.StateInfo, // opt-in isolation; absence isn't an incident
	}
	checkCOEP = headerCheck{
		id:            "headers.coep",
		name:          "Cross-Origin-Embedder-Policy",
		header:        "Cross-Origin-Embedder-Policy",
		missingStatus: finding.StateInfo,
	}
	checkCORP = headerCheck{
		id:            "headers.corp",
		name:          "Cross-Origin-Resource-Policy",
		header:        "Cross-Origin-Resource-Policy",
		missingStatus: finding.StateInfo,
	}
)
