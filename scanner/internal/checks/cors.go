package checks

import (
	"context"
	"net/http"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/httpclient"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// corsMisconfig sends a single request to the target's home with a bogus
// Origin header and inspects the response's CORS headers. Two clearly-bad
// patterns are detectable from outside:
//
//   1. Reflected Origin + credentials: the server echoes our attacker-
//      controlled Origin back AND sets Access-Control-Allow-Credentials:
//      true. With credentials allowed, a malicious page can call the API as
//      the victim.
//   2. Wildcard origin with credentials: ACAO=* + ACAC=true is forbidden by
//      the spec; browsers reject it, BUT many proxies / servers serve it
//      anyway. Still worth flagging because it indicates a server-side
//      misconfiguration even if browsers refuse to honor it.
//
// We use a fresh HTTP request (bypassing the cached GET of /) because we
// need to set a custom Origin header — the cache key only includes URL.
type corsMisconfig struct{}

func (corsMisconfig) ID() string   { return "transport.cors-misconfig" }
func (corsMisconfig) Name() string { return "Cross-origin access (CORS)" }

const corsProbeOrigin = "https://spar-cors-probe.invalid"

func (c corsMisconfig) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no recon data"}, nil
	}
	httpsResp := sc.Recon.HTTP.Home["https"]
	if httpsResp == nil || httpsResp.Status == 0 {
		return noHTTPS(sc.Recon), nil
	}

	// Build a one-off request through the standard http client. We bypass
	// sc.HTTP because the polite client caches by URL only and would return
	// the no-Origin response we already have.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpsResp.URL, nil)
	if err != nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "build request: " + err.Error()}, nil
	}
	req.Header.Set("Origin", corsProbeOrigin)
	req.Header.Set("User-Agent", sc.HTTP.UserAgent())

	hc := http.Client{Timeout: 8e9} // 8s
	resp, err := hc.Do(req)
	if err != nil {
		return scancore.CouldNotLook("probe failed: " + err.Error()), nil
	}
	defer resp.Body.Close()

	acao := resp.Header.Get("Access-Control-Allow-Origin")
	acac := strings.ToLower(strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")))

	ev := finding.Evidence{
		"Host":                       sc.TargetHost,
		"AccessControlAllowOrigin":   acao,
		"AccessControlAllowCredentials": acac,
		"ProbeOrigin":                corsProbeOrigin,
	}

	// Classify.
	reflected := acao != "" && (acao == corsProbeOrigin || acao == "*")
	credentialed := acac == "true"

	status := finding.StateGood
	switch {
	case reflected && credentialed:
		// Worst case: cross-origin credentialed access from arbitrary origin.
		status = finding.StateBad
		if acao == "*" {
			ev["Issue"] = "wildcard-with-credentials"
		} else {
			ev["Issue"] = "reflected-origin-with-credentials"
		}
	case acao == "*":
		// Public API pattern. Common, intentional, not a finding on its own.
		// (We deliberately don't surface this as warn — public-CORS-only
		// APIs are a legit deploy.)
		status = finding.StateGood
	case reflected && !credentialed:
		// Reflected origin without credentials means the response body can
		// be read cross-origin, but the attacker can't act AS the user. For
		// most pages that's intended (it's how Image / Font / public-data
		// CDNs work). Don't fire.
		status = finding.StateGood
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	var unanswered []string
	if httpsResp.Forbidden || !httpclient.AnsweredStatus(resp.StatusCode) {
		unanswered = append(unanswered, httpsResp.URL)
	}
	return scancore.Conclude(f, unanswered), nil
}
