package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/leakpatterns"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// leakedKeys scans the home HTML and every JS file in the asset graph for
// known credential formats. Each match → one Finding with the bundle URL,
// surrounding context, and the matched (redacted) value. False positives
// are real but the cost of a false positive (a confused user) is much lower
// than the cost of a missed real key (charges on the user's account).
type leakedKeys struct{}

func (leakedKeys) ID() string   { return "leak.credentials" }
func (leakedKeys) Name() string { return "Leaked keys in pages and scripts" }

func (c leakedKeys) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no recon data"}, nil
	}

	// Build the list of (URL, body) pairs to scan. We deliberately include
	// HTML pages as well as JS bundles — in practice, leaked keys end up in
	// inline <script> blocks and server-rendered env vars more often than
	// in imported JS files.
	type source struct {
		url  string
		body []byte
	}
	var sources []source

	// Home HTML (preferred scheme first).
	for _, scheme := range []string{"https", "http"} {
		home := sc.Recon.HTTP.Home[scheme]
		if home == nil || home.Status == 0 || home.URL == "" {
			continue
		}
		if resp, err := sc.HTTP.Get(ctx, home.URL); err == nil && resp != nil && len(resp.Body) > 0 {
			sources = append(sources, source{home.URL, resp.Body})
			break // one home is enough
		}
	}

	// JS assets discovered by the asset graph.
	if sc.Recon.Assets != nil {
		for _, asset := range sc.Recon.Assets.All {
			if asset.FetchError != "" || len(asset.Body) == 0 {
				continue
			}
			sources = append(sources, source{asset.URL, asset.Body})
		}
	}

	unanswered := sc.Recon.UnreadSources()
	if len(sources) == 0 {
		if len(unanswered) > 0 {
			return scancore.Incomplete(nil, unanswered), nil
		}
		return scancore.CheckResult{Skipped: true, SkipReason: "no HTML or JS bodies available"}, nil
	}

	var findings []finding.Finding
	seen := map[string]bool{} // catalogID|secret to dedupe across sources
	gverify := newGoogleKeyVerifier()

	for _, src := range sources {
		for _, p := range leakpatterns.All {
			matches := p.Regexp.FindAll(src.body, -1)
			for _, m := range matches {
				secret := string(m)
				key := p.CatalogID + "|" + secret
				if seen[key] {
					continue
				}
				seen[key] = true
				ev := finding.Evidence{
					"Host":      sc.TargetHost,
					"BundleURL": src.url,
					"Label":     p.Label,
					"Redacted":  redact(secret),
					"Context":   contextAround(src.body, secret, 60),
				}
				status := p.Status
				if p.Analyze != nil {
					verdictStatus, extraEvidence, skipMatch := p.Analyze(m)
					if skipMatch {
						continue
					}
					if verdictStatus != "" {
						status = verdictStatus
					}
					for k, v := range extraEvidence {
						ev[k] = v
					}
				}
				// AWS access key IDs (AKIA…) are designed to be public —
				// they're the "username" half of the credential pair. The
				// secret access key is the half that matters and is never
				// in a presigned URL. When AKIA appears alongside SigV4
				// query parameters (X-Amz-Algorithm / X-Amz-Credential /
				// X-Amz-Signature), the URL is a presigned S3 link —
				// AWS's recommended pattern for serving private S3
				// content from a browser, intentionally public, scoped
				// to one object + one method + an expiry. Skip per the
				// no-noise policy.
				if p.CatalogID == "leak.aws-access-key" && isAWSPresignedURL(src.body, m) {
					continue
				}
				// Google API keys: per the no-noise policy, only emit a
				// finding when we've definitively verified the key is
				// exploitable. We probe the Geocoding API with a bogus
				// referer — Google rejects referrer-restricted keys on
				// that endpoint with a specific documented error message,
				// so we get an unambiguous answer:
				//   - "OK"/"ZERO_RESULTS"            → unrestricted → bad
				//   - "referer restrictions cannot be used" → restricted → silent
				//   - "key is invalid"               → dead key   → silent
				//   - another denial                 → ambiguous  → silent
				//   - no verdict (network, quota)    → unknown    → incomplete
				if p.CatalogID == "leak.google-api-key" {
					verdict := gverify.verify(ctx, secret)
					if verdict.unanswered {
						unanswered = append(unanswered, "Google about key "+redact(secret)+" ("+verdict.summary+")")
					}
					if !verdict.unrestricted {
						continue
					}
					status = "bad"
					ev["VerifyMethod"] = "Geocoding API call with bogus Referer"
					ev["VerifyResult"] = verdict.summary
				}
				f, err := sc.Catalog.Render(p.CatalogID, finding.State(status), ev)
				if err != nil {
					// Pattern fired but no catalog entry exists, or the entry
					// is missing the state we asked for. Surface as engine
					// error so it's visible during dev; the catalog-sanity
					// test (step 9) catches this before ship.
					return scancore.CheckResult{}, err
				}
				f.CheckID = c.ID()
				// Multi-emission check: the leak-credentials check produces
				// one finding per matched secret on the same target. The
				// redacted form (first 4 + last 4 chars) is deterministic
				// per key and contains no actual secret material, so it's
				// the right stable identity for dashboard suppression.
				f.Fingerprint = redact(secret)
				findings = append(findings, f)
			}
		}
	}
	// Every key is a finding of its own, so those found don't vouch for the
	// code that could not be read.
	if len(unanswered) > 0 {
		return scancore.Incomplete(findings, unanswered), nil
	}
	return scancore.CheckResult{Findings: findings}, nil
}

// googleKeyVerifier probes the Geocoding API to determine whether a Google
// API key has HTTP-referrer restrictions in place. The Geocoding endpoint
// returns documented JSON responses keyed off the restriction state — far
// more reliable than the Maps JS loader (which returns the same bundle for
// valid and bogus keys alike).
//
// Cost: ~$0.005 per probed key, billed to the owner's GCP account but well
// inside the $200/month free credit. Cached per-key so the same key in
// multiple bundles isn't probed twice.
type googleKeyVerifier struct {
	hc    *http.Client
	mu    sync.Mutex
	cache map[string]googleKeyVerdict
}

type googleKeyVerdict struct {
	unrestricted bool   // verified: key works server-side without referer
	unanswered   bool   // Google gave no verdict on the key
	summary      string // human-readable for evidence
}

func newGoogleKeyVerifier() *googleKeyVerifier {
	// Fresh http.Client because the scanner's shared client routes through
	// our DNS and rate-limits per target host — maps.googleapis.com is not
	// the target.
	return &googleKeyVerifier{
		hc:    &http.Client{Timeout: 8 * time.Second},
		cache: map[string]googleKeyVerdict{},
	}
}

func (v *googleKeyVerifier) verify(ctx context.Context, key string) googleKeyVerdict {
	v.mu.Lock()
	if hit, ok := v.cache[key]; ok {
		v.mu.Unlock()
		return hit
	}
	v.mu.Unlock()

	result := googleKeyVerdict{unanswered: true, summary: "probe failed (no network or timeout)"}

	endpoint := "https://maps.googleapis.com/maps/api/geocode/json?address=" +
		url.QueryEscape("spar-restriction-probe") + "&key=" + url.QueryEscape(key)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err == nil {
		// Bogus referer — any restricted key will reject this; the
		// hostname is reserved (RFC 6761) and routable nowhere.
		req.Header.Set("Referer", "https://spar-test.invalid/")
		req.Header.Set("User-Agent", "spar/0.1 (security verify)")
		resp, err := v.hc.Do(req)
		if err == nil {
			defer resp.Body.Close()
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))

			var parsed struct {
				Status       string `json:"status"`
				ErrorMessage string `json:"error_message"`
			}
			if json.Unmarshal(body, &parsed) == nil {
				result = classifyGoogleVerdict(parsed.Status, parsed.ErrorMessage)
			} else {
				result.summary = "non-JSON response from Geocoding API"
			}
		}
	}

	v.mu.Lock()
	v.cache[key] = result
	v.mu.Unlock()
	return result
}

// classifyGoogleVerdict maps a Geocoding API response into a verdict per the
// no-noise policy: only the "OK / ZERO_RESULTS" case becomes a finding, a
// denial (restricted, invalid, ambiguous) is silent, and anything else (over
// quota, an error at Google) is no verdict at all.
func classifyGoogleVerdict(status, errorMsg string) googleKeyVerdict {
	msg := strings.ToLower(errorMsg)
	switch status {
	case "OK", "ZERO_RESULTS":
		return googleKeyVerdict{
			unrestricted: true,
			summary:      "Geocoding API returned status=" + status + " — key has no HTTP-referrer restriction",
		}
	case "REQUEST_DENIED":
		switch {
		case strings.Contains(msg, "referer restriction") ||
			strings.Contains(msg, "referrer restriction"):
			return googleKeyVerdict{summary: "key is referer-restricted (verified)"}
		case strings.Contains(msg, "ip address") || strings.Contains(msg, "ip restriction"):
			return googleKeyVerdict{summary: "key is IP-restricted (verified)"}
		case strings.Contains(msg, "key is invalid") ||
			strings.Contains(msg, "key not valid") ||
			strings.Contains(msg, "expired"):
			return googleKeyVerdict{summary: "key is invalid/expired — skipping"}
		case strings.Contains(msg, "not authorized to use this api") ||
			strings.Contains(msg, "has not been used in project") ||
			strings.Contains(msg, "geocoding api has not been used"):
			return googleKeyVerdict{summary: "key has API restrictions; can't speak to referer from outside"}
		default:
			return googleKeyVerdict{summary: "REQUEST_DENIED (ambiguous): " + errorMsg}
		}
	default:
		return googleKeyVerdict{unanswered: true, summary: "unexpected status " + status}
	}
}

// redact replaces all but the first 4 and last 4 chars of a secret with a
// fixed-length blob. Short secrets become entirely blob.
func redact(s string) string {
	if len(s) <= 12 {
		return strings.Repeat("•", len(s))
	}
	return s[:4] + strings.Repeat("•", 12) + s[len(s)-4:]
}

// isAWSPresignedURL reports whether the AKIA-style token at `match` lives
// inside an S3 SigV4 presigned URL. We look for the SigV4 query markers
// in a 512-char window around the match. A presigned URL contains
// X-Amz-Algorithm and X-Amz-Signature alongside the X-Amz-Credential=AKIA…
// — any one of those query parameters near the match means SigV4 context.
func isAWSPresignedURL(body, match []byte) bool {
	idx := bytes.Index(body, match)
	if idx < 0 {
		return false
	}
	const window = 512
	start := idx - window
	if start < 0 {
		start = 0
	}
	end := idx + len(match) + window
	if end > len(body) {
		end = len(body)
	}
	ctx := body[start:end]
	for _, marker := range [][]byte{
		[]byte("X-Amz-Signature="),
		[]byte("X-Amz-Algorithm="),
		[]byte("X-Amz-Credential="),
	} {
		if bytes.Contains(ctx, marker) {
			return true
		}
	}
	return false
}

// contextAround returns up to `n` chars on each side of the first occurrence
// of needle in body. Used in evidence so the user can see roughly where the
// secret lives in the bundle.
func contextAround(body []byte, needle string, n int) string {
	idx := strings.Index(string(body), needle)
	if idx < 0 {
		return ""
	}
	start := idx - n
	if start < 0 {
		start = 0
	}
	end := idx + len(needle) + n
	if end > len(body) {
		end = len(body)
	}
	out := strings.ReplaceAll(string(body[start:end]), needle, redact(needle))
	// Collapse whitespace so multi-line minified context stays readable in
	// the report.
	out = strings.Join(strings.Fields(out), " ")
	return out
}
