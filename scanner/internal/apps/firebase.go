package apps

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/httpclient"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

func firebaseChecks() []scancore.Check {
	return []scancore.Check{
		&firebaseRealtimeOpen{},
	}
}

// firebaseRealtimeOpen extracts Firebase Realtime Database URLs from the
// target's bundled JS / HTML, then probes `<url>/.json` for each one. A
// successful JSON response means the database root is readable without
// any authentication — the canonical "we forgot to deploy security rules"
// misconfiguration.
type firebaseRealtimeOpen struct{}

func (firebaseRealtimeOpen) ID() string   { return "firebase.realtime-open" }
func (firebaseRealtimeOpen) Name() string { return "Firebase database open to everyone" }

// reFirebaseRTDB matches the firebaseio.com URL forms used by both the
// legacy SDK config (`databaseURL: "..."`) and the modern modular SDK
// (any literal URL in the bundle).
var reFirebaseRTDB = regexp.MustCompile(`https://([a-z0-9][a-z0-9-]{2,62})(-default-rtdb)?\.(?:[a-z]+\.)?firebaseio\.com`)

func (c firebaseRealtimeOpen) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	urls := extractFirebaseRTDBURLs(ctx, sc)
	unanswered := sc.Recon.UnreadSources() // may name another database
	if len(urls) == 0 {
		if len(unanswered) > 0 {
			return scancore.Incomplete(nil, unanswered), nil
		}
		return scancore.CheckResult{Skipped: true, SkipReason: "no Firebase Realtime DB URL found in bundle"}, nil
	}

	type hit struct {
		URL         string
		BodyPreview string
		BytesRead   int
	}
	hc := &http.Client{Timeout: 8 * time.Second}
	var hits []hit
	for _, u := range urls {
		probe := strings.TrimSuffix(u, "/") + "/.json"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, probe, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "spar/0.1")
		resp, err := hc.Do(req)
		if err != nil {
			unanswered = append(unanswered, u)
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySnippet))
		resp.Body.Close()
		if err != nil || !httpclient.AnsweredStatus(resp.StatusCode) {
			unanswered = append(unanswered, u)
			continue
		}
		if resp.StatusCode != 200 {
			continue
		}
		if !looksLikeRTDBOpenResponse(body) {
			continue
		}
		hits = append(hits, hit{
			URL:         probe,
			BodyPreview: previewBody(body, 240),
			BytesRead:   len(body),
		})
	}

	status := finding.StateGood
	ev := finding.Evidence{
		"Host":       sc.TargetHost,
		"URLChecked": len(urls),
	}
	if len(hits) > 0 {
		status = finding.StateBad
		ev["Hits"] = hits
		ev["URL"] = hits[0].URL
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.Conclude(f, unanswered), nil
}

// extractFirebaseRTDBURLs walks the home HTML + asset graph bodies and
// returns every distinct firebaseio.com URL it can find.
func extractFirebaseRTDBURLs(ctx context.Context, sc *scancore.ScanContext) []string {
	seen := map[string]bool{}
	var out []string
	add := func(body []byte) {
		for _, m := range reFirebaseRTDB.FindAll(body, -1) {
			u := string(m)
			if seen[u] {
				continue
			}
			seen[u] = true
			out = append(out, u)
		}
	}
	if sc.Recon != nil {
		// Home pages — both schemes.
		for _, h := range sc.Recon.HTTP.Home {
			if h == nil || h.URL == "" {
				continue
			}
			if resp, err := sc.HTTP.Get(ctx, h.URL); err == nil && resp != nil {
				add(resp.Body)
			}
		}
		// Asset graph.
		if sc.Recon.Assets != nil {
			for _, a := range sc.Recon.Assets.All {
				if a.FetchError != "" || len(a.Body) == 0 {
					continue
				}
				add(a.Body)
			}
		}
	}
	return out
}

// looksLikeRTDBOpenResponse rejects the canonical Firebase auth-denied
// JSON ({"error":"Permission denied"}) and accepts anything else returned
// at 200 that looks like database content.
func looksLikeRTDBOpenResponse(body []byte) bool {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return false
	}
	if strings.Contains(trimmed, `"Permission denied"`) ||
		strings.Contains(trimmed, `"error"`) {
		return false
	}
	// `null` is what an open-but-empty database returns. That's still bad —
	// the rules are open even if no data is there yet.
	if trimmed == "null" {
		return true
	}
	// Any JSON object or array shape implies actual data accessible.
	return strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
}
