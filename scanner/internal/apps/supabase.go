package apps

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/httpclient"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

func supabaseChecks() []scancore.Check {
	return []scancore.Check{
		&supabaseOpenSchema{},
	}
}

// supabaseOpenSchema extracts Supabase project URLs + anon JWTs from the
// bundle, then hits the REST API root with the anon key. Supabase's REST
// (PostgREST) returns an OpenAPI document listing every exposed table when
// any database role can read the schema — which usually means RLS isn't
// fully scoped or `anon` retains the default `SELECT` grant on tables. Even
// with proper RLS, the schema disclosure is an information leak.
//
// We only fire when we can confirm both: (a) the URL is reachable, (b) the
// returned document is a Supabase / PostgREST schema and not an empty
// `{"swagger":"..."}` skeleton.
type supabaseOpenSchema struct{}

func (supabaseOpenSchema) ID() string   { return "supabase.open-schema" }
func (supabaseOpenSchema) Name() string { return "Supabase tables open to everyone" }

var (
	reSupabaseURL    = regexp.MustCompile(`https://([a-z0-9-]{20,40})\.supabase\.(?:co|in)`)
	reSupabaseAnonJWT = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{60,}\.[A-Za-z0-9_-]{30,}`)
)

func (c supabaseOpenSchema) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	projectURLs, anonKeys := extractSupabaseCreds(ctx, sc)
	unanswered := sc.Recon.UnreadSources() // may name another project
	if len(projectURLs) == 0 || len(anonKeys) == 0 {
		if len(unanswered) > 0 {
			return scancore.Incomplete(nil, unanswered), nil
		}
		return scancore.CheckResult{Skipped: true, SkipReason: "no Supabase URL+anon-key pair found in bundle"}, nil
	}

	type hit struct {
		ProjectURL string
		Tables     []string
		ProbeURL   string
	}
	hc := &http.Client{Timeout: 8 * time.Second}
	var hits []hit
	for _, base := range projectURLs {
		for _, anon := range anonKeys {
			tables, probeURL, answered := probeSupabaseSchema(ctx, hc, base, anon)
			if !answered {
				unanswered = append(unanswered, base)
			}
			if len(tables) == 0 {
				continue
			}
			hits = append(hits, hit{ProjectURL: base, Tables: tables, ProbeURL: probeURL})
			break // one anon key per URL is enough
		}
	}

	status := finding.StateGood
	ev := finding.Evidence{
		"Host":         sc.TargetHost,
		"URLsChecked":  len(projectURLs),
	}
	if len(hits) > 0 {
		status = finding.StateWarn
		ev["Hits"] = hits
		ev["URL"] = hits[0].ProbeURL
		ev["ProjectURL"] = hits[0].ProjectURL
		ev["TableCount"] = len(hits[0].Tables)
		ev["Tables"] = hits[0].Tables
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.Conclude(f, unanswered), nil
}

// extractSupabaseCreds walks the home HTML + asset graph for Supabase
// project URLs and JWT-shaped strings whose payload decodes to an anon role.
// We don't try to pair them — the check tests each URL against each anon
// key found.
func extractSupabaseCreds(ctx context.Context, sc *scancore.ScanContext) (urls, anonKeys []string) {
	if sc.Recon == nil {
		return nil, nil
	}
	seenURL := map[string]bool{}
	seenKey := map[string]bool{}
	scan := func(body []byte) {
		for _, m := range reSupabaseURL.FindAll(body, -1) {
			u := string(m)
			if seenURL[u] {
				continue
			}
			seenURL[u] = true
			urls = append(urls, u)
		}
		for _, m := range reSupabaseAnonJWT.FindAll(body, -1) {
			j := string(m)
			if seenKey[j] {
				continue
			}
			if !isAnonRoleJWT(j) {
				continue
			}
			seenKey[j] = true
			anonKeys = append(anonKeys, j)
		}
	}
	for _, h := range sc.Recon.HTTP.Home {
		if h == nil || h.URL == "" {
			continue
		}
		if resp, err := sc.HTTP.Get(ctx, h.URL); err == nil && resp != nil {
			scan(resp.Body)
		}
	}
	if sc.Recon.Assets != nil {
		for _, a := range sc.Recon.Assets.All {
			if a.FetchError != "" || len(a.Body) == 0 {
				continue
			}
			scan(a.Body)
		}
	}
	return urls, anonKeys
}

// isAnonRoleJWT decodes a JWT payload and returns true if the `role` claim
// is `anon`. We use base64url with padding-permissive decode because some
// JWTs ship without padding.
func isAnonRoleJWT(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	pad := func(s string) string {
		switch len(s) % 4 {
		case 2:
			return s + "=="
		case 3:
			return s + "="
		}
		return s
	}
	payload := pad(parts[1])
	// Use the encoder that handles either padded or unpadded base64url.
	raw, err := decodeBase64URLAny(payload)
	if err != nil {
		return false
	}
	var claims struct {
		Role string `json:"role"`
		Iss  string `json:"iss"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return false
	}
	return claims.Role == "anon" &&
		(strings.Contains(claims.Iss, "supabase") || strings.Contains(claims.Iss, ""))
}

// decodeBase64URLAny tries URL-safe then standard base64 so we handle JWTs
// with or without `=` padding.
func decodeBase64URLAny(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// probeSupabaseSchema issues `GET <base>/rest/v1/?apikey=<anon>&Accept=*` and
// inspects the response. PostgREST returns 200 + an OpenAPI doc when the
// anon role has any schema-introspection grants. We parse a tiny subset of
// the response to extract table names for evidence. No tables means the schema
// is closed only if answered is true.
func probeSupabaseSchema(ctx context.Context, hc *http.Client, base, anon string) (tables []string, probeURL string, answered bool) {
	probe := strings.TrimSuffix(base, "/") + "/rest/v1/?apikey=" + anon
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probe, nil)
	if err != nil {
		return nil, "", false
	}
	req.Header.Set("apikey", anon)
	req.Header.Set("Accept", "application/openapi+json")
	req.Header.Set("User-Agent", "spar/0.1")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, "", false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if resp.StatusCode != 200 {
		return nil, "", httpclient.AnsweredStatus(resp.StatusCode)
	}
	var doc struct {
		Paths map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, "", false
	}
	if len(doc.Paths) <= 1 {
		// `/` alone is the schema root; we need to see at least one table.
		return nil, "", true
	}
	tables = make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		t := strings.TrimPrefix(p, "/")
		t = strings.TrimSuffix(t, "/")
		if t == "" || t == "/" {
			continue
		}
		tables = append(tables, t)
	}
	return tables, probe, true
}
