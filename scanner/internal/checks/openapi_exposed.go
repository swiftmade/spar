package checks

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// openAPIExposed probes the canonical paths where Swagger UI / OpenAPI
// specs / GraphiQL / Redoc tend to live. The check distinguishes:
//
//   - Public API docs (Stripe-like) — info. We can't tell from outside
//     whether docs are intentional, so we surface for the user to dismiss.
//   - Docs that include obviously-internal endpoints (`/admin/*`,
//     `/internal/*`, `/_private/*`, `/debug/*`) — bad. Public API docs
//     don't ship admin routes; if we see one, the docs are leaked.
//
// We probe both the UI paths (`/swagger`, `/redoc`, `/graphiql`) and the
// raw-spec paths (`/openapi.json`, `/v3/api-docs`) — the latter lets us
// parse paths for the bad-vs-info classification.
type openAPIExposed struct{}

func (openAPIExposed) ID() string   { return "exposure.openapi-docs" }
func (openAPIExposed) Name() string { return "OpenAPI / Swagger / GraphiQL docs exposed" }

// openAPICandidates pair a path with what to expect — UI HTML or raw spec.
var openAPICandidates = []struct {
	path string
	kind openAPIKind
}{
	{"/swagger", openAPIKindUI},
	{"/swagger-ui", openAPIKindUI},
	{"/swagger/ui", openAPIKindUI},
	{"/swagger/index.html", openAPIKindUI},
	{"/api/docs", openAPIKindUI},
	{"/api-docs", openAPIKindUI},
	{"/docs", openAPIKindUI},
	{"/redoc", openAPIKindUI},
	{"/openapi.json", openAPIKindSpec},
	{"/openapi.yaml", openAPIKindSpec},
	{"/swagger.json", openAPIKindSpec},
	{"/swagger.yaml", openAPIKindSpec},
	{"/v2/api-docs", openAPIKindSpec},
	{"/v3/api-docs", openAPIKindSpec},
	{"/graphiql", openAPIKindUI},
	{"/playground", openAPIKindUI},
	{"/__/playground", openAPIKindUI},
}

type openAPIKind int

const (
	openAPIKindUI openAPIKind = iota
	openAPIKindSpec
)

func (c openAPIExposed) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	type hit struct {
		Path             string
		URL              string
		Status           int
		Kind             string   // "UI" or "Spec"
		InternalPaths    []string // populated for spec hits only
		EndpointCount    int
	}
	var hits []hit

	for _, cand := range openAPICandidates {
		url := sc.TargetURL() + cand.path
		resp, err := sc.HTTP.Get(ctx, url)
		if err != nil || resp == nil || resp.FetchError != nil {
			continue
		}
		if resp.Status < 200 || resp.Status >= 300 {
			continue
		}
		ct := ""
		if resp.Header != nil {
			ct = strings.ToLower(resp.Header.Get("Content-Type"))
		}

		switch cand.kind {
		case openAPIKindUI:
			if !looksLikeAPIDocsUI(resp.Body, ct) {
				continue
			}
			hits = append(hits, hit{
				Path: cand.path, URL: url, Status: resp.Status, Kind: "UI",
			})
		case openAPIKindSpec:
			endpoints, internal := parseOpenAPISpec(resp.Body, ct)
			if endpoints == 0 {
				continue
			}
			hits = append(hits, hit{
				Path:          cand.path,
				URL:           url,
				Status:        resp.Status,
				Kind:          "Spec",
				EndpointCount: endpoints,
				InternalPaths: internal,
			})
		}
	}

	if len(hits) == 0 {
		f, err := sc.Catalog.Render(c.ID(), finding.StateGood, finding.Evidence{
			"Host":       sc.TargetHost,
			"Candidates": len(openAPICandidates),
		})
		if err != nil {
			return scancore.CheckResult{}, err
		}
		f.CheckID = c.ID()
		return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
	}

	// Decide status: bad if any spec hit contained internal-shaped paths,
	// info otherwise (docs found, intent unknown).
	status := finding.StateInfo
	for _, h := range hits {
		if len(h.InternalPaths) > 0 {
			status = finding.StateBad
			break
		}
	}

	ev := finding.Evidence{
		"Host":  sc.TargetHost,
		"Hits":  hits,
		"URL":   hits[0].URL,
		"Path":  hits[0].Path,
	}
	if status == finding.StateBad {
		var internalAll []string
		for _, h := range hits {
			internalAll = append(internalAll, h.InternalPaths...)
		}
		ev["InternalPaths"] = internalAll
		ev["InternalCount"] = len(internalAll)
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

// looksLikeAPIDocsUI recognizes Swagger UI / Redoc / GraphiQL via body
// signatures. A 200 HTML response alone isn't enough — most SPAs return
// 200 HTML for unknown paths.
func looksLikeAPIDocsUI(body []byte, _ string) bool {
	if len(body) > 64*1024 {
		body = body[:64*1024]
	}
	s := string(body)
	return strings.Contains(s, "swagger-ui") ||
		strings.Contains(s, "SwaggerUIBundle") ||
		strings.Contains(s, "swagger-ui.css") ||
		strings.Contains(s, "redoc") && strings.Contains(s, "spec-url") ||
		strings.Contains(s, "<redoc ") ||
		strings.Contains(s, "graphiql") ||
		strings.Contains(s, "GraphQLPlayground") ||
		strings.Contains(s, "playground-html")
}

// parseOpenAPISpec parses an OpenAPI / Swagger JSON document and returns
// (endpointCount, internalPaths). Only JSON content-type is handled here —
// YAML would need a separate parser and is rarely served.
func parseOpenAPISpec(body []byte, ct string) (int, []string) {
	if !strings.Contains(ct, "json") {
		return 0, nil
	}
	if len(body) > 1*1024*1024 {
		// Cap at 1 MiB — anything larger is either malformed or trying to
		// abuse the parser. Most real specs are 50–500 KiB.
		body = body[:1*1024*1024]
	}
	var doc struct {
		Swagger string                 `json:"swagger"`
		OpenAPI string                 `json:"openapi"`
		Paths   map[string]interface{} `json:"paths"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return 0, nil
	}
	if doc.Swagger == "" && doc.OpenAPI == "" {
		// Some valid JSON, but not an OpenAPI / Swagger doc.
		return 0, nil
	}
	endpoints := len(doc.Paths)
	if endpoints == 0 {
		return 0, nil
	}
	var internal []string
	for p := range doc.Paths {
		if isInternalShapedPath(p) {
			internal = append(internal, p)
		}
	}
	return endpoints, internal
}

func isInternalShapedPath(p string) bool {
	low := strings.ToLower(p)
	for _, needle := range []string{
		"/admin",
		"/_admin",
		"/internal",
		"/_internal",
		"/private",
		"/_private",
		"/debug",
		"/_debug",
		"/system",
		"/_system",
		"/management",
		"/staff",
		"/sudo",
	} {
		if strings.HasPrefix(low, needle) || strings.Contains(low, needle+"/") {
			return true
		}
	}
	return false
}
