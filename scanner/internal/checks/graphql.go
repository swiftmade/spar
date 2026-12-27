package checks

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// graphqlIntrospection probes the standard GraphQL endpoint paths with a
// GET-style introspection query (`?query={__schema{...}}`). The check is
// self-gating — if no probed endpoint returns a GraphQL-shaped response,
// we skip silently. That keeps the check from emitting findings on every
// non-GraphQL site.
//
// Per ground rule #8 we don't POST mutating requests; introspection is
// read-only by design, and most modern GraphQL servers accept the query
// over GET as well.
type graphqlIntrospection struct{}

func (graphqlIntrospection) ID() string   { return "graphql.introspection" }
func (graphqlIntrospection) Name() string { return "GraphQL introspection" }

var graphqlCandidatePaths = []string{
	"/graphql",
	"/api/graphql",
	"/v1/graphql",
	"/v2/graphql",
	"/query",
	"/api/query",
	"/graphql/v1",
}

const graphqlIntrospectionQuery = `{__schema{types{name kind}}}`

func (c graphqlIntrospection) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	type endpointVerdict struct {
		URL          string
		Status       int
		Introspected bool // true = schema returned; false = endpoint exists but introspection blocked
		TypeCount    int
		BodyPreview  string
	}
	var verdicts []endpointVerdict
	var unanswered []string

	for _, path := range graphqlCandidatePaths {
		probe := sc.TargetURL() + path + "?query=" + url.QueryEscape(graphqlIntrospectionQuery)
		resp, err := sc.HTTP.Get(ctx, probe)
		if err != nil || !resp.Answered() {
			unanswered = append(unanswered, path)
			continue
		}
		// Accept 200 + 400 — a GraphQL server that denies introspection
		// often answers 400 with a `Cannot query field __schema` error.
		// Anything else (404, 405, etc.) means "not a GraphQL endpoint".
		if resp.Status != 200 && resp.Status != 400 {
			continue
		}
		ct := ""
		if resp.Header != nil {
			ct = strings.ToLower(resp.Header.Get("Content-Type"))
		}
		if !strings.Contains(ct, "json") {
			continue
		}
		verdict := classifyGraphQLResponse(resp.Body)
		if verdict == graphqlNotGraphQL {
			continue
		}
		ev := endpointVerdict{
			URL:         probe,
			Status:      resp.Status,
			BodyPreview: previewBody(resp.Body, 200),
		}
		switch verdict {
		case graphqlIntrospectionOpen:
			ev.Introspected = true
			ev.TypeCount = countGraphQLTypes(resp.Body)
		case graphqlIntrospectionBlocked:
			ev.Introspected = false
		}
		verdicts = append(verdicts, ev)
	}

	if len(verdicts) == 0 && len(unanswered) > 0 {
		return scancore.Incomplete(nil, unanswered), nil
	}
	if len(verdicts) == 0 {
		// No GraphQL endpoint found — skip silently. The no-noise policy
		// applies: don't emit a `good` finding for "this isn't a
		// GraphQL site," because that's true of most of the web.
		return scancore.CheckResult{Skipped: true, SkipReason: "no GraphQL endpoint detected"}, nil
	}

	anyOpen := false
	for _, v := range verdicts {
		if v.Introspected {
			anyOpen = true
			break
		}
	}

	ev := finding.Evidence{
		"Host":      sc.TargetHost,
		"Endpoints": verdicts,
	}
	status := finding.StateGood
	if anyOpen {
		status = finding.StateBad
		for _, v := range verdicts {
			if v.Introspected {
				ev["URL"] = v.URL
				ev["TypeCount"] = v.TypeCount
				ev["BodyPreview"] = v.BodyPreview
				break
			}
		}
	} else {
		// Endpoint exists but introspection blocked.
		ev["URL"] = verdicts[0].URL
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.Conclude(f, unanswered), nil
}

type graphqlVerdict int

const (
	graphqlNotGraphQL graphqlVerdict = iota
	graphqlIntrospectionOpen
	graphqlIntrospectionBlocked
)

// classifyGraphQLResponse looks at the JSON body to decide whether the
// endpoint is GraphQL at all and, if so, whether it returned a schema.
func classifyGraphQLResponse(body []byte) graphqlVerdict {
	var parsed struct {
		Data struct {
			Schema *struct {
				Types []map[string]any `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return graphqlNotGraphQL
	}
	if parsed.Data.Schema != nil && len(parsed.Data.Schema.Types) > 0 {
		return graphqlIntrospectionOpen
	}
	// Look for the canonical "introspection disabled" error texts. These
	// strings are stable across the major GraphQL servers (graphql-js,
	// gqlgen, async-graphql, Apollo Server, Hasura, etc.).
	for _, e := range parsed.Errors {
		msg := strings.ToLower(e.Message)
		if strings.Contains(msg, "__schema") ||
			strings.Contains(msg, "introspection") ||
			strings.Contains(msg, "cannot query field") {
			return graphqlIntrospectionBlocked
		}
	}
	return graphqlNotGraphQL
}

func countGraphQLTypes(body []byte) int {
	var parsed struct {
		Data struct {
			Schema struct {
				Types []map[string]any `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return 0
	}
	return len(parsed.Data.Schema.Types)
}
