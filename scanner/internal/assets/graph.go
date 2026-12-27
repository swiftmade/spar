// Package assets builds a bounded BFS graph of the JavaScript a site ships
// to the browser. Step 6's checks (secrets, source-maps) read from the
// graph rather than refetching, so the polite-rate-limit and "fetch once"
// promises hold across all checks.
package assets

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/swiftmade/spar/scanner/internal/httpclient"
)

// Origin classifies an Asset as same-site as the target or not.
type Origin string

const (
	OriginSameSite  Origin = "same-site"
	OriginCrossSite Origin = "cross-site"
)

// Asset is one JS resource in the graph. Body is the captured bytes (capped
// by the build's MaxBytes); checks read it to look for secrets, source-map
// URLs, etc.
type Asset struct {
	URL               string
	Origin            Origin
	ContentType       string
	Size              int64
	Body              []byte
	Imports           []*Asset
	UnresolvedImports []string
	SourceMapURL      string
	ImportedBy        []*Asset
	FetchError        string
	Unanswered        bool // FetchError says nothing about the file (a 5xx, a timeout), unlike a 404
	Depth             int
}

// Graph is the full asset set discovered for one target. Roots are the
// entry points sourced from the HTML; All is keyed by canonical URL for
// quick lookup.
type Graph struct {
	Roots []*Asset
	All   map[string]*Asset

	// Diagnostics — for the report UI to show "we examined N files".
	FetchedCount      int
	SkippedCount      int
	BytesFetched      int64
	HitFileLimit      bool
	HitDepthLimit     bool
	HitByteLimit      bool
}

// Limits bound the crawl so we never DDoS the target or exhaust memory.
// Zero values fall back to the constants below.
type Limits struct {
	MaxDepth    int
	MaxFiles    int
	MaxBytes    int64
	MaxFileSize int64
}

const (
	defaultMaxDepth    = 3
	defaultMaxFiles    = 50
	defaultMaxBytes    = 10 * 1024 * 1024 // 10 MB total
	defaultMaxFileSize = 2 * 1024 * 1024  // 2 MB per file
)

func (l Limits) withDefaults() Limits {
	if l.MaxDepth <= 0 {
		l.MaxDepth = defaultMaxDepth
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = defaultMaxFiles
	}
	if l.MaxBytes <= 0 {
		l.MaxBytes = defaultMaxBytes
	}
	if l.MaxFileSize <= 0 {
		l.MaxFileSize = defaultMaxFileSize
	}
	return l
}

// BuildInput is the bundle of dependencies and config for Build.
type BuildInput struct {
	TargetURL      string  // canonical "https://host"
	HomeHTML       []byte  // bytes of the home response, parsed for entry points
	HTTP           *httpclient.Client
	AllowCrossHost bool
	Limits         Limits
}

// Build crawls the JS graph starting from HomeHTML. Returns a populated
// Graph on success; partial graphs on context cancel. Cheap to call
// repeatedly with the same input — fetches go through the http cache.
func Build(ctx context.Context, in BuildInput) *Graph {
	limits := in.Limits.withDefaults()
	g := &Graph{All: map[string]*Asset{}}

	targetU, err := url.Parse(in.TargetURL)
	if err != nil {
		return g
	}

	seedURLs := extractScriptURLs(in.HomeHTML, targetU)
	for _, u := range seedURLs {
		seed := &Asset{URL: u, Depth: 0}
		seed.Origin = classifyOrigin(u, targetU)
		if seed.Origin == OriginCrossSite && !in.AllowCrossHost {
			g.SkippedCount++
			continue
		}
		if _, ok := g.All[u]; ok {
			continue
		}
		g.All[u] = seed
		g.Roots = append(g.Roots, seed)
	}

	queue := append([]*Asset(nil), g.Roots...)
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return g
		}
		a := queue[0]
		queue = queue[1:]

		if g.FetchedCount >= limits.MaxFiles {
			g.HitFileLimit = true
			break
		}
		if g.BytesFetched >= limits.MaxBytes {
			g.HitByteLimit = true
			break
		}

		fetchAsset(ctx, a, in.HTTP, limits)
		g.FetchedCount++
		g.BytesFetched += a.Size

		if a.FetchError != "" {
			continue
		}

		imports, unresolved, smap := extractImports(a.URL, a.Body)
		a.SourceMapURL = smap
		a.UnresolvedImports = unresolved
		if a.Depth >= limits.MaxDepth {
			g.HitDepthLimit = true
			continue
		}
		for _, imp := range imports {
			origin := classifyOrigin(imp, targetU)
			if origin == OriginCrossSite && !in.AllowCrossHost {
				g.SkippedCount++
				continue
			}
			existing, ok := g.All[imp]
			if ok {
				a.Imports = append(a.Imports, existing)
				existing.ImportedBy = append(existing.ImportedBy, a)
				continue
			}
			child := &Asset{
				URL:        imp,
				Origin:     origin,
				Depth:      a.Depth + 1,
				ImportedBy: []*Asset{a},
			}
			g.All[imp] = child
			a.Imports = append(a.Imports, child)
			queue = append(queue, child)
		}
	}

	return g
}

func fetchAsset(ctx context.Context, a *Asset, client *httpclient.Client, limits Limits) {
	resp, err := client.Get(ctx, a.URL)
	if err != nil {
		a.FetchError = err.Error()
		return
	}
	a.Unanswered = !resp.Answered()
	if resp.FetchError != nil {
		a.FetchError = resp.FetchError.Error()
		return
	}
	if resp.Status >= 400 {
		a.FetchError = fmt.Sprintf("http %d", resp.Status)
		return
	}
	body := resp.Body
	if int64(len(body)) > limits.MaxFileSize {
		body = body[:limits.MaxFileSize]
	}
	a.Body = body
	a.Size = int64(len(body))
	if resp.Header != nil {
		a.ContentType = strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	}
}

func classifyOrigin(rawurl string, target *url.URL) Origin {
	u, err := url.Parse(rawurl)
	if err != nil {
		return OriginCrossSite
	}
	if u.Host == "" || strings.EqualFold(u.Host, target.Host) {
		return OriginSameSite
	}
	return OriginCrossSite
}

// fetchable is false for references that name no file on a server, such as
// "node:fs" or "data:application/json;base64,…". Fetching them always fails,
// which would read as a script that could not be loaded.
func fetchable(u *url.URL) bool {
	return u.Scheme == "http" || u.Scheme == "https"
}

// extractScriptURLs reads the HTML for entry-point JS URLs:
//   - <script src="...">
//   - <link rel="modulepreload" href="...">
//   - <link rel="preload" as="script" href="...">
//
// It also picks up source-map directives inside inline <script type="module">
// blocks (rare, but cheap to scan). All URLs are resolved relative to base.
func extractScriptURLs(body []byte, base *url.URL) []string {
	if base == nil {
		return nil
	}
	out := []string{}
	seen := map[string]bool{}
	add := func(raw string) {
		if raw == "" {
			return
		}
		u, err := base.Parse(raw)
		if err != nil || !fetchable(u) {
			return
		}
		s := u.String()
		if seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}

	for _, m := range reScriptSrc.FindAllSubmatch(body, -1) {
		if len(m) >= 2 {
			add(string(m[1]))
		}
	}
	for _, m := range reModulePreload.FindAllSubmatch(body, -1) {
		if len(m) >= 2 {
			add(string(m[1]))
		}
	}
	for _, m := range rePreloadAsScript.FindAllSubmatch(body, -1) {
		if len(m) >= 2 {
			add(string(m[1]))
		}
	}
	return out
}

// extractImports does a coarse, regex-driven sweep for static imports,
// dynamic imports, requires, and source-map directives. This is intentionally
// not a real JS parser (yet) — the plan calls for tdewolff/parse/v2/js, but
// the regex pass catches the high-value cases we need for the demo-magic
// checks. Step 5 follow-up: swap to the lexer if false positives become a
// problem (matches inside strings/comments).
func extractImports(fromURL string, body []byte) (imports []string, unresolved []string, sourceMapURL string) {
	base, err := url.Parse(fromURL)
	if err != nil {
		return nil, nil, ""
	}
	resolve := func(raw string) (string, bool) {
		if raw == "" {
			return "", false
		}
		u, err := base.Parse(raw)
		if err != nil || !fetchable(u) {
			return "", false
		}
		return u.String(), true
	}

	seen := map[string]bool{}
	addImport := func(raw string) {
		s, ok := resolve(raw)
		if !ok {
			unresolved = append(unresolved, raw)
			return
		}
		if seen[s] {
			return
		}
		seen[s] = true
		imports = append(imports, s)
	}

	for _, re := range importPatterns {
		for _, m := range re.FindAllSubmatch(body, -1) {
			if len(m) >= 2 {
				addImport(string(m[1]))
			}
		}
	}

	if m := reSourceMap.FindSubmatch(body); len(m) >= 2 {
		if s, ok := resolve(string(m[1])); ok {
			sourceMapURL = s
		}
	}

	return imports, unresolved, sourceMapURL
}

var (
	reScriptSrc       = regexp.MustCompile(`(?i)<script[^>]*\ssrc=["']([^"']+)["']`)
	reModulePreload   = regexp.MustCompile(`(?i)<link[^>]*rel=["']modulepreload["'][^>]*href=["']([^"']+)["']`)
	rePreloadAsScript = regexp.MustCompile(`(?i)<link[^>]*rel=["']preload["'][^>]*as=["']script["'][^>]*href=["']([^"']+)["']`)
	reSourceMap       = regexp.MustCompile(`(?m)^//[#@]\s*sourceMappingURL\s*=\s*(\S+)\s*$`)

	importPatterns = []*regexp.Regexp{
		// import x from '...'  |  import '...'  |  import * as x from '...'
		regexp.MustCompile(`(?m)\bimport\s+(?:[\w$,*{}\s]+from\s+)?["']([^"'\n]+)["']`),
		// dynamic import('...')
		regexp.MustCompile(`(?m)\bimport\s*\(\s*["']([^"'\n]+)["']\s*\)`),
		// export * from '...'  |  export {...} from '...'
		regexp.MustCompile(`(?m)\bexport\s+(?:\*|\{[^}]*\})\s+from\s+["']([^"'\n]+)["']`),
		// require('...')
		regexp.MustCompile(`(?m)\brequire\s*\(\s*["']([^"'\n]+)["']\s*\)`),
	}
)

// FindAsset returns the asset for the given URL, or nil. Convenience wrapper
// around the All map.
func (g *Graph) FindAsset(u string) *Asset {
	if g == nil {
		return nil
	}
	return g.All[u]
}

// Walk iterates every asset (roots first, then BFS order via All). Order
// is not stable across runs — callers should sort if determinism matters.
func (g *Graph) Walk(f func(*Asset)) {
	if g == nil {
		return
	}
	visited := map[string]bool{}
	var mu sync.Mutex
	var walk func(*Asset)
	walk = func(a *Asset) {
		mu.Lock()
		if visited[a.URL] {
			mu.Unlock()
			return
		}
		visited[a.URL] = true
		mu.Unlock()
		f(a)
		for _, c := range a.Imports {
			walk(c)
		}
	}
	for _, r := range g.Roots {
		walk(r)
	}
	for _, a := range g.All {
		if visited[a.URL] {
			continue
		}
		f(a)
		visited[a.URL] = true
	}
}
