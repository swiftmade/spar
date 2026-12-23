package apps

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

func wordpressChecks() []scancore.Check {
	return []scancore.Check{
		&wpUserEnum{},
		&wpXMLRPC{},
		wpReadmeHTML,
		wpDebugLog,
		wpConfigBackup,
		&wpUploadsListing{},
	}
}

// wpUserEnum probes the WordPress REST API user endpoint. By default WP
// exposes /wp-json/wp/v2/users which lists every author (and sometimes more)
// with usernames + slugs — perfect input for credential-stuffing attacks.
// A correctly hardened site returns 401/403 or has the route disabled.
type wpUserEnum struct{}

func (wpUserEnum) ID() string   { return "wordpress.user-enum" }
func (wpUserEnum) Name() string { return "WordPress user enumeration via /wp-json" }

func (c wpUserEnum) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	url := sc.TargetURL() + "/wp-json/wp/v2/users"
	resp, err := sc.HTTP.Get(ctx, url)
	if err != nil || resp == nil || resp.FetchError != nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "fetch failed"}, nil
	}

	status := finding.StateGood
	ev := finding.Evidence{
		"Host":   sc.TargetHost,
		"URL":    url,
		"Status": resp.Status,
	}

	if resp.Status >= 200 && resp.Status < 300 && looksLikeUserArray(resp.Body) {
		status = finding.StateBad
		names := extractUserNames(resp.Body, 10)
		ev["UserCount"] = len(names)
		ev["UserNames"] = names
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

func looksLikeUserArray(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) < 2 || trimmed[0] != '[' {
		return false
	}
	// Cheap signal: a wp-json user array contains "slug" or "name" fields.
	return bytes.Contains(body, []byte(`"slug"`)) || bytes.Contains(body, []byte(`"name"`))
}

func extractUserNames(body []byte, max int) []string {
	var users []map[string]any
	if err := json.Unmarshal(body, &users); err != nil {
		return nil
	}
	out := make([]string, 0, len(users))
	for _, u := range users {
		if len(out) >= max {
			break
		}
		slug, _ := u["slug"].(string)
		name, _ := u["name"].(string)
		switch {
		case slug != "" && name != "":
			out = append(out, slug+" ("+name+")")
		case slug != "":
			out = append(out, slug)
		case name != "":
			out = append(out, name)
		}
	}
	return out
}

// wpXMLRPC probes /xmlrpc.php. Even if it's reachable, the surface only
// matters when authenticated endpoints are accessible — but having the
// endpoint exposed at all enables brute-force amplification (system.multicall)
// and pingback abuse, so we surface it as a warn.
type wpXMLRPC struct{}

func (wpXMLRPC) ID() string   { return "wordpress.xmlrpc" }
func (wpXMLRPC) Name() string { return "WordPress XML-RPC reachable" }

func (c wpXMLRPC) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	url := sc.TargetURL() + "/xmlrpc.php"
	resp, err := sc.HTTP.Get(ctx, url)
	if err != nil || resp == nil || resp.FetchError != nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "fetch failed"}, nil
	}

	status := finding.StateGood
	ev := finding.Evidence{
		"Host":   sc.TargetHost,
		"URL":    url,
		"Status": resp.Status,
	}

	// WP's xmlrpc.php returns 405 to GET with the body "XML-RPC server accepts
	// POST requests only." Status 200 happens on some hosts. Either is enough
	// to know the endpoint is live.
	bodyHint := strings.Contains(strings.ToLower(string(resp.Body)), "xml-rpc")
	if (resp.Status == 200 || resp.Status == 405) && bodyHint {
		status = finding.StateWarn
		ev["BodyPreview"] = previewBody(resp.Body, 200)
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

// wpReadmeHTML probes /readme.html, which on a default WP install includes
// the WordPress version.
var wpReadmeHTML = scancore.PathProbe{
	CheckID:     "wordpress.readme-html",
	DisplayName: "WordPress readme.html exposed",
	Paths:       []string{"/readme.html"},
	MatchStatus: finding.StateWarn,
	Matcher: func(body []byte, _ string) bool {
		return strings.Contains(strings.ToLower(bodyHead(body)), "wordpress")
	},
	Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
		ev["Version"] = extractWPVersion(hits[0].Body)
	},
}

func extractWPVersion(body []byte) string {
	// Default readme.html has "Version <h1>WordPress X.Y.Z</h1>" or similar.
	// We look for the literal "Version " token, take what follows up to a tag.
	idx := bytes.Index(body, []byte("Version "))
	if idx < 0 {
		return ""
	}
	tail := body[idx+len("Version "):]
	end := bytes.IndexAny(tail, "<\n\r")
	if end < 0 || end > 32 {
		end = 16
	}
	return strings.TrimSpace(string(tail[:end]))
}

// wpDebugLog probes /wp-content/debug.log. WordPress writes to this file when
// WP_DEBUG_LOG is enabled in wp-config.php — a common development convenience
// that frequently makes it to production. The log contains PHP errors, file
// paths, SQL queries (sometimes with parameter values), and occasionally
// plaintext credentials from var_dump-style debugging.
// wpDebugLog probes /wp-content/debug.log for a PHP error log.
var wpDebugLog = scancore.PathProbe{
	CheckID:     "wordpress.debug-log",
	DisplayName: "WordPress debug.log publicly accessible",
	Paths:       []string{"/wp-content/debug.log"},
	Matcher: func(body []byte, _ string) bool {
		return looksLikePHPLog(body)
	},
	Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
		ev["BodyPreview"] = previewBody(hits[0].Body, 400)
		ev["LineCount"] = bytes.Count(hits[0].Body, []byte("\n"))
	},
}

// looksLikePHPLog returns true when the body looks like a PHP error log: a
// bracketed timestamp like `[12-Jan-2026 14:01:42 UTC]` plus one of the
// classic PHP error labels. Both are required — neither alone is conclusive
// (HTML pages quote dates; "PHP Notice" appears in tutorials).
func looksLikePHPLog(body []byte) bool {
	if len(body) > maxBodySnippet {
		body = body[:maxBodySnippet]
	}
	s := string(body)
	hasTimestamp := strings.Contains(s, "-20") && (strings.Contains(s, " UTC]") || strings.Contains(s, ":") && strings.Contains(s, "["))
	hasPHPLabel := strings.Contains(s, "PHP Notice") ||
		strings.Contains(s, "PHP Warning") ||
		strings.Contains(s, "PHP Fatal error") ||
		strings.Contains(s, "PHP Deprecated") ||
		strings.Contains(s, "Stack trace:") ||
		strings.Contains(s, "WordPress database error")
	return hasTimestamp && hasPHPLabel
}

// wpConfigBackup probes common backup variants of wp-config.php. Editors
// and SFTP clients drop these routinely; web servers serve them as text
// (since `.bak`, `.swp`, etc. aren't handled by PHP), revealing DB
// credentials and auth keys.
var wpConfigBackup = scancore.PathProbe{
	CheckID:     "wordpress.config-backup",
	DisplayName: "WordPress wp-config backup publicly accessible",
	Paths: []string{
		"/wp-config.php.bak",
		"/wp-config.php.swp",
		"/wp-config.php.save",
		"/wp-config.php~",
		"/wp-config.php.old",
		"/wp-config.txt",
		"/wp-config.bak",
		"/.wp-config.php.swp",
	},
	RejectContentTypes: []string{"html"},
	CollectAll:         true,
	Matcher: func(body []byte, _ string) bool {
		return looksLikeWPConfig(body)
	},
	Extract: probeHitsWithBodyPreview(240),
}

// looksLikeWPConfig matches the distinctive bits of a wp-config.php file. We
// require multiple signals — any one substring alone is too weak (the literal
// "DB_NAME" might appear in a how-to article served as HTML).
func looksLikeWPConfig(body []byte) bool {
	if len(body) > 32*1024 {
		body = body[:32*1024]
	}
	s := string(body)
	hits := 0
	for _, needle := range []string{
		"DB_NAME",
		"DB_USER",
		"DB_PASSWORD",
		"DB_HOST",
		"AUTH_KEY",
		"SECURE_AUTH_KEY",
		"LOGGED_IN_KEY",
		"NONCE_KEY",
		"$table_prefix",
		"ABSPATH",
		"wp-settings.php",
	} {
		if strings.Contains(s, needle) {
			hits++
		}
	}
	return hits >= 3
}

// wpUploadsListing probes /wp-content/uploads/ and /wp-content/plugins/ for
// directory listings. A listing of /plugins/ is the highest-value disclosure —
// it gives an attacker the precise list of installed plugins, which combined
// with version-stuck installs yields a CVE shopping list.
type wpUploadsListing struct{}

func (wpUploadsListing) ID() string   { return "wordpress.dir-listing" }
func (wpUploadsListing) Name() string { return "WordPress directory listing exposed" }

func (c wpUploadsListing) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	paths := []string{
		"/wp-content/uploads/",
		"/wp-content/plugins/",
		"/wp-content/themes/",
	}

	var hits []map[string]any
	for _, path := range paths {
		url := sc.TargetURL() + path
		resp, err := sc.HTTP.Get(ctx, url)
		if err != nil || resp == nil || resp.FetchError != nil {
			continue
		}
		if resp.Status < 200 || resp.Status >= 300 {
			continue
		}
		if !looksLikeDirListing(resp.Body) {
			continue
		}
		hits = append(hits, map[string]any{
			"Path":   path,
			"URL":    url,
			"Status": resp.Status,
			"Sample": extractDirSamples(resp.Body, 5),
		})
	}

	status := finding.StateGood
	ev := finding.Evidence{
		"Host":  sc.TargetHost,
		"Paths": paths,
	}
	if len(hits) > 0 {
		status = finding.StateBad
		ev["Hits"] = hits
		ev["URL"] = hits[0]["URL"]
		ev["Path"] = hits[0]["Path"]
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

// looksLikeDirListing recognizes the two common server-generated directory
// listing formats (Apache's autoindex and nginx's autoindex), plus a generic
// `<title>Index of </title>` signature that covers both.
func looksLikeDirListing(body []byte) bool {
	if len(body) > maxBodySnippet {
		body = body[:maxBodySnippet]
	}
	s := string(body)
	if strings.Contains(s, "<title>Index of") {
		return true
	}
	// Apache style.
	if strings.Contains(s, "<h1>Index of /") {
		return true
	}
	// nginx style with `autoindex on`.
	if strings.Contains(s, "<pre><a href=\"../\">../</a>") {
		return true
	}
	return false
}

// extractDirSamples pulls the first few anchor hrefs from a listing body so
// the report shows what's inside (e.g. plugin names) without dumping the
// whole listing.
func extractDirSamples(body []byte, n int) []string {
	if len(body) > 64*1024 {
		body = body[:64*1024]
	}
	s := string(body)
	out := []string{}
	for _, m := range reHref.FindAllStringSubmatch(s, -1) {
		if len(m) < 2 {
			continue
		}
		v := strings.TrimSpace(m[1])
		if v == "" || v == "../" || strings.HasPrefix(v, "?") || strings.HasPrefix(v, "#") {
			continue
		}
		out = append(out, v)
		if len(out) >= n {
			break
		}
	}
	return out
}

var reHref = regexp.MustCompile(`(?i)<a\s+href="([^"?#][^"]*)"`)
