package recon

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"sync"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"

	"github.com/swiftmade/spar/scanner/internal/httpclient"
)

// detectInput is the bundle of pre-parsed signals every detector receives.
// It's built once from the home page and reused across detectors so we don't
// re-parse the HTML N times.
type detectInput struct {
	homeURL    string
	body       []byte
	bodyLower  string // lower-cased view for cheap substring checks
	server     string
	xPoweredBy string
	generator  string
	headers    map[string]string
	setCookies []string
	cookieNames []string
	scriptSrcs []string
	linkHrefs  []string
	allURLs    []string // scriptSrcs + linkHrefs, deduped, lower-cased
}

// detectFingerprint runs every registered detector against the home page
// response and assembles a Fingerprint.
func detectFingerprint(ctx context.Context, client *httpclient.Client, info *HTTPInfo) Fingerprint {
	fp := Fingerprint{}

	home := info.HomePage()
	// A page that denies us can still name its software (Jenkins does), and
	// what is detected here only adds checks.
	for _, scheme := range []string{"https", "http"} {
		if h := info.Home[scheme]; home == nil && h != nil && h.Forbidden {
			home = h
		}
	}
	if home == nil {
		return fp
	}

	fp.Server = home.Headers["Server"]
	fp.XPoweredBy = home.Headers["X-Powered-By"]

	// Read the actual body bytes from the http client cache (no refetch).
	var body []byte
	if resp, err := client.Get(ctx, home.URL); err == nil && resp != nil {
		body = resp.Body
	}

	// Generator: a high-confidence signal, surfaced as its own raw field too.
	fp.Generator = extractGenerator(body)

	// Build the input bundle once.
	cookieNames := make([]string, 0, len(home.SetCookies))
	for _, c := range home.SetCookies {
		if n := cookieName(c); n != "" {
			cookieNames = append(cookieNames, n)
		}
	}
	scriptSrcs := extractScriptSrcs(body)
	linkHrefs := extractLinkHrefs(body)
	all := append([]string{}, scriptSrcs...)
	all = append(all, linkHrefs...)
	for i, s := range all {
		all[i] = strings.ToLower(s)
	}
	in := &detectInput{
		homeURL:    home.URL,
		body:       body,
		bodyLower:  strings.ToLower(string(body)),
		server:     fp.Server,
		xPoweredBy: fp.XPoweredBy,
		generator:  fp.Generator,
		headers:    home.Headers,
		setCookies: home.SetCookies,
		cookieNames: cookieNames,
		scriptSrcs: scriptSrcs,
		linkHrefs:  linkHrefs,
		allURLs:    all,
	}

	// Run wappalyzer (the heavy lifter — ~3000 signatures). We dedupe by
	// canonical Name and merge evidence.
	byName := map[string]*Technology{}
	for _, t := range runWappalyzer(in) {
		t := t
		merge(byName, &t)
	}

	// Stable order: alphabetical by Name.
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	// Sort to keep snapshot/JSON stable.
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if names[j] < names[i] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}
	for _, n := range names {
		fp.Technologies = append(fp.Technologies, *byName[n])
		fp.Stacks = append(fp.Stacks, n)
	}

	// Capture a few hint slices for the snapshot panel (transparency).
	for _, name := range cookieNames {
		if isInterestingCookie(name) {
			fp.CookieHints = append(fp.CookieHints, name)
		}
	}
	for _, src := range scriptSrcs {
		if isInterestingAsset(src) {
			fp.AssetHints = append(fp.AssetHints, src)
		}
	}

	// One-off: Next.js build ID is useful to other recon consumers, surface it.
	if id := extractNextBuildID(body); id != "" {
		fp.NextBuildID = id
	}

	return fp
}

// merge coalesces a detected Technology into the by-name map. First match
// wins for category; confidence is bumped to confirmed when any signal
// confirms; evidence accumulates; version takes the first non-empty.
func merge(byName map[string]*Technology, t *Technology) {
	if existing, ok := byName[t.Name]; ok {
		if existing.Confidence != ConfidenceConfirmed && t.Confidence == ConfidenceConfirmed {
			existing.Confidence = ConfidenceConfirmed
		}
		if existing.Version == "" {
			existing.Version = t.Version
		}
		if existing.Category == "" {
			existing.Category = t.Category
		}
		existing.Evidence = append(existing.Evidence, t.Evidence...)
		return
	}
	copied := *t
	byName[t.Name] = &copied
}

// ---- helpers shared with detectors ---------------------------------------

var (
	reGenerator   = regexp.MustCompile(`(?i)<meta\s+[^>]*name=["']?generator["']?[^>]*content=["']([^"'>]+)["']`)
	reScriptSrc   = regexp.MustCompile(`(?i)<script[^>]*\ssrc=["']([^"']+)["']`)
	reLinkHref    = regexp.MustCompile(`(?i)<link[^>]*\shref=["']([^"']+)["']`)
	reNextBuildID = regexp.MustCompile(`"buildId"\s*:\s*"([^"]+)"`)
)

func extractGenerator(body []byte) string {
	m := reGenerator.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	return string(m[1])
}

func extractScriptSrcs(body []byte) []string {
	matches := reScriptSrc.FindAllSubmatch(body, -1)
	out := make([]string, 0, len(matches))
	seen := map[string]bool{}
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		s := string(m[1])
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func extractLinkHrefs(body []byte) []string {
	matches := reLinkHref.FindAllSubmatch(body, -1)
	out := make([]string, 0, len(matches))
	seen := map[string]bool{}
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		s := string(m[1])
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func extractNextBuildID(body []byte) string {
	if !strings.Contains(string(body), "__NEXT_DATA__") {
		return ""
	}
	m := reNextBuildID.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	return string(m[1])
}

func cookieName(setCookie string) string {
	if i := strings.IndexByte(setCookie, '='); i > 0 {
		return strings.TrimSpace(setCookie[:i])
	}
	return ""
}

// isInterestingCookie / isInterestingAsset are loose "worth showing in the
// snapshot panel" filters. They're not used for finding gating.
func isInterestingCookie(name string) bool {
	low := strings.ToLower(name)
	prefixes := []string{"wp_", "wordpress_", "phpsessid", "laravel_", "next-auth", "__secure-next-auth", "_shopify", "xsrf-token", "ci_session", "django_session", "csrftoken", "_rails", "asp.net_sessionid"}
	for _, p := range prefixes {
		if strings.HasPrefix(low, p) || low == p {
			return true
		}
	}
	return false
}

func isInterestingAsset(src string) bool {
	low := strings.ToLower(src)
	for _, s := range []string{"/_next/static/", "/_nuxt/", "/wp-content/", "/wp-includes/", "/sites/default/files/", "/media/jui/", "/_astro/", "/_app/immutable/", "/static/version", "/build/assets/"} {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

// ---- wappalyzer adapter --------------------------------------------------

// wappalyzerClient is initialized once at first use and reused — loading the
// embedded signature DB is non-trivial (~3000 technologies, several MB of
// patterns to compile).
var (
	wappalyzerOnce   sync.Once
	wappalyzerInst   *wappalyzer.Wappalyze
	wappalyzerInitOK bool
)

func getWappalyzer() *wappalyzer.Wappalyze {
	wappalyzerOnce.Do(func() {
		w, err := wappalyzer.New()
		if err == nil {
			wappalyzerInst = w
			wappalyzerInitOK = true
		}
	})
	if !wappalyzerInitOK {
		return nil
	}
	return wappalyzerInst
}

// runWappalyzer fingerprints the home response and returns one Technology per
// detected tech, with category mapped to our TechCategory enum. Versions
// extracted by wappalyzer (when present) are surfaced.
func runWappalyzer(in *detectInput) []Technology {
	w := getWappalyzer()
	if w == nil {
		return nil
	}
	// wappalyzer wants net/http.Header (map[string][]string), not our
	// pre-flattened map[string]string. Reconstruct.
	hdr := http.Header{}
	for k, v := range in.headers {
		hdr[k] = []string{v}
	}
	// Set-Cookie isn't in the flat headers map (we kept the originals in
	// setCookies); wappalyzer relies on it for many CMS / backend signals.
	if len(in.setCookies) > 0 {
		hdr["Set-Cookie"] = in.setCookies
	}

	matches := w.FingerprintWithInfo(hdr, in.body)

	out := make([]Technology, 0, len(matches))
	for key, info := range matches {
		name, version := splitWappalyzerKey(key)
		if name == "" {
			continue
		}
		cat := pickCategory(info.Categories)
		out = append(out, Technology{
			Name:       canonicalName(name),
			Display:    name,
			Category:   cat,
			Version:    version,
			Confidence: ConfidenceConfirmed,
			Evidence:   []string{"wappalyzer: " + strings.Join(info.Categories, ", ")},
		})
	}
	return out
}

// splitWappalyzerKey takes a "Name:Version" or "Name" key and returns the
// pair. wappalyzer formats version-less hits as just the name.
func splitWappalyzerKey(k string) (name, version string) {
	if i := strings.LastIndex(k, ":"); i > 0 {
		return k[:i], k[i+1:]
	}
	return k, ""
}

// canonicalName turns wappalyzer's display name into our lowercase stable
// identifier used for pack-gating (apps.PacksFor). "Next.js" → "next.js",
// "WordPress" → "wordpress", etc. We deliberately don't strip punctuation
// because apps.PacksFor's Stack values use these forms.
func canonicalName(display string) string {
	n := strings.ToLower(display)
	switch n {
	case "next.js":
		return "next.js"
	case "nuxt.js":
		return "nuxt"
	case "vue.js":
		return "vue"
	}
	return n
}

// pickCategory chooses the most specific TechCategory match from wappalyzer's
// list of category strings. Wappalyzer can return several (e.g. "CMS" +
// "Ecommerce"); we prefer the more specific one.
func pickCategory(cats []string) TechCategory {
	for _, c := range cats {
		if mapped := mapWappalyzerCategory(c); mapped != "" {
			return mapped
		}
	}
	return ""
}

// mapWappalyzerCategory maps wappalyzer's documented category names to our
// internal TechCategory enum. Anything we don't explicitly handle returns ""
// so the result is omitted (instead of polluting the report with a fake
// "other" bucket).
func mapWappalyzerCategory(c string) TechCategory {
	switch c {
	case "CMS":
		return CategoryCMS
	case "Ecommerce":
		return CategoryEcommerce
	case "Static site generator":
		return CategoryMetaFramework
	case "JavaScript frameworks":
		return CategoryFrontendFramework
	case "Web frameworks":
		return CategoryBackendFramework
	case "JavaScript libraries":
		return CategoryJSLibrary
	case "UI frameworks":
		return CategoryCSSFramework
	case "Web servers", "Reverse proxies":
		return CategoryWebServer
	case "CDN":
		return CategoryCDN
	case "PaaS", "Hosting":
		return CategoryHosting
	case "Build CI systems", "Webpack loaders", "Build tools":
		return CategoryBuildTool
	case "Analytics":
		return CategoryAnalytics
	case "Tag managers":
		return CategoryTagManager
	case "Authentication":
		return CategoryAuth
	case "Payment processors":
		return CategoryPayment
	case "Programming languages":
		return CategoryRuntime
	}
	return ""
}
