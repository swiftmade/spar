package recon

import (
	"bytes"
	"context"
	"net/url"
	"path"
	"strings"

	"golang.org/x/net/html"

	"github.com/swiftmade/spar/scanner/internal/httpclient"
)

// CrawledPage is one page the crawler successfully fetched. Body is *not*
// stored on this struct — it lives in the httpclient response cache, keyed
// by URL. Checks that need the body call sc.HTTP.Get(URL) and pay no
// network cost (single-flight cache hit).
type CrawledPage struct {
	URL      string
	FinalURL string
	Status   int
	Depth    int
	LinksOut int // count of <a href> links we extracted from this page
}

// DiscoveredLink is one <a href> we found on a crawled page. Status is the
// HTTP status if any caller has fetched the URL by the time the crawl ends
// (the crawler itself probes a bounded subset). Status == 0 means "not
// probed". Internal == same registrable host as the scan target.
type DiscoveredLink struct {
	From     string // page that contained the link
	To       string // resolved absolute URL
	Status   int    // 0 = not probed
	Failure  string // transport-level failure, if any
	Internal bool
	Probed   bool // true once a check has filled in Status/Failure
}

// PageCrawl is the bundle the crawl phase populates. Pages includes the
// home page itself as Depth=0. Links is the deduped set of <a href>
// targets found across all pages.
type PageCrawl struct {
	Pages         []CrawledPage
	Links         []DiscoveredLink
	Unreached     []string // pages that failed to load; what they contain is unknown
	PageLimit     int
	DepthLimit    int
	HitPageLimit  bool
	HitDepthLimit bool
}

// PageCrawlOptions tunes the crawl. Zero values fall back to sensible
// defaults — typically the caller only sets PageLimit if it wants to
// override the floor of 10.
type PageCrawlOptions struct {
	PageLimit  int // hard cap on pages successfully fetched (default 10)
	DepthLimit int // hard cap on BFS depth from home (default 2)
}

const (
	defaultPageCrawlLimit = 10
	defaultPageCrawlDepth = 2
)

// crawlPages runs a bounded BFS starting from the home page. The caller
// passes the already-fetched home response so we don't refetch — we read
// its body from the httpclient cache.
//
// Same-host only by default (same registrable host, with `www.` collapsed),
// dedupes by canonical URL, skips obvious non-HTML and state-changing
// paths (logout, cart, admin). Stops when PageLimit or DepthLimit fires.
func crawlPages(ctx context.Context, http *httpclient.Client, targetURL string, opts PageCrawlOptions) *PageCrawl {
	if opts.PageLimit <= 0 {
		opts.PageLimit = defaultPageCrawlLimit
	}
	if opts.DepthLimit < 0 {
		opts.DepthLimit = defaultPageCrawlDepth
	}

	out := &PageCrawl{PageLimit: opts.PageLimit, DepthLimit: opts.DepthLimit}

	root, err := url.Parse(targetURL)
	if err != nil {
		return out
	}
	rootHostKey := canonHostKey(root.Host)

	type queued struct {
		url   string
		depth int
	}
	queue := []queued{{url: canonicalize(root), depth: 0}}
	pagesSeen := map[string]bool{}
	linksSeen := map[string]bool{} // dedupe Links by `from|to`
	var linkAccum []DiscoveredLink

	for len(queue) > 0 && len(out.Pages) < opts.PageLimit {
		// Pop front. We pop one-at-a-time so the depth boundary is exact.
		head := queue[0]
		queue = queue[1:]

		if pagesSeen[head.url] {
			continue
		}
		pagesSeen[head.url] = true

		if ctx.Err() != nil {
			return out
		}

		resp, err := http.Get(ctx, head.url)
		if err != nil {
			// Overall scan budget exhausted — every remaining fetch will
			// fail the same way. Stop instead of burning through the queue.
			if ctx.Err() != nil {
				return out
			}
			continue
		}
		if resp == nil || resp.FetchError != nil {
			if ctx.Err() != nil {
				return out
			}
			out.Unreached = append(out.Unreached, head.url)
			continue
		}

		page := CrawledPage{
			URL:    head.url,
			Status: resp.Status,
			Depth:  head.depth,
		}
		if resp.Final != nil {
			page.FinalURL = resp.Final.String()
		}

		// Only parse HTML for further BFS. Status check matters: a 301 that
		// redirected to a non-HTML target won't have body content we can
		// usefully parse. The httpclient caps body size already.
		if isHTML(resp.Header.Get("Content-Type")) && page.Status >= 200 && page.Status < 400 && len(resp.Body) > 0 {
			hrefs := extractHrefs(resp.Body)
			pageBase, _ := url.Parse(head.url)
			for _, href := range hrefs {
				abs := resolveLink(pageBase, href)
				if abs == "" {
					continue
				}
				absURL, err := url.Parse(abs)
				if err != nil {
					continue
				}
				// Drop CDN-injected infrastructure URLs. Cloudflare's
				// email-obfuscation feature, for example, rewrites
				// `mailto:` links at the HTML level into
				// `/cdn-cgi/l/email-protection#<fragment>` and decodes
				// them client-side. The bare path 404s — that's working
				// as designed, not a broken link.
				if isCDNInfrastructurePath(absURL) {
					continue
				}
				canon := canonicalize(absURL)
				internal := canonHostKey(absURL.Host) == rootHostKey

				key := head.url + "|" + canon
				if !linksSeen[key] {
					linksSeen[key] = true
					linkAccum = append(linkAccum, DiscoveredLink{
						From:     head.url,
						To:       canon,
						Internal: internal,
					})
				}
				page.LinksOut++

				if !internal {
					continue
				}
				if head.depth >= opts.DepthLimit {
					out.HitDepthLimit = true
					continue
				}
				if pagesSeen[canon] {
					continue
				}
				if skipURL(absURL) {
					continue
				}
				queue = append(queue, queued{url: canon, depth: head.depth + 1})
			}
		}

		out.Pages = append(out.Pages, page)
	}

	if len(out.Pages) >= opts.PageLimit && len(queue) > 0 {
		out.HitPageLimit = true
	}

	out.Links = linkAccum
	return out
}

// canonHostKey returns a comparison key for two hosts. We treat
// `example.com` and `www.example.com` as the same site for crawl scope —
// most operators expect that.
func canonHostKey(host string) string {
	h := strings.ToLower(host)
	h = strings.TrimPrefix(h, "www.")
	// strip :port for comparison
	if i := strings.LastIndex(h, ":"); i >= 0 {
		// don't strip if this looks like an IPv6 literal (no [ wrapping
		// reaches here in practice, but be defensive)
		if !strings.Contains(h[:i], ":") {
			h = h[:i]
		}
	}
	return h
}

// canonicalize strips fragments and trailing-slash inconsistencies so the
// dedupe key behaves. We *don't* strip query strings — `?p=5` is a
// different page than the base.
func canonicalize(u *url.URL) string {
	c := *u
	c.Fragment = ""
	// normalize empty path to "/"
	if c.Path == "" {
		c.Path = "/"
	}
	return c.String()
}

// resolveLink resolves href against base, returning the absolute URL string.
// Empty/javascript/mailto/tel/data hrefs return "".
func resolveLink(base *url.URL, href string) string {
	href = strings.TrimSpace(href)
	if href == "" {
		return ""
	}
	lower := strings.ToLower(href)
	for _, prefix := range []string{"javascript:", "mailto:", "tel:", "data:", "sms:"} {
		if strings.HasPrefix(lower, prefix) {
			return ""
		}
	}
	if strings.HasPrefix(href, "#") {
		return ""
	}
	ref, err := url.Parse(href)
	if err != nil {
		return ""
	}
	abs := base.ResolveReference(ref)
	if abs.Scheme != "http" && abs.Scheme != "https" {
		return ""
	}
	return abs.String()
}

// isCDNInfrastructurePath returns true for paths that belong to a CDN/
// edge platform's reserved namespace rather than the site's own content.
// Cloudflare's `/cdn-cgi/*` is the most common — its email-obfuscation
// feature rewrites `mailto:` links to `/cdn-cgi/l/email-protection#…`
// in the HTML and decodes them with JS at load time, so the bare URL
// 404s by design.
func isCDNInfrastructurePath(u *url.URL) bool {
	p := u.Path
	switch {
	case strings.HasPrefix(p, "/cdn-cgi/"): // Cloudflare
		return true
	}
	return false
}

// skipURL returns true for paths the crawler should not navigate into. The
// list is deliberately conservative — false negatives just mean an extra
// page in the crawl budget; false positives mean a real bug goes undetected.
func skipURL(u *url.URL) bool {
	p := strings.ToLower(u.Path)
	ext := strings.ToLower(path.Ext(p))

	// Non-HTML extensions: skip outright. The crawler still records them
	// as DiscoveredLinks (so the broken-link check can probe them) — only
	// the navigation step is what we're avoiding.
	switch ext {
	case ".pdf", ".zip", ".gz", ".tar", ".dmg", ".exe", ".bin", ".apk",
		".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico",
		".mp3", ".mp4", ".webm", ".ogg", ".wav", ".mov", ".avi",
		".woff", ".woff2", ".ttf", ".otf", ".eot",
		".css", ".js", ".mjs", ".map",
		".xml", ".json", ".rss", ".atom", ".txt", ".csv":
		return true
	}

	// State-changing or per-user paths: hitting these from a crawler
	// either logs us out, mutates data, or returns a useless empty page.
	pathSegments := strings.Split(p, "/")
	for _, seg := range pathSegments {
		switch seg {
		case "logout", "log-out", "signout", "sign-out",
			"login", "log-in", "signin", "sign-in",
			"register", "signup", "sign-up",
			"cart", "checkout", "basket",
			"admin", "wp-admin", "wp-login.php",
			"api":
			return true
		}
	}

	// Common pagination explosions — we don't crawl deep listings.
	q := u.Query()
	for _, param := range []string{"page", "p", "offset", "start", "from"} {
		if q.Has(param) {
			return true
		}
	}

	return false
}

// extractHrefs pulls every <a href> value from an HTML body. Self-closing
// and start tags both work; we don't tokenize end tags.
func extractHrefs(body []byte) []string {
	var hrefs []string
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return hrefs
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			if !bytes.EqualFold(name, []byte("a")) || !hasAttr {
				continue
			}
			for {
				k, v, more := z.TagAttr()
				if strings.EqualFold(string(k), "href") {
					hrefs = append(hrefs, string(v))
				}
				if !more {
					break
				}
			}
		}
	}
}

// isHTML returns true when ct looks like an HTML response. Empty CT defaults
// to true — many CDNs and origin servers omit it for short bodies, and
// the cost of parsing a non-HTML body is bounded (we just won't find any
// <a> tags).
func isHTML(ct string) bool {
	if ct == "" {
		return true
	}
	lower := strings.ToLower(ct)
	return strings.Contains(lower, "html") || strings.Contains(lower, "xhtml")
}
