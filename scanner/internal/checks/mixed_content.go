package checks

import (
	"context"
	"regexp"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/mask"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// mixedContent inspects every HTTPS page recon crawled (home + interior)
// for resources loaded over plaintext http://. Active mixed content
// (scripts, iframes, stylesheets, XHR, workers) is blocked by modern
// browsers — but blocked is still bad, because the page won't function.
// Passive mixed content (img, audio, video, some metadata) loads but
// shows a "Not Secure" warning.
//
// We aggregate all matches into one finding per scan to keep the report
// quiet — the action is the same regardless of how many resources leak.
// The finding evidence breaks down hits per source page so the operator
// knows where to look.
type mixedContent struct{}

func (mixedContent) ID() string   { return "transport.mixed-content" }
func (mixedContent) Name() string { return "Mixed content on HTTPS page" }

// activeTags are tag names whose http:// references are *blocked* by
// browsers. Passive tags load but warn. We keep both lists separate so the
// catalog can speak to severity correctly.
var (
	activeAttrRegexes = []*regexp.Regexp{
		regexp.MustCompile(`(?is)<script[^>]*\ssrc=["'](http://[^"'\s>]+)["']`),
		regexp.MustCompile(`(?is)<iframe[^>]*\ssrc=["'](http://[^"'\s>]+)["']`),
		regexp.MustCompile(`(?is)<link[^>]*\srel=["']stylesheet["'][^>]*\shref=["'](http://[^"'\s>]+)["']`),
		regexp.MustCompile(`(?is)<link[^>]*\shref=["'](http://[^"'\s>]+)["'][^>]*\srel=["']stylesheet["']`),
		regexp.MustCompile(`(?is)<object[^>]*\sdata=["'](http://[^"'\s>]+)["']`),
		regexp.MustCompile(`(?is)<embed[^>]*\ssrc=["'](http://[^"'\s>]+)["']`),
	}
	passiveAttrRegexes = []*regexp.Regexp{
		regexp.MustCompile(`(?is)<img[^>]*\ssrc=["'](http://[^"'\s>]+)["']`),
		regexp.MustCompile(`(?is)<audio[^>]*\ssrc=["'](http://[^"'\s>]+)["']`),
		regexp.MustCompile(`(?is)<video[^>]*\ssrc=["'](http://[^"'\s>]+)["']`),
		regexp.MustCompile(`(?is)<source[^>]*\ssrc=["'](http://[^"'\s>]+)["']`),
		regexp.MustCompile(`(?is)<track[^>]*\ssrc=["'](http://[^"'\s>]+)["']`),
	}
)

func (c mixedContent) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no recon data"}, nil
	}
	httpsResp := sc.Recon.HTTP.Home["https"]
	if httpsResp == nil || httpsResp.Status == 0 || httpsResp.Error != "" {
		// Mixed content only meaningful on HTTPS. If HTTPS doesn't work,
		// transport.https owns that finding.
		return scancore.CheckResult{Skipped: true, SkipReason: "https home not reachable"}, nil
	}

	// Collect the set of URLs to scan: the home page (always) plus any
	// HTTPS pages the recon crawler reached. Same-origin only — the
	// crawler enforces that — so we don't accidentally report mixed
	// content on a third-party page we happened to land on.
	scanURLs := []string{httpsResp.URL}
	if sc.Recon.Pages != nil {
		for _, p := range sc.Recon.Pages.Pages {
			if !strings.HasPrefix(p.URL, "https://") {
				continue
			}
			if p.URL == httpsResp.URL {
				continue
			}
			scanURLs = append(scanURLs, p.URL)
		}
	}

	type hit struct {
		Kind string // "active" | "passive"
		Tag  string // "script", "img", …
		URL  string
		Page string // source page where the hit was found
	}
	var active, passive []hit
	seen := map[string]bool{} // dedupe by (kind, page, url)
	pagesScanned := 0

	collect := func(kind, page string, patterns []*regexp.Regexp, body []byte, into *[]hit) {
		for _, r := range patterns {
			for _, m := range r.FindAllSubmatch(body, -1) {
				if len(m) < 2 {
					continue
				}
				u := string(m[1])
				key := kind + "|" + page + "|" + u
				if seen[key] {
					continue
				}
				seen[key] = true
				tag := extractTagName(m[0])
				*into = append(*into, hit{Kind: kind, Tag: tag, URL: mask.Text(u), Page: page})
			}
		}
	}

	for _, pageURL := range scanURLs {
		resp, err := sc.HTTP.Get(ctx, pageURL)
		if err != nil || resp == nil || resp.FetchError != nil {
			continue
		}
		pagesScanned++
		collect("active", pageURL, activeAttrRegexes, resp.Body, &active)
		collect("passive", pageURL, passiveAttrRegexes, resp.Body, &passive)
	}

	if pagesScanned == 0 {
		return scancore.CheckResult{Skipped: true, SkipReason: "no page bodies available"}, nil
	}

	ev := finding.Evidence{
		"Host":         sc.TargetHost,
		"PagesScanned": pagesScanned,
	}
	if len(active) == 0 && len(passive) == 0 {
		f, err := sc.Catalog.Render(c.ID(), finding.StateGood, ev)
		if err != nil {
			return scancore.CheckResult{}, err
		}
		f.CheckID = c.ID()
		return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
	}

	ev["ActiveCount"] = len(active)
	ev["PassiveCount"] = len(passive)
	ev["Active"] = active
	ev["Passive"] = passive

	// Active mixed content is the bad case — passive is warn. If both are
	// present, the severity follows the worst.
	status := finding.StateWarn
	if len(active) > 0 {
		status = finding.StateBad
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

var reTagName = regexp.MustCompile(`(?i)<(\w+)`)

func extractTagName(match []byte) string {
	m := reTagName.FindSubmatch(match)
	if len(m) < 2 {
		return ""
	}
	return strings.ToLower(string(m[1]))
}
