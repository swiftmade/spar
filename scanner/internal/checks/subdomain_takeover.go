package checks

import (
	"context"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// subdomainTakeover fires bad when the target's CNAME points at a hosting
// provider that responded with a known "no such project / app / site
// configured" fingerprint. The two conditions together mean someone (or you)
// can register that provider's project name and start serving content under
// your domain.
//
// The fingerprints below are the canonical ones used by every well-known
// takeover-detection list (EdOverflow's can-i-take-over-xyz, ProjectDiscovery's
// nuclei templates). We keep a curated subset — high-precision matches only.
type subdomainTakeover struct{}

func (subdomainTakeover) ID() string   { return "exposure.subdomain-takeover" }
func (subdomainTakeover) Name() string { return "Subdomain takeover" }

// fingerprint pairs a CNAME-target-substring with one or more response-body
// markers. A hit requires BOTH the CNAME target to match AND the response
// body to carry the corresponding "no app here" message — that disambiguates
// "the service is just down" from "the project no longer exists."
type fingerprint struct {
	Service       string
	CNAMETargets  []string // any of these as a substring of the CNAME target
	BodyMarkers   []string // any one of these in the response body
	StatusHints   []int    // optional: status codes that strengthen the signal
}

var takeoverFingerprints = []fingerprint{
	{
		Service:      "GitHub Pages",
		CNAMETargets: []string{".github.io"},
		BodyMarkers:  []string{"There isn't a GitHub Pages site here.", "404 - File not found"},
		StatusHints:  []int{404},
	},
	{
		Service:      "Heroku",
		CNAMETargets: []string{".herokuapp.com", ".herokudns.com"},
		BodyMarkers:  []string{"No such app", "no-such-app.html", "herokucdn.com/error-pages/no-such-app.html"},
	},
	{
		Service:      "Vercel",
		CNAMETargets: []string{".vercel.app", ".vercel-dns.com", "cname.vercel-dns.com"},
		BodyMarkers:  []string{"The deployment could not be found", "DEPLOYMENT_NOT_FOUND", "404: NOT_FOUND"},
		StatusHints:  []int{404},
	},
	{
		Service:      "Netlify",
		CNAMETargets: []string{".netlify.app", ".netlify.com"},
		BodyMarkers:  []string{"Not Found - Request ID:", "Not found"},
		StatusHints:  []int{404},
	},
	{
		Service:      "Fastly",
		CNAMETargets: []string{".fastly.net"},
		BodyMarkers:  []string{"Fastly error: unknown domain"},
		StatusHints:  []int{500},
	},
	{
		Service:      "AWS S3",
		CNAMETargets: []string{".s3.amazonaws.com", ".s3-website", ".amazonaws.com"},
		BodyMarkers:  []string{"NoSuchBucket", "The specified bucket does not exist"},
	},
	{
		Service:      "AWS CloudFront",
		CNAMETargets: []string{".cloudfront.net"},
		BodyMarkers:  []string{"Bad request.", "Bad Request: ERROR: The request could not be satisfied"},
	},
	{
		Service:      "Shopify",
		CNAMETargets: []string{".myshopify.com"},
		BodyMarkers:  []string{"Sorry, this shop is currently unavailable.", "Only one step left!"},
	},
	{
		Service:      "Squarespace",
		CNAMETargets: []string{".squarespace.com"},
		BodyMarkers:  []string{"No Such Account", "You're Almost There"},
	},
	{
		Service:      "Tumblr",
		CNAMETargets: []string{".tumblr.com", "domains.tumblr.com"},
		BodyMarkers:  []string{"Whatever you were looking for doesn't currently exist at this address."},
	},
	{
		Service:      "WordPress.com",
		CNAMETargets: []string{".wordpress.com"},
		BodyMarkers:  []string{"Do you want to register"},
	},
	{
		Service:      "Surge.sh",
		CNAMETargets: []string{"na-west1.surge.sh", "surge.sh"},
		BodyMarkers:  []string{"project not found"},
	},
	{
		Service:      "Pantheon",
		CNAMETargets: []string{".pantheonsite.io"},
		BodyMarkers:  []string{"The gods are wise, but do not know of the site which you seek."},
	},
	{
		Service:      "Webflow",
		CNAMETargets: []string{".webflow.io", "proxy-ssl.webflow.com"},
		BodyMarkers:  []string{"The page you are looking for doesn't exist or has been moved", "<title>The page you are looking for doesn"},
	},
	{
		Service:      "Help Scout",
		CNAMETargets: []string{".helpscoutdocs.com"},
		BodyMarkers:  []string{"No settings were found for this company"},
	},
	{
		Service:      "Cargo",
		CNAMETargets: []string{"subdomain.cargo.site"},
		BodyMarkers:  []string{"404 Not Found", "<h1>404 - The page is just not there.</h1>"},
	},
}

func (c subdomainTakeover) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no recon data"}, nil
	}
	if msg := sc.Recon.DNS.Errors["CNAME"]; msg != "" {
		return scancore.CouldNotLook("cname lookup: " + msg), nil
	}
	cname := strings.ToLower(strings.TrimSuffix(sc.Recon.DNS.CNAME, "."))
	if cname == "" {
		return scancore.CheckResult{Skipped: true, SkipReason: "no CNAME on target"}, nil
	}

	// Find a fingerprint whose CNAME target substring matches.
	var match *fingerprint
	for i := range takeoverFingerprints {
		fp := &takeoverFingerprints[i]
		for _, target := range fp.CNAMETargets {
			if strings.Contains(cname, strings.ToLower(target)) {
				match = fp
				break
			}
		}
		if match != nil {
			break
		}
	}
	if match == nil {
		// CNAME points somewhere we don't recognize — not actionable.
		return scancore.CheckResult{Skipped: true, SkipReason: "CNAME target not on our takeover list"}, nil
	}

	// Probe the home page (HTTPS first, HTTP fallback) and look for the body
	// marker. The recon layer already fetched these — read from the cache.
	var (
		matchedMarker string
		statusSeen    int
		urlSeen       string
		answered      bool // both schemes reach the same service: one real page is enough
	)
	for _, scheme := range []string{"https", "http"} {
		resp := sc.Recon.HTTP.Home[scheme]
		if resp == nil || resp.URL == "" {
			continue
		}
		body, err := sc.HTTP.Get(ctx, resp.URL)
		if err != nil || body == nil {
			continue
		}
		answered = answered || body.Answered()
		s := string(body.Body)
		for _, marker := range match.BodyMarkers {
			if strings.Contains(s, marker) {
				matchedMarker = marker
				statusSeen = body.Status
				urlSeen = body.URL
				break
			}
		}
		if matchedMarker != "" {
			break
		}
	}

	ev := finding.Evidence{
		"Host":    sc.TargetHost,
		"CNAME":   cname,
		"Service": match.Service,
	}

	if matchedMarker == "" {
		if !answered {
			return scancore.Incomplete(nil, []string{"the home page"}), nil
		}
		// CNAME on a known provider but no "missing app" marker → the
		// service is live, nothing to flag.
		f, err := sc.Catalog.Render(c.ID(), finding.StateGood, ev)
		if err != nil {
			return scancore.CheckResult{}, err
		}
		f.CheckID = c.ID()
		return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
	}

	ev["MatchedMarker"] = matchedMarker
	ev["Status"] = statusSeen
	ev["URL"] = urlSeen
	f, err := sc.Catalog.Render(c.ID(), finding.StateBad, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}
