// Package recon runs the reconnaissance phase. It gathers DNS, TLS, HTTP, and
// fingerprint facts about a target and exposes them through Result. Checks
// read from this; they never refetch what recon already cached.
package recon

import (
	"sort"
	"time"

	"github.com/swiftmade/spar/scanner/internal/assets"
	"github.com/swiftmade/spar/scanner/internal/dnsx"
	"github.com/swiftmade/spar/scanner/internal/httpclient"
)

// Result is the populated output of the recon phase. Fields are populated as
// subphases run; consumers see the final state. All types are JSON-friendly
// so Snapshot() can flatten cleanly.
type Result struct {
	DNS         DNSInfo
	TLS         TLSInfo
	HTTP        HTTPInfo
	Fingerprint Fingerprint
	Assets      *assets.Graph

	// Blocked is set when the recon HTTP probe detected a WAF / firewall
	// challenge or block page instead of the real site. An empty Vendor
	// means "not blocked" — scan can proceed. A non-empty Vendor means
	// the engine should abort the checks phase and surface a clear
	// "scan blocked" finding instead of running body-scanning checks
	// against a challenge page (which would all silently false-pass).
	Blocked WAFBlock


	// Pages is the result of the bounded page crawl (BFS from the home
	// page, same-host only). Nil when the crawl phase didn't run (no
	// reachable home, or PageCrawlLimit set to zero). Checks that scan
	// multiple pages (mixed-content, broken-links) read from here;
	// single-page checks ignore it and stick with HTTP.Home.
	Pages *PageCrawl
}

// UnreadSources names what the site serves to browsers but recon could not
// read: its home page, or scripts that failed to load. A check that searches
// this code for something can't vouch for its absence while any are listed.
// Third-party scripts and those past the asset graph's limits are not listed.
func (r *Result) UnreadSources() []string {
	var out []string
	if r.Assets != nil {
		for u, a := range r.Assets.All {
			if a.Unanswered {
				out = append(out, u)
			}
		}
		sort.Strings(out)
	}
	if r.HTTP.HomePage() == nil {
		out = append([]string{"the home page"}, out...)
	}
	return out
}

// DNSInfo aggregates DNS records and DNSSEC posture for the target host.
type DNSInfo struct {
	A      []string
	AAAA   []string
	CNAME  string
	MX     []dnsx.MX
	NS     []string
	TXT    []string
	CAA    []dnsx.CAARecord
	DNSSEC dnsx.DNSSECStatus
	Errors map[string]string // record type ("A", "MX", ...) → error
}

// TLSInfo summarizes what we learned from TLS handshakes against :443.
type TLSInfo struct {
	Attempted          bool                    // we tried (e.g. scheme is https)
	Reachable          bool                    // at least one handshake succeeded
	Cert               *CertInfo               // from the best successful handshake
	HandshakeError     string                  // top-level reason if Reachable=false
	SupportedVersions  []string                // "TLS 1.0" .. "TLS 1.3" that completed
	UnreachableVersions map[string]string      // version → error
	UntestedVersions   []string                // subset of UnreachableVersions the server did not refuse: no connection, or a timeout
	WeakVersions       []string                // subset of SupportedVersions that we flag (1.0, 1.1)
}

// CertInfo describes the leaf certificate and its chain.
type CertInfo struct {
	Subject      string
	Issuer       string
	SerialHex    string
	NotBefore    time.Time
	NotAfter     time.Time
	DNSNames     []string
	SigAlg       string
	HostMatches  bool        // hostname matched a SAN
	DaysToExpiry int         // negative if expired
	Chain        []ChainCert // root-of-trust direction; leaf is omitted (it's this struct)

	// Trust verification — populated by running x509.Verify against the
	// system root pool. Trusted=false + a TrustError tells checks which
	// specific kind of problem to fire (hostname, self-signed, unknown CA, …).
	Trusted    bool
	TrustError string

	// Revocation — populated by an OCSP request to the cert's responder.
	// RevocationStatus is one of: "good", "revoked", "unknown", "". Empty
	// means the check didn't run (no OCSP server URL, network failure, etc).
	RevocationStatus string
	RevocationError  string
	RevokedAt        time.Time
	RevocationReason string
}

// ChainCert is a single non-leaf certificate in the served chain.
type ChainCert struct {
	Subject   string
	Issuer    string
	NotAfter  time.Time
	IsCA      bool
	SelfSigned bool
}

// HTTPInfo holds the responses recon collected. Keys for Home are "http" and
// "https"; keys for Paths are the path string (e.g. "/robots.txt").
type HTTPInfo struct {
	Home  map[string]*ResponseInfo
	Paths map[string]*ResponseInfo
}

// HomePage returns the home page to judge the site by: https, or http on a site
// without https. When https is broken (a 5xx, a bad certificate) or gave no
// answer it returns nil: whatever http shows then is not what visitors of the
// https site get.
func (i *HTTPInfo) HomePage() *ResponseInfo {
	if h := i.Home["https"]; h != nil && h.Failure != FailureAbsent {
		if h.Answered() {
			return h
		}
		return nil
	}
	if h := i.Home["http"]; h.Answered() {
		return h
	}
	return nil
}

// ResponseInfo is a JSON-friendly shape of an HTTP response. The full body
// lives in the httpclient cache; we don't duplicate it here.
type ResponseInfo struct {
	URL         string
	FinalURL    string
	Status      int
	LatencyMS   int64
	BytesRead   int
	Headers     map[string]string // header name → first value
	SetCookies  []string
	Error       string
	Failure     Failure `json:",omitempty"` // what Error proves about the site
	Forbidden   bool    `json:",omitempty"` // as in httpclient.Response
	Truncated   bool
	ContentType string
}

// Failure is what a failed request proves about https on the site. Empty when
// it proves nothing: one timeout, a dropped connection, a DNS hiccup.
type Failure string

const (
	FailureAbsent Failure = "absent" // nothing listens there, a firewall drops it (see gatherHTTP), or it does not speak TLS
	FailureTLS    Failure = "tls"    // it speaks TLS, but not to us: a bad certificate, a refused handshake
)

// Answered is httpclient.Response.Answered for what recon recorded.
func (r *ResponseInfo) Answered() bool {
	return r != nil && r.Error == "" && !r.Forbidden && httpclient.AnsweredStatus(r.Status)
}

// TechCategory groups detected technologies for the report's "What we
// discovered" panel and for pack-gating. Adding a new category is fine; the
// values are user-facing strings.
type TechCategory string

const (
	CategoryFrontendFramework TechCategory = "frontend-framework"
	CategoryMetaFramework     TechCategory = "meta-framework"
	CategoryBackendFramework  TechCategory = "backend-framework"
	CategoryCMS               TechCategory = "cms"
	CategoryEcommerce         TechCategory = "ecommerce"
	CategoryRuntime           TechCategory = "runtime"
	CategoryWebServer         TechCategory = "web-server"
	CategoryHosting           TechCategory = "hosting"
	CategoryCDN               TechCategory = "cdn"
	CategoryBuildTool         TechCategory = "build-tool"
	CategoryCSSFramework      TechCategory = "css-framework"
	CategoryJSLibrary         TechCategory = "js-library"
	CategoryAnalytics         TechCategory = "analytics"
	CategoryAuth              TechCategory = "auth"
	CategoryPayment           TechCategory = "payment"
	CategoryTagManager        TechCategory = "tag-manager"
)

// Confidence reflects how sure we are about a detection. "confirmed" means a
// signal we trust without further verification (e.g. an HTML comment that
// only a specific tool emits). "likely" means a heuristic that could be
// faked (e.g. a header value).
type Confidence string

const (
	ConfidenceConfirmed Confidence = "confirmed"
	ConfidenceLikely    Confidence = "likely"
)

// Technology is one entry in the detected tech stack. Name is a stable lower-
// case identifier used for pack-gating and CVE lookup; Display is the user-
// facing label; Category buckets it for the report.
type Technology struct {
	Name       string       `json:"name"`              // canonical key, e.g. "next", "wordpress"
	Display    string       `json:"display"`           // user-facing label, e.g. "Next.js"
	Category   TechCategory `json:"category"`
	Version    string       `json:"version,omitempty"` // optional, when extracted
	Confidence Confidence   `json:"confidence"`
	Evidence   []string     `json:"evidence,omitempty"` // human-readable signals that fired
}

// Fingerprint records detected stacks and the signals that fired them. The
// structured Technologies list replaces the older flat Stacks slice; Stacks
// is still emitted as a derived view so apps.PacksFor (and external JSON
// consumers) can keep using string keys.
type Fingerprint struct {
	Technologies []Technology `json:"technologies,omitempty"`
	Stacks       []string     `json:"stacks,omitempty"` // derived: canonical names from Technologies

	// Raw header echoes — useful in the snapshot panel for transparency.
	Server     string `json:"server,omitempty"`
	XPoweredBy string `json:"x_powered_by,omitempty"`
	Generator  string `json:"generator,omitempty"`

	// Stack-specific extracted facts.
	NextBuildID string `json:"next_build_id,omitempty"`

	// Cookie / asset signals retained for transparency in the snapshot.
	CookieHints []string `json:"cookie_hints,omitempty"`
	AssetHints  []string `json:"asset_hints,omitempty"`
}

// Snapshot returns a JSON-serializable flat map for the EventReconSnapshot
// event. Internal types are flattened — reporters never see recon types
// directly.
func (r *Result) Snapshot() map[string]any {
	if r == nil {
		return nil
	}
	out := map[string]any{
		"dns":         r.DNS,
		"tls":         r.TLS,
		"http":        r.HTTP,
		"fingerprint": r.Fingerprint,
	}
	if r.Assets != nil {
		urls := make([]string, 0, len(r.Assets.All))
		for u := range r.Assets.All {
			urls = append(urls, u)
		}
		out["assets"] = map[string]any{
			"fetched_count":   r.Assets.FetchedCount,
			"skipped_count":   r.Assets.SkippedCount,
			"bytes_fetched":   r.Assets.BytesFetched,
			"hit_file_limit":  r.Assets.HitFileLimit,
			"hit_depth_limit": r.Assets.HitDepthLimit,
			"hit_byte_limit":  r.Assets.HitByteLimit,
			"urls":            urls,
		}
	}
	if r.Pages != nil {
		// Don't ship full Pages/Links arrays in the snapshot — they can be
		// large and consumers don't need them at the recon-event level.
		// Checks read r.Pages directly.
		out["pages"] = map[string]any{
			"crawled_count":   len(r.Pages.Pages),
			"links_count":     len(r.Pages.Links),
			"page_limit":      r.Pages.PageLimit,
			"depth_limit":     r.Pages.DepthLimit,
			"hit_page_limit":  r.Pages.HitPageLimit,
			"hit_depth_limit": r.Pages.HitDepthLimit,
		}
	}
	return out
}
