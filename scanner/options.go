package scanner

import "time"

// ScanOptions controls the scan engine. Zero values mean "use the default".
// Set fields explicitly to override; do not embed this in long-lived state.
type ScanOptions struct {
	// Concurrency is the max number of checks running in parallel.
	// Default: 4.
	Concurrency int

	// PerHostRequestsPerSecond throttles all HTTP requests to the target host
	// across the whole scan. Default: 3.
	PerHostRequestsPerSecond float64

	// Timeout is the overall scan budget. Default: 2 minutes.
	Timeout time.Duration

	// Only restricts the scan to check families with these IDs/prefixes
	// (e.g. ["headers", "transport"]). Empty means "all enabled".
	Only []string

	// Skip excludes check families. Applied after Only.
	Skip []string

	// UserAgent overrides the polite default UA.
	UserAgent string

	// AllowCrossHostAssets lets the JS asset graph follow imports to other
	// origins (CDN bundles). Default false — secrets on third-party CDNs are
	// not the target's secrets.
	AllowCrossHostAssets bool

	// DNSServer overrides the resolver target. Accepts either "host:port"
	// (plain DNS) or "https://..." (DNS-over-HTTPS). Empty uses 1.1.1.1:53.
	// Set this to a DoH URL when running in environments that block port 53.
	DNSServer string

	// AllowPrivateIPs disables the scanner's SSRF protection. By default
	// the dialer refuses to connect to RFC 1918, link-local, loopback,
	// and cloud-metadata IPs — so that this engine can't be weaponized as
	// an SSRF proxy when wrapped in a SaaS. Set true for intentional
	// internal-network scans.
	AllowPrivateIPs bool


	// PageCrawlLimit caps how many same-host pages recon's BFS crawler
	// fetches. The crawl feeds the multi-page checks (mixed-content,
	// broken-links). Default: 10. Set to -1 to disable the crawl entirely
	// (the home page is still scanned). Larger values trade scan time
	// for coverage of interior pages.
	PageCrawlLimit int
}

func (o ScanOptions) withDefaults() ScanOptions {
	if o.Concurrency <= 0 {
		o.Concurrency = 4
	}
	if o.PerHostRequestsPerSecond <= 0 {
		o.PerHostRequestsPerSecond = 3
	}
	if o.Timeout <= 0 {
		// Recon (≤10s) plus the checks pipeline (≤30s), with margin for slow sites.
		o.Timeout = 2 * time.Minute
	}
	if o.UserAgent == "" {
		o.UserAgent = "spar/0.1 (security check by the site owner)"
	}
	return o
}
