package recon

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/swiftmade/spar/scanner/internal/assets"
	"github.com/swiftmade/spar/scanner/internal/dnsx"
	"github.com/swiftmade/spar/scanner/internal/httpclient"
)

// Input is the bundle of dependencies recon needs. Build one per scan.
type Input struct {
	Host           string // normalized target host (may include :port)
	Scheme         string // "http" or "https"
	DNS            dnsx.Resolver
	HTTP           *httpclient.Client
	AllowCrossHost bool // forwarded to the JS asset graph crawler

	// PageCrawlLimit caps how many pages the recon's BFS crawler will
	// successfully fetch. The crawl populates Result.Pages for the
	// multi-page checks (mixed-content, broken-links). Zero disables the
	// crawl entirely; negative is treated as "use the default" (10).
	PageCrawlLimit int

}

// Run executes the four recon subphases in order — DNS, HTTP, TLS,
// fingerprint. The subphase order matters: TLS uses the cert SANs we read
// from the handshake, and fingerprinting reads the home-page response that
// the HTTP subphase populated.
func Run(ctx context.Context, in Input) *Result {
	r := &Result{}
	host := stripPort(in.Host)

	gatherDNS(ctx, host, in.DNS, &r.DNS)

	r.Blocked = gatherHTTPWithBlockDetect(ctx, in.Host, in.Scheme, in.HTTP, &r.HTTP)

	if in.Scheme == "https" {
		port := hostPort(in.Host, "443")
		gatherTLS(ctx, host, port, in.HTTP.Dialer(), &r.TLS)
	}

	r.Fingerprint = detectFingerprint(ctx, in.HTTP, &r.HTTP)

	// Build the JS asset graph from the home HTML. Empty/error responses
	// produce an empty graph (no crash).
	if home := pickHome(&r.HTTP); home != nil && home.Status > 0 {
		if resp, err := in.HTTP.Get(ctx, home.URL); err == nil && resp != nil {
			r.Assets = assets.Build(ctx, assets.BuildInput{
				TargetURL:      in.Scheme + "://" + in.Host,
				HomeHTML:       resp.Body,
				HTTP:           in.HTTP,
				AllowCrossHost: in.AllowCrossHost,
			})
		}
	}

	// Bounded page crawl. Disabled when the caller sets PageCrawlLimit
	// to exactly zero. Negative or unset uses the default (10 pages,
	// depth 2). Fetches go through the same rate-limited httpclient as
	// the rest of recon, so the crawl shares the per-host budget.
	if in.PageCrawlLimit != 0 {
		if home := pickHome(&r.HTTP); home != nil && home.Status > 0 {
			r.Pages = crawlPages(ctx, in.HTTP, home.URL, PageCrawlOptions{
				PageLimit: in.PageCrawlLimit,
			})
		}
	}


	return r
}

// pickHome returns the home response we trust most: https, else http.
func pickHome(info *HTTPInfo) *ResponseInfo {
	if info.Home == nil {
		return nil
	}
	if h := info.Home["https"]; h != nil && h.Status > 0 {
		return h
	}
	if h := info.Home["http"]; h != nil && h.Status > 0 {
		return h
	}
	return nil
}

// DialOptions tunes NewDialFunc behavior.
type DialOptions struct {
	// AllowPrivateIPs, when true, disables SSRF protection. The default
	// (false) refuses to dial RFC 1918, link-local, loopback, cloud
	// metadata, and other non-public addresses. Set true for scanning
	// internal infrastructure intentionally.
	AllowPrivateIPs bool
}

// NewDialFunc returns a DialContext that resolves hostnames through the
// supplied dnsx.Resolver, then dials the resulting IP. This is the bridge
// that keeps the OS resolver out of the scanner's request path AND the
// SSRF chokepoint that refuses to dial private / metadata IPs unless
// opts.AllowPrivateIPs is explicitly true.
func NewDialFunc(r dnsx.Resolver, opts DialOptions) httpclient.DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("split host:port %q: %w", addr, err)
		}
		// If addr is already an IP, skip DNS but still apply the SSRF
		// check before dialing.
		if ip := net.ParseIP(host); ip != nil {
			if !opts.AllowPrivateIPs {
				if reason := IsBlockedIP(ip); reason != "" {
					return nil, fmt.Errorf("refused to dial %s (%s) — pass --allow-private-ips to override", ip, reason)
				}
			}
			d := &net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, network, addr)
		}
		ips, err := r.A(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
		if len(ips) == 0 {
			// Try AAAA as a fallback.
			v6, err6 := r.AAAA(ctx, host)
			if err6 != nil || len(v6) == 0 {
				return nil, fmt.Errorf("no A/AAAA records for %s", host)
			}
			ips = v6
		}

		// Filter resolved IPs through the SSRF check unless opted out.
		// We do this *before* dialing so a hostname that resolves to a
		// mix of public + private IPs only attempts the public ones.
		var allowed []net.IP
		var blockedReasons []string
		for _, ip := range ips {
			if !opts.AllowPrivateIPs {
				if reason := IsBlockedIP(ip); reason != "" {
					blockedReasons = append(blockedReasons, fmt.Sprintf("%s (%s)", ip, reason))
					continue
				}
			}
			allowed = append(allowed, ip)
		}
		if len(allowed) == 0 {
			return nil, fmt.Errorf("refused to dial %s: all resolved IPs blocked by SSRF policy [%s] — pass --allow-private-ips to override", host, strings.Join(blockedReasons, ", "))
		}

		d := &net.Dialer{Timeout: 5 * time.Second}
		var lastErr error
		for _, ip := range allowed {
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, fmt.Errorf("dial %s: %w", host, lastErr)
	}
}

// blockedCIDRs is the set of IP ranges we refuse to dial by default. This
// blocks the scanner from being weaponized as an SSRF proxy when wrapped
// in a SaaS — submitting a URL like http://169.254.169.254/ or
// http://10.0.0.1/ won't reach the target.
var blockedCIDRs = func() []*net.IPNet {
	cidrs := []string{
		// IPv4 — non-public per IANA / RFC 6890 + cloud metadata.
		"0.0.0.0/8",          // "this network"
		"10.0.0.0/8",         // RFC 1918 private
		"100.64.0.0/10",      // CGNAT shared
		"127.0.0.0/8",        // loopback
		"169.254.0.0/16",     // link-local (includes 169.254.169.254 metadata)
		"172.16.0.0/12",      // RFC 1918 private
		"192.0.0.0/24",       // IETF protocol assignments
		"192.0.2.0/24",       // TEST-NET-1
		"192.88.99.0/24",     // 6to4 relay anycast (deprecated)
		"192.168.0.0/16",     // RFC 1918 private
		"198.18.0.0/15",      // network benchmarking
		"198.51.100.0/24",    // TEST-NET-2
		"203.0.113.0/24",     // TEST-NET-3
		"224.0.0.0/4",        // multicast
		"240.0.0.0/4",        // reserved for future use
		"255.255.255.255/32", // limited broadcast
		// Alibaba Cloud metadata (not in any standard private range).
		"100.100.100.200/32",
		// IPv6.
		"::/128",  // unspecified
		"::1/128", // loopback
		// NB: we deliberately do NOT block ::ffff:0:0/96 (IPv4-mapped
		// IPv6). Go represents every IPv4 address as a 16-byte 4-in-6
		// slice by default, so that range would match every IPv4
		// connection and the scanner would refuse to dial anything.
		// The underlying IPv4 address is already checked via the
		// stdlib IsPrivate/IsLoopback/etc. helpers above.
		"100::/64",          // discard prefix
		"2001:db8::/32",     // documentation
		"fc00::/7",          // unique-local
		"fe80::/10",         // link-local
		"ff00::/8",          // multicast
		"fd00:ec2::254/128", // AWS IPv6 metadata
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

// IsBlockedIP returns a human-readable reason string when ip falls in a
// range the SSRF check rejects, or "" when the IP is dialable. Exported
// so checks that probe arbitrary URLs (subdomain enumeration, etc.) can
// pre-filter candidates without going through the dialer.
func IsBlockedIP(ip net.IP) string {
	if ip == nil {
		return "nil IP"
	}
	// Use the stdlib helpers first — they're concise and authoritative
	// for the well-known categories.
	switch {
	case ip.IsLoopback():
		return "loopback"
	case ip.IsLinkLocalUnicast():
		return "link-local"
	case ip.IsLinkLocalMulticast():
		return "link-local multicast"
	case ip.IsInterfaceLocalMulticast():
		return "interface-local multicast"
	case ip.IsMulticast():
		return "multicast"
	case ip.IsUnspecified():
		return "unspecified (0.0.0.0 / ::)"
	case ip.IsPrivate():
		return "RFC 1918 / ULA private"
	}
	// Catch ranges not covered by the stdlib methods.
	for _, n := range blockedCIDRs {
		if n.Contains(ip) {
			return "non-public range " + n.String()
		}
	}
	return ""
}

func stripPort(host string) string {
	if i := strings.LastIndex(host, ":"); i >= 0 {
		return host[:i]
	}
	return host
}

func hostPort(host, defaultPort string) string {
	if i := strings.LastIndex(host, ":"); i >= 0 {
		return host[i+1:]
	}
	return defaultPort
}
