package recon

import (
	"net"
	"testing"
)

func TestIsBlockedIP(t *testing.T) {
	tests := []struct {
		ip      string
		blocked bool
		note    string
	}{
		// Public IPv4 — must be allowed. Regression test for the
		// "::ffff:0:0/96 in blocklist eats every IPv4" bug.
		{"1.1.1.1", false, "Cloudflare public DNS"},
		{"8.8.8.8", false, "Google public DNS"},
		{"104.16.1.1", false, "Cloudflare CDN edge"},
		{"172.64.1.1", false, "Cloudflare CDN edge"},
		{"151.101.1.1", false, "Fastly"},
		{"99.86.1.1", false, "AWS CloudFront"},
		{"76.76.21.21", false, "Vercel"},

		// RFC 1918 private.
		{"10.0.0.1", true, "RFC 1918"},
		{"172.16.0.1", true, "RFC 1918"},
		{"172.31.255.255", true, "RFC 1918 upper bound"},
		{"192.168.1.1", true, "RFC 1918"},

		// Loopback / link-local / unspecified.
		{"127.0.0.1", true, "loopback"},
		{"169.254.169.254", true, "AWS metadata"},
		{"0.0.0.0", true, "unspecified"},

		// CGNAT and other non-public.
		{"100.64.0.1", true, "CGNAT"},
		{"100.100.100.200", true, "Alibaba metadata"},
		{"198.18.0.1", true, "benchmarking"},

		// Public IPv6.
		{"2606:4700::1111", false, "Cloudflare IPv6 (public)"},
		{"2001:4860:4860::8888", false, "Google IPv6 (public)"},

		// IPv6 reserved.
		{"::1", true, "loopback v6"},
		{"fe80::1", true, "link-local v6"},
		{"fc00::1", true, "ULA v6"},
		{"ff00::1", true, "multicast v6"},
	}
	for _, tc := range tests {
		ip := net.ParseIP(tc.ip)
		if ip == nil {
			t.Errorf("ParseIP(%q) returned nil", tc.ip)
			continue
		}
		got := IsBlockedIP(ip)
		wasBlocked := got != ""
		if wasBlocked != tc.blocked {
			t.Errorf("IsBlockedIP(%s) [%s] = %q; want blocked=%v",
				tc.ip, tc.note, got, tc.blocked)
		}
	}
}
