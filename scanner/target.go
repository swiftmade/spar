package scanner

import (
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

// Target identifies what is being scanned. Always normalized: lowercase ASCII
// host (IDN punycoded), explicit scheme (https unless the caller forced http).
type Target struct {
	Host   string
	Scheme string
}

// String returns "scheme://host".
func (t Target) String() string {
	return t.Scheme + "://" + t.Host
}

// ParseTarget accepts forms like "example.com", "https://example.com",
// "example.com/path", "EXAMPLE.com:443" and returns a normalized Target.
// Paths, queries, and fragments are discarded — the scanner decides which
// paths to fetch.
func ParseTarget(input string) (Target, error) {
	raw := strings.TrimSpace(input)
	if raw == "" {
		return Target{}, fmt.Errorf("target is empty")
	}

	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}

	u, err := url.Parse(raw)
	if err != nil {
		return Target{}, fmt.Errorf("parse target: %w", err)
	}
	if u.Host == "" {
		return Target{}, fmt.Errorf("target has no host: %q", input)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Target{}, fmt.Errorf("unsupported scheme %q (want http or https)", u.Scheme)
	}

	host := u.Hostname()
	port := u.Port()

	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return Target{}, fmt.Errorf("invalid host %q: %w", host, err)
	}
	host = strings.ToLower(ascii)

	if port != "" && !isDefaultPort(scheme, port) {
		host = host + ":" + port
	}

	return Target{Host: host, Scheme: scheme}, nil
}

func isDefaultPort(scheme, port string) bool {
	return (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
}
