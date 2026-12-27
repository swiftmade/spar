// Package dnsx wraps miekg/dns with a small, mockable Resolver interface.
// We deliberately don't use net.Resolver because it can't query DNSSEC
// records and uses the OS resolver — tests would depend on the developer's
// network.
package dnsx

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// DefaultServer is the public resolver used when none is configured.
// 1.1.1.1 is Cloudflare's public DNS; it supports DNSSEC and has predictable
// behavior. Override via Config.Server for reproducibility in tests.
const DefaultServer = "1.1.1.1:53"

// MX is a parsed mail-exchanger record.
type MX struct {
	Host     string
	Priority uint16
}

// DNSSECStatus summarizes whether a name's answer was DNSSEC-validated by the
// resolver. We rely on the resolver to set AD; we don't validate locally.
type DNSSECStatus struct {
	Authenticated bool   // AD flag was set in the response
	HasDS         bool   // a DS record exists for the zone
	HasDNSKEY     bool   // a DNSKEY record exists at the apex
	Notes         string // human-readable explanation
}

// Resolver is the surface checks use. The package-default implementation is
// Client; tests can substitute their own.
type Resolver interface {
	A(ctx context.Context, name string) ([]net.IP, error)
	AAAA(ctx context.Context, name string) ([]net.IP, error)
	CNAME(ctx context.Context, name string) (string, error)
	MX(ctx context.Context, name string) ([]MX, error)
	TXT(ctx context.Context, name string) ([]string, error)
	NS(ctx context.Context, name string) ([]string, error)
	DNSSEC(ctx context.Context, name string) (DNSSECStatus, error)
	CAA(ctx context.Context, name string) ([]CAARecord, error)
}

// CAARecord is one Certificate Authority Authorization record. Tag is the
// well-known property name (issue, issuewild, iodef, contactemail, …),
// Value is the literal value; the flags byte we don't surface.
type CAARecord struct {
	Tag   string
	Value string
}

// Config tunes the Client.
//
// Server selects the transport:
//   - "host:port"   — UDP/TCP DNS, e.g. "1.1.1.1:53".
//   - "https://..." — DNS-over-HTTPS. Useful in sandboxed environments
//     where port 53 is blocked but port 443 is allowed.
type Config struct {
	Server  string        // see above; default DefaultServer
	Timeout time.Duration // per-query timeout; default 3s
}

// Client is the miekg/dns-backed Resolver. Supports both UDP/TCP DNS and DoH.
type Client struct {
	cfg    Config
	c      *dns.Client  // for UDP/TCP
	doh    string       // non-empty when server is a DoH URL
	dohHC  *http.Client // shared http client for DoH

	cacheMu sync.Mutex
	cache   map[string]cacheEntry

	queriesIssued atomic.Int64
	cacheHits     atomic.Int64
}

// Stats is a point-in-time snapshot of resolver telemetry.
type Stats struct {
	QueriesIssued int
	CacheHits     int
}

// Stats returns a snapshot of accumulated counters.
func (c *Client) Stats() Stats {
	return Stats{
		QueriesIssued: int(c.queriesIssued.Load()),
		CacheHits:     int(c.cacheHits.Load()),
	}
}

type cacheEntry struct {
	msg *dns.Msg
	at  time.Time
}

func New(cfg Config) *Client {
	if cfg.Server == "" {
		cfg.Server = DefaultServer
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	c := &Client{
		cfg:   cfg,
		cache: make(map[string]cacheEntry),
	}
	if strings.HasPrefix(cfg.Server, "https://") {
		c.doh = cfg.Server
		c.dohHC = &http.Client{Timeout: cfg.Timeout}
	} else {
		// TCP rather than UDP: works through restrictive middleboxes and
		// matches the connection type our sandbox proxy supports. The
		// throughput cost is negligible at scanner scale.
		c.c = &dns.Client{Net: "tcp", Timeout: cfg.Timeout}
	}
	return c
}

func (c *Client) query(ctx context.Context, name string, qtype uint16, requestDNSSEC bool) (*dns.Msg, error) {
	name = dns.Fqdn(name)
	key := fmt.Sprintf("%s|%d|%t", name, qtype, requestDNSSEC)

	c.cacheMu.Lock()
	if entry, ok := c.cache[key]; ok && time.Since(entry.at) < 5*time.Minute {
		c.cacheMu.Unlock()
		c.cacheHits.Add(1)
		return entry.msg, nil
	}
	c.cacheMu.Unlock()

	c.queriesIssued.Add(1)
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = true
	if requestDNSSEC {
		m.SetEdns0(4096, true)
	}

	var resp *dns.Msg
	var err error
	if c.doh != "" {
		resp, err = c.exchangeDoH(ctx, m)
	} else {
		resp, _, err = c.c.ExchangeContext(ctx, m, c.cfg.Server)
	}
	if err != nil {
		return nil, fmt.Errorf("dns query %s %s: %w", name, dns.TypeToString[qtype], err)
	}
	if resp == nil {
		return nil, fmt.Errorf("dns query %s %s: nil response", name, dns.TypeToString[qtype])
	}
	// NXDOMAIN is an answer: the name has no records. SERVFAIL, REFUSED and the rest are failed lookups.
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return nil, fmt.Errorf("dns query %s %s: %s", name, dns.TypeToString[qtype], dns.RcodeToString[resp.Rcode])
	}

	c.cacheMu.Lock()
	c.cache[key] = cacheEntry{msg: resp, at: time.Now()}
	c.cacheMu.Unlock()
	return resp, nil
}

// exchangeDoH does one DNS query over HTTPS (RFC 8484, application/dns-message).
func (c *Client) exchangeDoH(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	wire, err := m.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.doh, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := c.dohHC.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, fmt.Errorf("doh read: %w", err)
	}
	out := new(dns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, fmt.Errorf("doh unpack: %w", err)
	}
	return out, nil
}

func (c *Client) A(ctx context.Context, name string) ([]net.IP, error) {
	resp, err := c.query(ctx, name, dns.TypeA, false)
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			out = append(out, a.A)
		}
	}
	return out, nil
}

func (c *Client) AAAA(ctx context.Context, name string) ([]net.IP, error) {
	resp, err := c.query(ctx, name, dns.TypeAAAA, false)
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.AAAA); ok {
			out = append(out, a.AAAA)
		}
	}
	return out, nil
}

func (c *Client) CNAME(ctx context.Context, name string) (string, error) {
	resp, err := c.query(ctx, name, dns.TypeCNAME, false)
	if err != nil {
		return "", err
	}
	for _, rr := range resp.Answer {
		if cn, ok := rr.(*dns.CNAME); ok {
			return strings.TrimSuffix(cn.Target, "."), nil
		}
	}
	return "", nil
}

func (c *Client) MX(ctx context.Context, name string) ([]MX, error) {
	resp, err := c.query(ctx, name, dns.TypeMX, false)
	if err != nil {
		return nil, err
	}
	var out []MX
	for _, rr := range resp.Answer {
		if mx, ok := rr.(*dns.MX); ok {
			out = append(out, MX{Host: strings.TrimSuffix(mx.Mx, "."), Priority: mx.Preference})
		}
	}
	return out, nil
}

func (c *Client) TXT(ctx context.Context, name string) ([]string, error) {
	resp, err := c.query(ctx, name, dns.TypeTXT, false)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rr := range resp.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(txt.Txt, ""))
		}
	}
	return out, nil
}

func (c *Client) NS(ctx context.Context, name string) ([]string, error) {
	resp, err := c.query(ctx, name, dns.TypeNS, false)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rr := range resp.Answer {
		if ns, ok := rr.(*dns.NS); ok {
			out = append(out, strings.TrimSuffix(ns.Ns, "."))
		}
	}
	return out, nil
}

func (c *Client) CAA(ctx context.Context, name string) ([]CAARecord, error) {
	resp, err := c.query(ctx, name, dns.TypeCAA, false)
	if err != nil {
		return nil, err
	}
	var out []CAARecord
	for _, rr := range resp.Answer {
		if c, ok := rr.(*dns.CAA); ok {
			out = append(out, CAARecord{Tag: c.Tag, Value: c.Value})
		}
	}
	return out, nil
}

func (c *Client) DNSSEC(ctx context.Context, name string) (DNSSECStatus, error) {
	// We ask for any record (A) with DNSSEC OK and inspect the AD bit on the
	// response. Then probe for DS and DNSKEY presence separately. This is a
	// best-effort posture check — full validation is the resolver's job.
	resp, err := c.query(ctx, name, dns.TypeA, true)
	if err != nil {
		return DNSSECStatus{}, err
	}
	status := DNSSECStatus{Authenticated: resp.AuthenticatedData}

	dsResp, err := c.query(ctx, name, dns.TypeDS, true)
	if err != nil {
		return DNSSECStatus{}, err
	}
	for _, rr := range dsResp.Answer {
		if _, ok := rr.(*dns.DS); ok {
			status.HasDS = true
			break
		}
	}
	dkResp, err := c.query(ctx, name, dns.TypeDNSKEY, true)
	if err != nil {
		return DNSSECStatus{}, err
	}
	for _, rr := range dkResp.Answer {
		if _, ok := rr.(*dns.DNSKEY); ok {
			status.HasDNSKEY = true
			break
		}
	}

	switch {
	case status.Authenticated:
		status.Notes = "resolver reports DNSSEC-validated answer"
	case status.HasDS && status.HasDNSKEY:
		status.Notes = "DS + DNSKEY present; AD bit not set by this resolver"
	case status.HasDNSKEY:
		status.Notes = "DNSKEY present but no DS in parent — DNSSEC not chained"
	default:
		status.Notes = "no DNSSEC records found"
	}
	return status, nil
}
