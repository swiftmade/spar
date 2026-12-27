// Package httpclient is the scanner's polite, rate-limited, response-caching
// HTTP layer. Every outbound request goes through here so the per-host rate
// limit and "fetch once" cache hold across all checks.
package httpclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"
	"golang.org/x/time/rate"
)

// DialFunc is the signature of a custom transport dialer. When set on Config,
// it replaces the default net.Dialer. Recon uses this to route HTTPS through
// the scanner's own DNS resolver instead of the OS resolver.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Response is the cached form of an HTTP response. Body is captured up to
// MaxBodyBytes; everything else is the response metadata we need at check
// time. Cached entries are immutable — copy before mutating.
type Response struct {
	URL        string
	Status     int
	Proto      string // e.g. "HTTP/1.1", "HTTP/2.0" — populated from http.Response.Proto
	Header     http.Header
	Body       []byte
	Truncated  bool          // true if the body hit MaxBodyBytes
	Latency    time.Duration // wall-clock for the request
	FetchError error         // network/dial/etc; non-nil means Status/Body are unset
	Final      *url.URL      // final URL after redirects
	Forbidden  bool          // a 403 that says nothing about this URL (see LearnForbidden)
}

// Answered reports whether the server really answered the request. Only then
// does "nothing found here" mean anything.
func (r *Response) Answered() bool {
	return r != nil && r.FetchError == nil && !r.Forbidden && AnsweredStatus(r.Status)
}

// AnsweredStatus is Answered for callers that only have a status code. A 404,
// 403 or redirect says the file is not public; a 429 or 5xx says nothing.
func AnsweredStatus(status int) bool {
	return status > 0 && status < 500 && status != http.StatusTooManyRequests
}

// Config tunes the client. Zero values mean "use defaults".
type Config struct {
	UserAgent       string
	PerHostRPS      float64       // requests per second per host
	PerHostBurst    int           // burst capacity for the limiter
	RequestTimeout  time.Duration // per-request timeout (incl. body read)
	MaxBodyBytes    int64         // cap on bytes read into Response.Body
	MaxRedirects    int           // hard cap; cross-host redirects rejected
	AllowCrossHost  bool          // if true, redirects to other hosts allowed
	TLSClientConfig *tls.Config   // overrides default; nil = system defaults
	Dialer          DialFunc      // custom dialer; nil = net.Dialer with default resolver
}

// Dialer returns the configured dial function, falling back to a default
// net.Dialer. Callers (notably recon's TLS gatherer) reuse this so all
// connections go through the same DNS path.
func (c *Client) Dialer() DialFunc {
	if c.cfg.Dialer != nil {
		return c.cfg.Dialer
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	return d.DialContext
}

func (c Config) withDefaults() Config {
	if c.UserAgent == "" {
		c.UserAgent = "spar/0.1"
	}
	if c.PerHostRPS <= 0 {
		c.PerHostRPS = 3
	}
	if c.PerHostBurst <= 0 {
		c.PerHostBurst = 6
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 10 * time.Second
	}
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = 5 * 1024 * 1024
	}
	if c.MaxRedirects <= 0 {
		c.MaxRedirects = 5
	}
	return c
}

// Client is the polite HTTP fetcher used by recon and checks. Construct via
// New, then call Get for cached fetches or Fetch for one-shot uncached fetches.
type Client struct {
	cfg Config
	hc  *http.Client

	limMu sync.Mutex
	lims  map[string]*rate.Limiter // host → limiter

	cacheMu sync.Mutex
	cache   map[string]*Response // url string → response (single-flight by URL)

	// Telemetry counters. Read via the Stats() snapshot.
	requestsIssued  atomic.Int64
	cacheHits       atomic.Int64
	bytesDownloaded atomic.Int64
	rateLimitWait   atomic.Int64 // nanoseconds spent blocked on the limiter

	// Set by LearnForbidden, before any check runs.
	distrust403 string // the origin whose 403s say nothing
	deniesAll   bool
}

// Stats is a point-in-time snapshot of client telemetry. Read once at
// the end of a scan to populate the engine's Summary.
type Stats struct {
	RequestsIssued  int
	CacheHits       int
	BytesDownloaded int64
	RateLimitWait   time.Duration
}

// Stats returns a snapshot of accumulated counters.
func (c *Client) Stats() Stats {
	return Stats{
		RequestsIssued:  int(c.requestsIssued.Load()),
		CacheHits:       int(c.cacheHits.Load()),
		BytesDownloaded: c.bytesDownloaded.Load(),
		RateLimitWait:   time.Duration(c.rateLimitWait.Load()),
	}
}

func New(cfg Config) *Client {
	cfg = cfg.withDefaults()
	c := &Client{
		cfg:   cfg,
		lims:  make(map[string]*rate.Limiter),
		cache: make(map[string]*Response),
	}
	transport := &http.Transport{
		TLSClientConfig:       cfg.TLSClientConfig,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: cfg.RequestTimeout,
	}
	if cfg.Dialer != nil {
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return cfg.Dialer(ctx, network, addr)
		}
	}
	c.hc = &http.Client{
		Transport: transport,
		Timeout:   cfg.RequestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= cfg.MaxRedirects {
				return fmt.Errorf("too many redirects (>%d)", cfg.MaxRedirects)
			}
			// Allow redirects that stay within the same registrable
			// domain (eTLD+1). example.com → www.example.com follows;
			// example.com → attacker.com still stops. This is the
			// fix for apex↔www redirects, which otherwise produced
			// empty home bodies and false-OK findings.
			if !cfg.AllowCrossHost && len(via) > 0 {
				if !sameRegistrableDomain(via[0].URL, req.URL) {
					return http.ErrUseLastResponse
				}
			}
			return nil
		},
	}
	return c
}

func (c *Client) limiter(host string) *rate.Limiter {
	c.limMu.Lock()
	defer c.limMu.Unlock()
	lim, ok := c.lims[host]
	if !ok {
		lim = rate.NewLimiter(rate.Limit(c.cfg.PerHostRPS), c.cfg.PerHostBurst)
		c.lims[host] = lim
	}
	return lim
}

// Get returns a cached Response for the URL, fetching it once if needed.
// Two concurrent callers for the same URL will both get the same Response.
// Errors during fetch are stored on Response.FetchError; the method itself
// only returns an error if the URL is malformed.
func (c *Client) Get(ctx context.Context, rawurl string) (*Response, error) {
	key, err := canonicalURL(rawurl)
	if err != nil {
		return nil, err
	}

	c.cacheMu.Lock()
	if r, ok := c.cache[key]; ok {
		c.cacheMu.Unlock()
		c.cacheHits.Add(1)
		return r, nil
	}
	c.cacheMu.Unlock()

	r := c.Fetch(ctx, rawurl)

	c.cacheMu.Lock()
	// Re-check in case another goroutine raced ahead.
	if existing, ok := c.cache[key]; ok {
		c.cacheMu.Unlock()
		return existing, nil
	}
	c.cache[key] = r
	c.cacheMu.Unlock()
	return r, nil
}

// LearnForbidden finds out what a 403 from origin ("https://host") means, by
// asking for a path that cannot exist. A site that says it is not there means
// its 403s; one that answers 403 to that too may be blocking the scanner, and
// its 403s say nothing about any path. Call it before other requests.
func (c *Client) LearnForbidden(ctx context.Context, origin string) {
	control := c.Fetch(ctx, origin+"/spar-"+strings.ToLower(rand.Text()))
	c.deniesAll = control.FetchError == nil && control.Status == http.StatusForbidden && !meansMissing(control)
	if c.deniesAll || !control.Answered() {
		c.distrust403 = origin
	}
}

// DeniesAll reports whether the site answered 403 to a path that cannot exist.
func (c *Client) DeniesAll() bool { return c.deniesAll }

// meansMissing recognizes the 403s that stand for a 404: file storage (S3, GCS)
// whose contents may not be listed, and an AWS API without such a route.
func meansMissing(r *Response) bool {
	return bytes.Contains(r.Body, []byte("<Code>AccessDenied</Code>")) || bytes.Contains(r.Body, []byte(`"Missing Authentication Token"`))
}

// Fetch performs an uncached request. Use this when the caller manages caching
// or when a fresh fetch is required (e.g. probing a path that may change).
func (c *Client) Fetch(ctx context.Context, rawurl string) *Response {
	r := &Response{URL: rawurl}

	u, err := url.Parse(rawurl)
	if err != nil {
		r.FetchError = err
		return r
	}

	waitStart := time.Now()
	if err := c.limiter(u.Host).Wait(ctx); err != nil {
		r.FetchError = err
		return r
	}
	c.rateLimitWait.Add(int64(time.Since(waitStart)))
	c.requestsIssued.Add(1)

	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawurl, nil)
	if err != nil {
		r.FetchError = err
		return r
	}
	req.Header.Set("User-Agent", c.cfg.UserAgent)
	req.Header.Set("Accept", "*/*")

	resp, err := c.hc.Do(req)
	if err != nil {
		// http.ErrUseLastResponse means a redirect we declined to follow;
		// resp is still populated.
		if !errors.Is(err, http.ErrUseLastResponse) {
			r.FetchError = err
			r.Latency = time.Since(start)
			return r
		}
	}
	if resp == nil {
		r.FetchError = fmt.Errorf("nil response")
		r.Latency = time.Since(start)
		return r
	}
	defer resp.Body.Close()

	r.Status = resp.StatusCode
	r.Proto = resp.Proto
	r.Header = resp.Header.Clone()
	r.Final = resp.Request.URL

	body, truncated, err := readBounded(resp.Body, c.cfg.MaxBodyBytes)
	if err != nil {
		r.FetchError = err
		r.Latency = time.Since(start)
		return r
	}
	r.Body = body
	r.Truncated = truncated
	r.Forbidden = r.Status == http.StatusForbidden && u.Scheme+"://"+u.Host == c.distrust403 && !meansMissing(r)
	c.bytesDownloaded.Add(int64(len(body)))
	r.Latency = time.Since(start)
	return r
}

// UserAgent returns the configured UA — handy for checks that need to echo it
// (e.g. when constructing a User-Agent in evidence).
func (c *Client) UserAgent() string { return c.cfg.UserAgent }

func readBounded(r io.Reader, limit int64) ([]byte, bool, error) {
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	truncated := n > limit
	if truncated {
		return buf.Bytes()[:limit], true, nil
	}
	return buf.Bytes(), false, nil
}

func sameHost(a, b *url.URL) bool {
	return strings.EqualFold(a.Hostname(), b.Hostname())
}

// sameRegistrableDomain reports whether two URLs share the same eTLD+1
// (e.g. example.com vs www.example.com → true). Used for the
// CheckRedirect gate so apex↔www redirects follow without opening the
// door to attacker.com redirects.
func sameRegistrableDomain(a, b *url.URL) bool {
	ah, err1 := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(a.Hostname()))
	bh, err2 := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(b.Hostname()))
	if err1 != nil || err2 != nil {
		// On TLDs publicsuffix doesn't know about (rare), fall back to
		// strict hostname equality to stay conservative.
		return sameHost(a, b)
	}
	return ah == bh
}

func canonicalURL(rawurl string) (string, error) {
	u, err := url.Parse(rawurl)
	if err != nil {
		return "", err
	}
	u.Fragment = ""
	u.Host = strings.ToLower(u.Host)
	return u.String(), nil
}
