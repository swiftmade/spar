package recon

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"

	"github.com/swiftmade/spar/scanner/internal/httpclient"
)

// FixedPaths is the polite, fixed list of paths recon fetches from the target.
// Checks read these from the httpclient cache; they don't refetch.
var FixedPaths = []string{
	"/robots.txt",
	"/sitemap.xml",
	"/.well-known/security.txt",
}

// gatherHTTP fetches the home page over both schemes (so we can detect HTTP→
// HTTPS redirects later) plus the fixed path list. Errors per request are
// captured on the corresponding ResponseInfo; checks decide whether to treat
// them as findings.
//
// Returns a WAFBlock if either home response looks like a WAF challenge/block
// page (so the engine can abort the checks phase and tell the user instead
// of running body-scanning checks against a challenge page).
func gatherHTTPWithBlockDetect(ctx context.Context, host string, scheme string, client *httpclient.Client, out *HTTPInfo) WAFBlock {
	gatherHTTP(ctx, host, scheme, client, out)
	for _, s := range []string{"https", "http"} {
		info := out.Home[s]
		if info == nil || info.URL == "" {
			continue
		}
		resp, err := client.Get(ctx, info.URL)
		if err != nil || resp == nil || resp.FetchError != nil {
			continue
		}
		if block := detectWAFBlock(info.URL, resp.Status, resp.Header, resp.Body); block.Vendor != "" {
			return block
		}
	}
	return WAFBlock{}
}

func gatherHTTP(ctx context.Context, host string, scheme string, client *httpclient.Client, out *HTTPInfo) {
	out.Home = map[string]*ResponseInfo{}
	out.Paths = map[string]*ResponseInfo{}
	client.LearnForbidden(ctx, scheme+"://"+host)

	// Home over both schemes — checks need to know if http:// works and where
	// it redirects to, regardless of the configured target scheme.
	for _, s := range []string{"http", "https"} {
		base := s + "://" + host
		resp, err := client.Get(ctx, base+"/")
		if err != nil {
			out.Home[s] = &ResponseInfo{URL: base + "/", Error: err.Error()}
			continue
		}
		out.Home[s] = responseInfo(resp)
	}
	// Many firewalls drop what they do not allow, so port 443 of a site without
	// https often times out. Twice, while http answers, is no hiccup.
	if https := out.Home["https"]; out.Home["http"].Answered() && dropped(ctx, client, https.URL) {
		https.Failure = FailureAbsent
	}

	// Fixed paths fetched only against the configured target scheme — that's
	// the live origin we're auditing.
	base := scheme + "://" + host
	for _, p := range FixedPaths {
		resp, err := client.Get(ctx, base+p)
		if err != nil {
			out.Paths[p] = &ResponseInfo{URL: base + p, Error: err.Error()}
			continue
		}
		out.Paths[p] = responseInfo(resp)
	}
}

// dropped reports whether connecting to the host of rawurl timed out, and does so again.
func dropped(ctx context.Context, client *httpclient.Client, rawurl string) bool {
	first, err := client.Get(ctx, rawurl)
	return err == nil && connectTimedOut(first) && connectTimedOut(client.Fetch(ctx, rawurl)) && ctx.Err() == nil
}

func connectTimedOut(r *httpclient.Response) bool {
	var (
		network *net.OpError
		request *url.Error
	)
	if errors.As(r.FetchError, &request) && request.URL != r.URL {
		return false // the site answered, and redirected to what timed out
	}
	return errors.As(r.FetchError, &network) && network.Op == "dial" && network.Timeout()
}

func failureOf(r *httpclient.Response) Failure {
	var (
		certificate *tls.CertificateVerificationError
		notTLS      tls.RecordHeaderError
		network     *net.OpError
		request     *url.Error
	)
	switch err := r.FetchError; {
	// Go reports an alert from the server as a "remote error".
	case errors.As(err, &certificate), errors.As(err, &network) && network.Op == "remote error":
		return FailureTLS
	case errors.As(err, &request) && request.URL != r.URL:
		return "" // the site answered, and redirected to what failed
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, http.ErrSchemeMismatch), errors.As(err, &notTLS):
		return FailureAbsent
	}
	return ""
}

func responseInfo(r *httpclient.Response) *ResponseInfo {
	info := &ResponseInfo{
		URL:       r.URL,
		Status:    r.Status,
		LatencyMS: r.Latency.Milliseconds(),
		BytesRead: len(r.Body),
		Truncated: r.Truncated,
		Forbidden: r.Forbidden,
	}
	if r.Final != nil {
		info.FinalURL = r.Final.String()
	}
	if r.FetchError != nil {
		info.Error = r.FetchError.Error()
		info.Failure = failureOf(r)
	}
	if r.Header != nil {
		hdrs := make(map[string]string, len(r.Header))
		for k, vs := range r.Header {
			if len(vs) == 0 {
				continue
			}
			hdrs[k] = vs[0]
		}
		info.Headers = hdrs
		info.SetCookies = r.Header.Values("Set-Cookie")
		info.ContentType = strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	}
	return info
}
