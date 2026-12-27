package checks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/finding/catalog"
	"github.com/swiftmade/spar/scanner/internal/assets"
	"github.com/swiftmade/spar/scanner/internal/dnsx"
	"github.com/swiftmade/spar/scanner/internal/httpclient"
	"github.com/swiftmade/spar/scanner/internal/recon"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

const (
	passes       = "passes"
	fails        = "fails"
	inconclusive = "inconclusive"
	doesNotApply = "does not apply"
)

// run runs one check against what recon would have gathered, and says how it ended.
func run(t *testing.T, chk scancore.Check, r *recon.Result, client *http.Client, dns dnsx.Resolver) string {
	t.Helper()
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg := httpclient.Config{PerHostRPS: 200}
	if client != nil {
		cfg.TLSClientConfig = client.Transport.(*http.Transport).TLSClientConfig
	}
	res, err := chk.Run(context.Background(), &scancore.ScanContext{
		TargetHost: "example.com", TargetScheme: "https", HTTP: httpclient.New(cfg), DNS: dns, Recon: r, Catalog: cat,
	})
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case res.Skipped && !res.Incomplete:
		return doesNotApply
	case res.Skipped && len(res.Findings) == 0:
		return inconclusive
	case res.Skipped:
		return "partly " + string(res.Findings[0].Outcome)
	case len(res.Findings) > 0 && res.Findings[0].Outcome == finding.OutcomeFail:
		return fails
	}
	return passes
}

func home(https, http *recon.ResponseInfo) *recon.Result {
	return &recon.Result{HTTP: recon.HTTPInfo{Home: map[string]*recon.ResponseInfo{"https": https, "http": http}}}
}

// An error page's headers and cookies are not the site's.
func TestHomePageChecksIgnoreErrorPages(t *testing.T) {
	headers := map[string]string{"Content-Security-Policy": "default-src 'self'", "Strict-Transport-Security": "max-age=31536000"}
	cookies := []string{"theme=dark; Secure"}
	ok := &recon.ResponseInfo{URL: "https://example.com/", Status: 200, Headers: headers, SetCookies: cookies}
	broken := &recon.ResponseInfo{URL: "https://example.com/", Status: 503, Headers: headers, SetCookies: cookies}
	plain := &recon.ResponseInfo{URL: "http://example.com/", Status: 200, Headers: headers}
	refused := &recon.ResponseInfo{Error: "connection refused", Failure: recon.FailureAbsent}
	timeout := &recon.ResponseInfo{URL: "https://example.com/", Error: "timeout"}

	for _, chk := range []scancore.Check{checkCSP, &versionDisclosure{}, &hstsCheck{}, &cookieSecurity{}, &httpsAvailable{}} {
		if got := run(t, chk, home(ok, ok), nil, nil); got != passes {
			t.Errorf("%s on a working site: %s", chk.ID(), got)
		}
		if got := run(t, chk, home(broken, plain), nil, nil); got != inconclusive {
			t.Errorf("%s with https answering 503: %s", chk.ID(), got)
		}
		if got := run(t, chk, home(timeout, plain), nil, nil); got != inconclusive {
			t.Errorf("%s with https timing out: %s", chk.ID(), got)
		}
	}
	if got := run(t, checkCSP, home(refused, plain), nil, nil); got != passes {
		t.Errorf("%s on a site without https: %s", checkCSP.ID(), got)
	}
}

func TestNoHTTPSNeedsProof(t *testing.T) {
	plain := &recon.ResponseInfo{URL: "http://example.com/", Status: 200}
	for name, tc := range map[string]struct {
		https *recon.ResponseInfo
		want  string
	}{
		"nothing listens":        {&recon.ResponseInfo{Error: "connection refused", Failure: recon.FailureAbsent}, fails},
		"browsers will not open": {&recon.ResponseInfo{Error: "certificate has expired", Failure: recon.FailureTLS}, fails},
		"redirects to http":      {&recon.ResponseInfo{Status: 200, FinalURL: "http://example.com/"}, fails},
		"timed out":              {&recon.ResponseInfo{Error: "timeout"}, inconclusive},
		"403 to everything":      {&recon.ResponseInfo{Status: 403, Forbidden: true}, passes},
	} {
		if got := run(t, &httpsAvailable{}, home(tc.https, plain), nil, nil); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

func TestNothingToCheckIsNotAFailedLook(t *testing.T) {
	plain := &recon.ResponseInfo{URL: "http://example.com/", Status: 200}
	noHTTPS := home(&recon.ResponseInfo{Error: "connection refused", Failure: recon.FailureAbsent}, plain)
	timeout := home(&recon.ResponseInfo{URL: "https://example.com/", Error: "timeout"}, plain)
	noHTTPS.TLS.Attempted, timeout.TLS.Attempted = true, true
	ok := home(&recon.ResponseInfo{URL: "https://example.com/", Status: 200}, plain)

	for _, chk := range []scancore.Check{&hstsCheck{}, &corsMisconfig{}, &mixedContent{}, &cookieSecurity{}, &tlsWeakVersions{}, &tlsCertExpiry{}, &tlsCertTrust{}, &tlsCertRevoked{}} {
		if got := run(t, chk, noHTTPS, nil, nil); got != doesNotApply {
			t.Errorf("%s on a site without https: %s", chk.ID(), got)
		}
		if got := run(t, chk, timeout, nil, nil); got != inconclusive {
			t.Errorf("%s with https timing out: %s", chk.ID(), got)
		}
	}
	for _, chk := range []scancore.Check{&sourceMapsCheck{}, &sentrySourceMaps{}} {
		if got := run(t, chk, ok, nil, nil); got != doesNotApply {
			t.Errorf("%s on a site without scripts: %s", chk.ID(), got)
		}
		if got := run(t, chk, timeout, nil, nil); got != inconclusive {
			t.Errorf("%s with an unknown home page: %s", chk.ID(), got)
		}
	}
	if got := run(t, &leakedKeys{}, home(&recon.ResponseInfo{Error: "timeout"}, nil), nil, nil); got != inconclusive {
		t.Errorf("leaked keys with nothing to read: %s", got)
	}

	withCert := func(status, err string) *recon.Result {
		return &recon.Result{TLS: recon.TLSInfo{Attempted: true, Reachable: true, Cert: &recon.CertInfo{RevocationStatus: status, RevocationError: err}}}
	}
	cnameFailed := &recon.Result{DNS: recon.DNSInfo{Errors: map[string]string{"CNAME": "SERVFAIL"}}}
	for name, tc := range map[string]struct {
		chk  scancore.Check
		r    *recon.Result
		want string
	}{
		"revocation: no responder":        {&tlsCertRevoked{}, withCert("", ""), doesNotApply},
		"revocation: responder is down":   {&tlsCertRevoked{}, withCert("", "timeout"), inconclusive},
		"revocation: responder is unsure": {&tlsCertRevoked{}, withCert("unknown", ""), inconclusive},
		"takeover: no CNAME":              {&subdomainTakeover{}, &recon.Result{}, doesNotApply},
		"takeover: CNAME lookup failed":   {&subdomainTakeover{}, cnameFailed, inconclusive},
	} {
		if got := run(t, tc.chk, tc.r, nil, nil); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

func TestMixedContentNeedsEveryPage(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/broken":
			w.WriteHeader(503)
		case "/mixed":
			_, _ = w.Write([]byte(`<img src="http://img.example.com/a.png">`))
		}
	}))
	defer srv.Close()
	for name, tc := range map[string]struct {
		pages     []string
		unreached []string
		want      string
	}{
		"all pages load":            {[]string{"/about"}, nil, passes},
		"one page answers 503":      {[]string{"/about", "/broken"}, nil, inconclusive},
		"one page never loaded":     {[]string{"/about"}, []string{srv.URL + "/gone"}, inconclusive},
		"found despite a 503":       {[]string{"/broken", "/mixed"}, nil, fails},
		"an http page that is down": {[]string{"/about"}, []string{"http://example.com/gone"}, passes},
	} {
		r := home(&recon.ResponseInfo{URL: srv.URL + "/", Status: 200}, nil)
		r.Pages = &recon.PageCrawl{Unreached: tc.unreached}
		for _, p := range tc.pages {
			r.Pages.Pages = append(r.Pages.Pages, recon.CrawledPage{URL: srv.URL + p})
		}
		if got := run(t, &mixedContent{}, r, srv.Client(), nil); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

func TestCORSNeedsAnAnswer(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		allow  bool
		home   recon.ResponseInfo
		want   string
	}{
		"no CORS headers":       {200, false, recon.ResponseInfo{Status: 200}, passes},
		"probe answered 429":    {429, false, recon.ResponseInfo{Status: 200}, inconclusive},
		"probe answered 503":    {503, false, recon.ResponseInfo{Status: 200}, inconclusive},
		"reflected origin":      {200, true, recon.ResponseInfo{Status: 200}, fails},
		"reflected, even so":    {503, true, recon.ResponseInfo{Status: 200}, fails},
		"a 404 is still a look": {404, false, recon.ResponseInfo{Status: 200}, passes},
		"403 to everything":     {403, false, recon.ResponseInfo{Status: 403, Forbidden: true}, inconclusive},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tc.allow {
				w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			w.WriteHeader(tc.status)
		}))
		tc.home.URL = srv.URL
		if got := run(t, &corsMisconfig{}, home(&tc.home, nil), nil, nil); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
		srv.Close()
	}
}

func TestSubdomainTakeoverNeedsAnAnswer(t *testing.T) {
	const closed = "http://127.0.0.1:1/"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dangling":
			http.Error(w, "No such app", 404)
		case "/broken":
			w.WriteHeader(503)
		}
	}))
	defer srv.Close()
	for name, tc := range map[string]struct{ https, http, want string }{
		"live app":                      {srv.URL + "/", srv.URL + "/", passes},
		"live app, http closed":         {srv.URL + "/", closed, passes},
		"app answers 503":               {srv.URL + "/broken", closed, inconclusive},
		"nothing answers":               {closed, closed, inconclusive},
		"dangling, seen only over http": {closed, srv.URL + "/dangling", fails},
	} {
		r := home(&recon.ResponseInfo{URL: tc.https}, &recon.ResponseInfo{URL: tc.http})
		r.DNS.CNAME = "acme.herokuapp.com"
		if got := run(t, &subdomainTakeover{}, r, nil, nil); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

func TestWeakTLSNeedsEveryOldVersionTried(t *testing.T) {
	tls := func(weak, untested []string) *recon.Result {
		return &recon.Result{TLS: recon.TLSInfo{Attempted: true, Reachable: true, WeakVersions: weak, UntestedVersions: untested}}
	}
	for name, tc := range map[string]struct {
		r    *recon.Result
		want string
	}{
		"both refused":                {tls(nil, nil), passes},
		"TLS 1.0 timed out":           {tls(nil, []string{"TLS 1.0"}), inconclusive},
		"only TLS 1.3 timed out":      {tls(nil, []string{"TLS 1.3"}), passes},
		"1.1 accepted, 1.0 timed out": {tls([]string{"TLS 1.1"}, []string{"TLS 1.0"}), fails},
	} {
		if got := run(t, &tlsWeakVersions{}, tc.r, nil, nil); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

type txtResolver struct {
	dnsx.Resolver
	txt []string
}

func (r txtResolver) TXT(context.Context, string) ([]string, error) { return r.txt, nil }

func TestEmailPolicyNeedsDNSAnswers(t *testing.T) {
	failed := func(record string) *recon.Result {
		return &recon.Result{DNS: recon.DNSInfo{Errors: map[string]string{record: "SERVFAIL"}}}
	}
	noDMARC := txtResolver{}
	for name, tc := range map[string]struct {
		chk  scancore.Check
		r    *recon.Result
		want string
	}{
		// Without mail a missing policy is no problem, so a failed MX lookup must not read as "no mail".
		"SPF: no records":         {&spfCheck{}, &recon.Result{}, passes},
		"SPF: MX lookup failed":   {&spfCheck{}, failed("MX"), inconclusive},
		"SPF: TXT lookup failed":  {&spfCheck{}, failed("TXT"), inconclusive},
		"DMARC: no records":       {&dmarcCheck{}, &recon.Result{}, passes},
		"DMARC: MX lookup failed": {&dmarcCheck{}, failed("MX"), inconclusive},
	} {
		if got := run(t, tc.chk, tc.r, nil, noDMARC); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

func TestSentrySourceMapsNeedsEveryScript(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken.js.map" {
			w.WriteHeader(503)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	for name, tc := range map[string]struct {
		asset assets.Asset
		want  string
	}{
		"no map":        {assets.Asset{URL: srv.URL + "/a.js"}, passes},
		"map fails":     {assets.Asset{URL: srv.URL + "/broken.js"}, inconclusive},
		"script failed": {assets.Asset{URL: srv.URL + "/a.js", FetchError: "timeout", Unanswered: true}, inconclusive},
		"script gone":   {assets.Asset{URL: srv.URL + "/a.js", FetchError: "http 404"}, passes},
	} {
		r := &recon.Result{
			Fingerprint: recon.Fingerprint{Technologies: []recon.Technology{{Name: "sentry"}}},
			Assets:      &assets.Graph{All: map[string]*assets.Asset{tc.asset.URL: &tc.asset}},
		}
		if got := run(t, &sentrySourceMaps{}, r, nil, nil); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

func TestSentrySourceMapsLooksAtEveryScript(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/39.js.map" {
			_, _ = w.Write([]byte(`{"version":3}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	g := &assets.Graph{All: map[string]*assets.Asset{}}
	for i := range 40 {
		u := fmt.Sprintf("%s/%d.js", srv.URL, i)
		g.All[u] = &assets.Asset{URL: u}
	}
	r := &recon.Result{Fingerprint: recon.Fingerprint{Technologies: []recon.Technology{{Name: "sentry"}}}, Assets: g}
	if got := run(t, &sentrySourceMaps{}, r, nil, nil); got != fails {
		t.Errorf("one public map among 40 scripts: %s", got)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGoogleKeyThatCouldNotBeVerified(t *testing.T) {
	const key = "AIzaEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<script>k="` + key + `"</script>`))
	}))
	defer srv.Close()
	original := http.DefaultTransport
	defer func() { http.DefaultTransport = original }()

	for name, tc := range map[string]struct {
		body string
		err  error
		want string
	}{
		"unrestricted":         {`{"status":"OK"}`, nil, fails},
		"restricted":           {`{"status":"REQUEST_DENIED","error_message":"API keys with referer restrictions cannot be used with this API."}`, nil, passes},
		"over its quota":       {`{"status":"OVER_QUERY_LIMIT"}`, nil, inconclusive},
		"Google has a problem": {`{"status":"UNKNOWN_ERROR"}`, nil, inconclusive},
		"not Google's API":     {`<h1>Proxy error</h1>`, nil, inconclusive},
		"no connection":        {"", errors.New("connection reset"), inconclusive},
	} {
		http.DefaultTransport = roundTripper(func(*http.Request) (*http.Response, error) {
			if tc.err != nil {
				return nil, tc.err
			}
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})
		if got := run(t, &leakedKeys{}, home(&recon.ResponseInfo{URL: srv.URL, Status: 200}, nil), nil, nil); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}
