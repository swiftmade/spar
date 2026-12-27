package scanner

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/recon"
	"github.com/swiftmade/spar/scanner/report"
)

type recorder struct {
	mu     sync.Mutex
	events []report.Event
}

func (r *recorder) OnEvent(e report.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) findings() []finding.Finding {
	var out []finding.Finding
	for _, e := range r.events {
		if e.Kind == report.EventFinding {
			out = append(out, *e.Finding)
		}
	}
	return out
}

// end returns the check's check.end event, or nil if it never ran.
func (r *recorder) end(check string) *report.Event {
	for i, e := range r.events {
		if e.Kind == report.EventCheckEnd && e.CheckID == check {
			return &r.events[i]
		}
	}
	return nil
}

// site answers each path with its handler, and everything else with 404.
type site map[string]http.HandlerFunc

func (s site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h, ok := s[r.URL.Path]; ok {
		h(w, r)
		return
	}
	http.NotFound(w, r)
}

func body(contentType, text string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write([]byte(text))
	}
}

func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

func drop(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }

func scan(t *testing.T, h http.Handler, only string) *recorder {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	rec := &recorder{}
	err := Scan(context.Background(), Target{Host: strings.TrimPrefix(srv.URL, "http://"), Scheme: "http"}, ScanOptions{
		AllowPrivateIPs:          true,
		PageCrawlLimit:           -1,
		PerHostRequestsPerSecond: 200,
		DNSServer:                "127.0.0.1:1", // nothing listens here: no test depends on the network
		Only:                     []string{only},
	}, rec)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

const (
	passes       = "passes"
	fails        = "fails"
	inconclusive = "inconclusive"
	doesNotApply = "does not apply"
	// The check reports what it found, and says that it could not look everywhere.
	failsPartly = "fails, but incomplete"
)

func verdict(t *testing.T, rec *recorder, check string) string {
	t.Helper()
	end := rec.end(check)
	if end == nil {
		t.Fatalf("%s never ended", check)
	}
	if end.Skipped && end.SkipNote == "" {
		t.Errorf("%s was skipped without a reason", check)
	}
	if end.CheckName == "" || end.CheckName == check {
		t.Errorf("%s ended without a name for people", check)
	}
	found := rec.findings()
	switch {
	case end.Skipped && !end.Incomplete:
		return doesNotApply
	case len(found) == 0 && end.Skipped:
		return inconclusive
	case len(found) == 0:
		return passes
	case found[0].Outcome == finding.OutcomeFail && end.Skipped:
		return failsPartly
	case found[0].Outcome == finding.OutcomeFail:
		return fails
	case end.Skipped:
		return "passes, but incomplete"
	}
	return passes
}

const (
	envFile     = "APP_KEY=example\nDB_HOST=db.example.com\nDB_NAME=acme\n"
	sqlDump     = "-- MySQL dump 10.13\n"
	sourceMap   = `{"version":3,"sources":["app.ts"],"mappings":""}`
	fakeAWSKey  = "AKIAEXAMPLEEXAMPLE00"
	introBlock  = `{"errors":[{"message":"GraphQL introspection is not allowed"}]}`
	introOpen   = `{"data":{"__schema":{"types":[{"name":"Query","kind":"OBJECT"}]}}}`
	swaggerPage = `<div id="swagger-ui"></div>`
	adminSpec   = `{"openapi":"3.0.0","paths":{"/admin/users":{}}}`
)

func TestPassNeedsAnswers(t *testing.T) {
	home := body("text/html", "<h1>Acme</h1>")
	page := func(html string) http.HandlerFunc { return body("text/html", html) }
	env := func(h http.HandlerFunc) site { return site{"/": home, "/.env": h} }

	for name, tc := range map[string]struct {
		check string
		site  site
		want  string
	}{
		"healthy site":          {"exposure.env", site{"/": home}, passes},
		"public file":           {"exposure.env", env(body("text/plain", envFile)), fails},
		"catch-all page":        {"exposure.env", env(home), passes},
		"401":                   {"exposure.env", env(status(401)), passes},
		"403":                   {"exposure.env", env(status(403)), passes},
		"410":                   {"exposure.env", env(status(410)), passes},
		"redirect to the home":  {"exposure.env", env(http.RedirectHandler("/", 302).ServeHTTP), passes},
		"redirect to elsewhere": {"exposure.env", env(http.RedirectHandler("https://login.example.com/", 302).ServeHTTP), passes},
		"429":                   {"exposure.env", env(status(429)), inconclusive},
		"500":                   {"exposure.env", env(status(500)), inconclusive},
		"503":                   {"exposure.env", env(status(503)), inconclusive},
		"dropped connection":    {"exposure.env", env(drop), inconclusive},

		"one of many paths fails": {"exposure.backup-files", site{"/": home, "/backup.sql": drop}, inconclusive},
		"one path hits, another fails": {
			"exposure.backup-files", site{"/": home, "/backup.sql": drop, "/dump.sql": body("text/plain", sqlDump)}, fails,
		},

		"vcs files: all answered": {"exposure.vcs-files", site{"/": home}, passes},
		"vcs files: one fails":    {"exposure.vcs-files", site{"/": home, "/.npmrc": status(503)}, inconclusive},
		"vcs files: hit and failure": {
			"exposure.vcs-files", site{"/": home, "/.npmrc": status(503), "/.gitignore": body("text/plain", "*.log\n")}, fails,
		},

		"openapi: all answered": {"exposure.openapi-docs", site{"/": home, "/docs": page(swaggerPage)}, passes},
		"openapi: one fails":    {"exposure.openapi-docs", site{"/": home, "/openapi.json": status(503)}, inconclusive},
		"openapi: public docs found, but the spec that may list admin routes fails": {
			"exposure.openapi-docs", site{"/": home, "/docs": page(swaggerPage), "/openapi.json": status(503)}, inconclusive,
		},
		"openapi: admin routes found": {
			"exposure.openapi-docs", site{"/": home, "/docs": status(503), "/openapi.json": body("application/json", adminSpec)}, fails,
		},

		"graphql: introspection blocked": {"graphql.introspection", site{"/": home, "/graphql": body("application/json", introBlock)}, passes},
		"graphql: blocked on one endpoint, another fails": {
			"graphql.introspection", site{"/": home, "/graphql": body("application/json", introBlock), "/api/graphql": status(502)}, inconclusive,
		},
		"graphql: open on one endpoint, another fails": {
			"graphql.introspection", site{"/": home, "/graphql": body("application/json", introOpen), "/api/graphql": status(502)}, fails,
		},

		"graphql: no endpoint": {"graphql.introspection", site{"/": home}, doesNotApply},
		"graphql: none found, one fails": {
			"graphql.introspection", site{"/": home, "/query": status(429)}, inconclusive,
		},

		"robots: none":  {"exposure.robots-tells", site{"/": home}, doesNotApply},
		"robots: fails": {"exposure.robots-tells", site{"/": home, "/robots.txt": status(429)}, inconclusive},

		"source maps: none": {
			"source-maps", site{"/": page(`<script src="/a.js"></script>`), "/a.js": body("text/javascript", "1")}, passes,
		},
		"source maps: script is gone": {"source-maps", site{"/": page(`<script src="/a.js"></script>`)}, passes},
		"source maps: map fails": {
			"source-maps", site{"/": page(`<script src="/a.js"></script>`), "/a.js": body("text/javascript", "1"), "/a.js.map": status(503)}, inconclusive,
		},
		"source maps: script fails": {
			"source-maps", site{"/": page(`<script src="/a.js"></script>`), "/a.js": drop}, inconclusive,
		},
		"source maps: inlined in the script": {
			"source-maps", site{"/": page(`<script src="/a.js"></script>`), "/a.js": body("text/javascript", "1\n//# sourceMappingURL=data:application/json;base64,e30=\n")}, passes,
		},
		"source maps: hit and failure": {
			"source-maps", site{
				"/":         page(`<script src="/a.js"></script><script src="/b.js"></script>`),
				"/a.js":     body("text/javascript", "1"),
				"/a.js.map": body("application/json", sourceMap),
				"/b.js":     status(503),
			}, fails,
		},

		"leaked keys: none": {
			"leak.credentials", site{"/": page(`<script src="/a.js"></script>`), "/a.js": body("text/javascript", `require("node:fs")`)}, passes,
		},
		"leaked keys: script fails": {
			"leak.credentials", site{"/": page(`<script src="/a.js"></script>`), "/a.js": status(503)}, inconclusive,
		},
		// Each key is a finding of its own, so one found must not vouch for the script that failed.
		"leaked keys: key in the page, script fails": {
			"leak.credentials", site{"/": page(`<script>k="` + fakeAWSKey + `"</script><script src="/a.js"></script>`), "/a.js": drop}, failsPartly,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := verdict(t, scan(t, tc.site, tc.check), tc.check); got != tc.want {
				t.Errorf("%s %s, want: %s", tc.check, got, tc.want)
			}
		})
	}
}

// A 403 says a file is not public, unless the site answers 403 whatever is asked: then it may be blocking the scanner.
func TestForbiddenNeedsASiteThatCanSayNotFound(t *testing.T) {
	home := body("text/html", "<h1>Acme</h1>")
	denied := func(contentType, text string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(403)
			_, _ = w.Write([]byte(text))
		}
	}
	forbidden := denied("text/html", "<h1>Forbidden</h1>")
	jenkins := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Jenkins", "2.440")
			w.WriteHeader(code)
		}
	}
	const env, csp = "exposure.env", "headers.csp"

	for name, tc := range map[string]struct {
		site  site
		other http.HandlerFunc // answers every other path
		check string
		want  string
	}{
		"only dotfiles are denied":         {site{"/": home, "/.env": forbidden}, status(404), env, passes},
		"every path but the home page":     {site{"/": home}, forbidden, env, inconclusive},
		"the home page is still judged":    {site{"/": home}, forbidden, csp, fails},
		"every path, the home page too":    {site{}, forbidden, env, inconclusive},
		"a denied home page is not judged": {site{}, forbidden, csp, inconclusive},
		"a public file among the denied":   {site{"/": home, "/.env": body("text/plain", envFile)}, forbidden, env, fails},
		"unknown whether it can say 404":   {site{"/": home, "/.env": forbidden}, status(503), env, inconclusive},
		"file storage without listing":     {site{"/": home}, denied("application/xml", "<Error><Code>AccessDenied</Code></Error>"), env, passes},
		"an API without that route":        {site{"/": home}, denied("application/json", `{"message":"Missing Authentication Token"}`), env, passes},
		// Not aborted, as TLS and DNS say as much as ever. Inconclusive here because no DNS server listens.
		"the other checks still run": {site{}, forbidden, "dns.dmarc", inconclusive},
		"Jenkins behind a login":     {site{"/login": jenkins(200)}, jenkins(403), "jenkins.exposed", fails},
	} {
		t.Run(name, func(t *testing.T) {
			var made []string // paths that cannot exist
			rec := scan(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if h, ok := tc.site[r.URL.Path]; ok {
					h(w, r)
					return
				}
				if strings.HasPrefix(r.URL.Path, "/spar-") {
					made = append(made, r.URL.Path)
				}
				tc.other(w, r)
			}), tc.check)
			if got := verdict(t, rec, tc.check); got != tc.want {
				t.Errorf("%s %s, want: %s", tc.check, got, tc.want)
			}
			if len(made) != 1 {
				t.Errorf("asked for paths that cannot exist: %q, want one", made)
			}
		})
	}
}

func TestReasonForAnIncompleteCheck(t *testing.T) {
	page := body("text/html", `<script src="/a.js?token=not-a-real-token#part"></script>`)
	note := scan(t, site{"/": page, "/a.js": status(503)}, "source-maps").end("source-maps").SkipNote
	if !strings.HasSuffix(note, "/a.js") || strings.Contains(note, "token") {
		t.Errorf("got reason %q, want the script without its query", note)
	}
	note = scan(t, status(403), "exposure.env").end("exposure.env").SkipNote
	if !strings.Contains(note, "may be blocking spar") {
		t.Errorf("the reason does not say that spar may be blocked: %q", note)
	}
}

func TestBareURLs(t *testing.T) {
	for in, want := range map[string]string{
		"no usable answer from https://a.example.com/x.js?v=1,2, https://b.example.com/y and 2 more": "no usable answer from https://a.example.com/x.js, https://b.example.com/y and 2 more",
		`Get "https://user:pass@example.com/p?q=1#f": EOF`:                                           `Get "https://example.com/p": EOF`,
		"HTTPS://user@example.com":                                                                   "HTTPS://example.com",
		"https://example.com/@acme/app.js#x":                                                         "https://example.com/@acme/app.js",
		"no usable answer from /.env":                                                                "no usable answer from /.env",
	} {
		if got := bareURLs(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
}

func TestSiteAnsweringOnlyServerErrorsIsUnreachable(t *testing.T) {
	rec := scan(t, status(503), "exposure.env")
	found := rec.findings()
	if len(found) != 1 || found[0].CatalogID != "scan.unreachable" {
		t.Fatalf("got findings %+v, want only scan.unreachable", found)
	}
	if !strings.Contains(found[0].Subtitle, "503") {
		t.Errorf("subtitle does not say what the site answered: %q", found[0].Subtitle)
	}
	if rec.end("exposure.env") != nil {
		t.Error("checks ran against a site that only answers 503")
	}
}

// dnsWithCNAME starts a DNS server on which every name is an alias of target, and lives on this machine.
func dnsWithCNAME(t *testing.T, target string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		hdr := dns.RR_Header{Name: q.Question[0].Name, Rrtype: q.Question[0].Qtype, Class: dns.ClassINET, Ttl: 60}
		switch hdr.Rrtype {
		case dns.TypeCNAME:
			m.Answer = []dns.RR{&dns.CNAME{Hdr: hdr, Target: dns.Fqdn(target)}}
		case dns.TypeA:
			m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(127, 0, 0, 1)}}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return l.Addr().String()
}

// Some services answer an unclaimed domain with a 5xx, so an outage may be a takeover waiting to happen.
func TestTakeoverIsReportedWhenTheHomePageIsAServerError(t *testing.T) {
	const takeover = "exposure.subdomain-takeover"
	answer := func(code int, text string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Server", "Varnish")
			w.WriteHeader(code)
			_, _ = w.Write([]byte(text))
		}
	}
	unknown := answer(500, "Fastly error: unknown domain: www.example.com. Please check that this domain has been added to a service.")

	for name, tc := range map[string]struct {
		home       http.HandlerFunc
		cname      string
		only, skip []string
		want       string // the one finding
		ended      bool   // the takeover check ran
	}{
		"unclaimed at Fastly":          {unknown, "acme.global.fastly.net", nil, nil, takeover, true},
		"selected with --only":         {unknown, "acme.global.fastly.net", []string{takeover}, nil, takeover, true},
		"left out by --only":           {unknown, "acme.global.fastly.net", []string{"exposure.env"}, nil, "scan.unreachable", false},
		"left out by --skip":           {unknown, "acme.global.fastly.net", nil, []string{takeover}, "scan.unreachable", false},
		"claimed, but its app is down": {answer(503, "first byte timeout"), "acme.global.fastly.net", nil, nil, "scan.unreachable", true},
		"not a service we know":        {unknown, "lb.example.com", nil, nil, "scan.unreachable", true},
		"never answered":               {drop, "acme.global.fastly.net", nil, nil, "scan.unreachable", false},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(tc.home)
			defer srv.Close()
			_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
			rec := &recorder{}
			err := Scan(context.Background(), Target{Host: "www.example.com:" + port, Scheme: "http"}, ScanOptions{
				AllowPrivateIPs: true, PageCrawlLimit: -1, PerHostRequestsPerSecond: 200, DNSServer: dnsWithCNAME(t, tc.cname), Only: tc.only, Skip: tc.skip,
			}, rec)
			if err != nil {
				t.Fatal(err)
			}
			found := rec.findings()
			if len(found) != 1 || found[0].CatalogID != tc.want || found[0].Outcome != finding.OutcomeFail {
				t.Errorf("got findings %+v, want only %s", found, tc.want)
			}
			end := rec.end(takeover)
			if (end != nil) != tc.ended {
				t.Errorf("takeover check ran: %t", end != nil)
			}
			if end != nil && end.Skipped != (tc.want != takeover) {
				t.Errorf("takeover check skipped: %t", end.Skipped)
			}
			for _, e := range rec.events {
				if e.Kind == report.EventCheckEnd && e.CheckID != takeover {
					t.Errorf("%s ended, though the site could not be judged", e.CheckID)
				}
			}
			if last := rec.events[len(rec.events)-1]; last.Summary == nil || last.Summary.Grade != "—" {
				t.Errorf("a site that is down was graded: %+v", last.Summary)
			}
		})
	}
}

func TestUnreachableSiteThatNeverAnswered(t *testing.T) {
	found := scan(t, http.HandlerFunc(drop), "exposure.env").findings()
	if len(found) != 1 || found[0].CatalogID != "scan.unreachable" {
		t.Fatalf("got findings %+v, want only scan.unreachable", found)
	}
	if !strings.Contains(found[0].Subtitle, "neither https:// nor http:// answered") {
		t.Errorf("got subtitle %q", found[0].Subtitle)
	}
}

func TestHomeReachable(t *testing.T) {
	ok, broken := &recon.ResponseInfo{Status: 200}, &recon.ResponseInfo{Status: 502}
	refused := &recon.ResponseInfo{Error: "connection refused"}
	for name, tc := range map[string]struct {
		https, http *recon.ResponseInfo
		want        bool
	}{
		"both fine":                 {ok, ok, true},
		"https broken, http fine":   {broken, ok, true},
		"https fine, http broken":   {ok, broken, true},
		"https broken, http closed": {broken, refused, false},
		"both broken":               {broken, broken, false},
		"a 404 home is an answer":   {&recon.ResponseInfo{Status: 404}, refused, true},
		"403 to everything":         {&recon.ResponseInfo{Status: 403, Forbidden: true}, refused, true},
	} {
		r := &recon.Result{HTTP: recon.HTTPInfo{Home: map[string]*recon.ResponseInfo{"https": tc.https, "http": tc.http}}}
		if got := homeReachable(r); got != tc.want {
			t.Errorf("%s: got %t", name, got)
		}
	}
}

func TestCheckCutShortByTheTimeoutIsNotClean(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	home := func(w http.ResponseWriter, r *http.Request) { body("text/html", "<h1>Acme</h1>")(w, r) }
	srv := httptest.NewServer(site{"/": home, "/favicon.ico": func(http.ResponseWriter, *http.Request) { cancel() }})
	defer srv.Close()
	rec := &recorder{}
	_ = Scan(ctx, Target{Host: strings.TrimPrefix(srv.URL, "http://"), Scheme: "http"}, ScanOptions{
		AllowPrivateIPs: true, PageCrawlLimit: -1, PerHostRequestsPerSecond: 200, DNSServer: "127.0.0.1:1", Only: []string{"leak.credentials"},
	}, rec)
	if got := verdict(t, rec, "leak.credentials"); got != inconclusive {
		t.Errorf("got: %s", got)
	}
}
