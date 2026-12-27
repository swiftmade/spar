package apps

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/finding/catalog"
	"github.com/swiftmade/spar/scanner/internal/assets"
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

func run(t *testing.T, chk scancore.Check, siteURL string, scripts ...*assets.Asset) string {
	t.Helper()
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	r := &recon.Result{
		HTTP:   recon.HTTPInfo{Home: map[string]*recon.ResponseInfo{"http": {URL: siteURL + "/", Status: 200}}},
		Assets: &assets.Graph{All: map[string]*assets.Asset{}},
	}
	for _, a := range scripts {
		r.Assets.All[a.URL] = a
	}
	res, err := chk.Run(context.Background(), &scancore.ScanContext{
		TargetHost: strings.TrimPrefix(siteURL, "http://"), TargetScheme: "http", HTTP: httpclient.New(httpclient.Config{PerHostRPS: 200, Dialer: nil}), Recon: r, Catalog: cat,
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

type answer struct {
	status int
	body   string
}

func TestAppChecksNeedAnswers(t *testing.T) {
	const listing, jenkins = "<title>Index of /wp-content</title>", "<title>Dashboard [Jenkins]</title>"
	for name, tc := range map[string]struct {
		chk     scancore.Check
		answers map[string]answer // any other path answers 404
		want    string
	}{
		"users: route disabled":  {&wpUserEnum{}, nil, passes},
		"users: forbidden":       {&wpUserEnum{}, map[string]answer{"/wp-json/wp/v2/users": {403, ""}}, passes},
		"users: rate limited":    {&wpUserEnum{}, map[string]answer{"/wp-json/wp/v2/users": {429, ""}}, inconclusive},
		"users: listed":          {&wpUserEnum{}, map[string]answer{"/wp-json/wp/v2/users": {200, `[{"slug":"editor"}]`}}, fails},
		"xmlrpc: gone":           {&wpXMLRPC{}, nil, passes},
		"xmlrpc: server error":   {&wpXMLRPC{}, map[string]answer{"/xmlrpc.php": {503, ""}}, inconclusive},
		"xmlrpc: reachable":      {&wpXMLRPC{}, map[string]answer{"/xmlrpc.php": {405, "XML-RPC server accepts POST requests only."}}, fails},
		"listing: none":          {&wpUploadsListing{}, nil, passes},
		"listing: one fails":     {&wpUploadsListing{}, map[string]answer{"/wp-content/plugins/": {500, ""}}, inconclusive},
		"listing: hit and error": {&wpUploadsListing{}, map[string]answer{"/wp-content/plugins/": {500, ""}, "/wp-content/themes/": {200, listing}}, fails},
		"jenkins: gone":          {&jenkinsExposed{}, nil, passes},
		"jenkins: login fails":   {&jenkinsExposed{}, map[string]answer{"/login": {502, ""}}, inconclusive},
		"jenkins: open":          {&jenkinsExposed{}, map[string]answer{"/": {200, jenkins}, "/login": {502, ""}}, fails},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				a, ok := tc.answers[r.URL.Path]
				if !ok {
					a.status = 404
				}
				w.WriteHeader(a.status)
				_, _ = w.Write([]byte(a.body))
			}))
			defer srv.Close()
			if got := run(t, tc.chk, srv.URL); got != tc.want {
				t.Errorf("%s, want %s", got, tc.want)
			}
		})
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBackendChecksNeedAnswers(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	anonKey := b64([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + b64([]byte(`{"iss":"supabase","ref":"exampleexampleexample","role":"anon"}`)) + "." + strings.Repeat("x", 43)
	firebasePage := `"https://acme-example.firebaseio.com"`
	supabasePage := `"https://exampleexampleexample.supabase.co" "` + anonKey + `"`
	schema := `{"paths":{"/":{},"/orders":{}}}`
	broken := &assets.Asset{URL: "http://example.com/app.js", FetchError: "http 503", Unanswered: true}

	original := http.DefaultTransport
	defer func() { http.DefaultTransport = original }()
	for name, tc := range map[string]struct {
		chk     scancore.Check
		page    string
		answer  answer // status 0: the request fails
		scripts []*assets.Asset
		want    string
	}{
		"firebase: closed":                  {&firebaseRealtimeOpen{}, firebasePage, answer{401, `{"error":"Permission denied"}`}, nil, passes},
		"firebase: open":                    {&firebaseRealtimeOpen{}, firebasePage, answer{200, `{"orders":{}}`}, nil, fails},
		"firebase: server error":            {&firebaseRealtimeOpen{}, firebasePage, answer{503, ""}, nil, inconclusive},
		"firebase: no connection":           {&firebaseRealtimeOpen{}, firebasePage, answer{}, nil, inconclusive},
		"firebase: closed, a script failed": {&firebaseRealtimeOpen{}, firebasePage, answer{401, ""}, []*assets.Asset{broken}, inconclusive},
		"supabase: closed":                  {&supabaseOpenSchema{}, supabasePage, answer{401, ""}, nil, passes},
		"supabase: open":                    {&supabaseOpenSchema{}, supabasePage, answer{200, schema}, nil, fails},
		"supabase: rate limited":            {&supabaseOpenSchema{}, supabasePage, answer{429, ""}, nil, inconclusive},
		"supabase: no connection":           {&supabaseOpenSchema{}, supabasePage, answer{}, nil, inconclusive},
		"firebase: none named":              {&firebaseRealtimeOpen{}, "", answer{}, nil, doesNotApply},
		"firebase: none, a script failed":   {&firebaseRealtimeOpen{}, "", answer{}, []*assets.Asset{broken}, inconclusive},
		"supabase: none named":              {&supabaseOpenSchema{}, "", answer{}, nil, doesNotApply},
		"supabase: none, a script failed":   {&supabaseOpenSchema{}, "", answer{}, []*assets.Asset{broken}, inconclusive},
		"supabase: closed, a script failed": {&supabaseOpenSchema{}, supabasePage, answer{401, ""}, []*assets.Asset{broken}, inconclusive},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(tc.page)) }))
			defer srv.Close()
			http.DefaultTransport = roundTripper(func(*http.Request) (*http.Response, error) {
				if tc.answer.status == 0 {
					return nil, errors.New("connection reset")
				}
				return &http.Response{StatusCode: tc.answer.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.answer.body))}, nil
			})
			if got := run(t, tc.chk, srv.URL, tc.scripts...); got != tc.want {
				t.Errorf("%s, want %s", got, tc.want)
			}
		})
	}
}
