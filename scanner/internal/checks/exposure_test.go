package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/finding/catalog"
	"github.com/swiftmade/spar/scanner/internal/httpclient"
	"github.com/swiftmade/spar/scanner/internal/recon"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// site serves one file as text, and returns what a check needs to look at it.
func site(t *testing.T, path, body string) *scancore.ScanContext {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	return &scancore.ScanContext{
		TargetScheme: "http",
		TargetHost:   strings.TrimPrefix(srv.URL, "http://"),
		HTTP:         httpclient.New(httpclient.Config{}),
		Catalog:      cat,
	}
}

// emitted is the one finding of a check that failed, and all of it as it goes out.
func emitted(t *testing.T, c scancore.Check, sc *scancore.ScanContext) (finding.Finding, string) {
	t.Helper()
	res, err := c.Run(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Outcome != finding.OutcomeFail {
		t.Fatalf("want one failed finding, got %+v", res)
	}
	out, err := json.Marshal(res.Findings[0])
	if err != nil {
		t.Fatal(err)
	}
	return res.Findings[0], string(out)
}

func TestEnvFindingHoldsNoSecrets(t *testing.T) {
	sc := site(t, "/.env", "APP_NAME=shop\nDB_PASSWORD=fake1\nexport API_KEY='fake2'\nMAIL_PASS=fake3\n")
	f, out := emitted(t, checkEnvFile, sc)
	if strings.Contains(out, "fake") {
		t.Errorf("finding holds a secret: %s", out)
	}
	for _, text := range []string{f.WhyMatters, f.AIPrompt, f.Evidence["BodyPreview"].(string)} {
		if !strings.Contains(text, "DB_PASSWORD=•••") {
			t.Errorf("key names are gone from %q", text)
		}
	}
	for _, text := range []string{f.WhyMatters, f.AIPrompt} {
		if strings.Count(text, catalog.MaskedNote) != 1 {
			t.Errorf("does not say once who masked the values: %q", text)
		}
	}
	if f.Fingerprint != "" {
		t.Errorf("fingerprint changed: %q", f.Fingerprint)
	}
}

func TestNothingMaskedNothingSaid(t *testing.T) {
	sc := site(t, "/.git/config", "[core]\n\trepositoryformatversion = 0\n\tbare = false\n")
	if _, out := emitted(t, checkGitConfig, sc); strings.Contains(out, catalog.MaskedNote) {
		t.Errorf("speaks of masked values: %s", out)
	}
}

func TestGitConfigFindingHoldsNoSecrets(t *testing.T) {
	sc := site(t, "/.git/config", "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://bot:fake1@git.example.com/acme/shop.git\n")
	f, out := emitted(t, checkGitConfig, sc)
	if strings.Contains(out, "fake") {
		t.Errorf("finding holds a secret: %s", out)
	}
	if !strings.Contains(f.WhyMatters, "https://•••@git.example.com/acme/shop.git") {
		t.Errorf("the remote is gone from %q", f.WhyMatters)
	}
}

func TestLeakedKeyContextHoldsNoOtherSecret(t *testing.T) {
	key := "sk_" + "live_" + strings.Repeat("Fake0", 5)
	sc := site(t, "/", `<script>var c={password:"fake1",stripe:"`+key+`",other:"fake2"}</script>`)
	home := sc.TargetURL() + "/"
	sc.Recon = &recon.Result{}
	sc.Recon.HTTP.Home = map[string]*recon.ResponseInfo{"http": {URL: home, Status: 200}}
	f, out := emitted(t, leakedKeys{}, sc)
	if strings.Contains(out, "fake") || strings.Contains(out, key) {
		t.Errorf("finding holds a secret: %s", out)
	}
	if got := f.Evidence["Context"].(string); !strings.Contains(got, `password:"•••",stripe:"`+redact(key)+`"`) {
		t.Errorf("context does not say where the key is: %q", got)
	}
	// Dashboards know the finding by it.
	if want := "sk_l••••••••••••ake0"; f.Fingerprint != want {
		t.Errorf("fingerprint = %q, want %q", f.Fingerprint, want)
	}
}

func TestCookieFindingHoldsNoValue(t *testing.T) {
	sc := site(t, "/", "")
	sc.Recon = &recon.Result{}
	sc.Recon.HTTP.Home = map[string]*recon.ResponseInfo{"https": {Status: 200, SetCookies: []string{"session=fake1; Path=/"}}}
	_, out := emitted(t, cookieSecurity{}, sc)
	if strings.Contains(out, "fake") || !strings.Contains(out, "session=•••; Path=/") {
		t.Errorf("finding holds the cookie: %s", out)
	}
}
