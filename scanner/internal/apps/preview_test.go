package apps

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
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// Every check here that shows or once showed some of what it found, against a file with the secret "fake1" in it.
func TestFindingsHoldNoSecrets(t *testing.T) {
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		check      scancore.PathProbe
		path, body string
		settings   string // for config files
	}{
		{wpConfigBackup, "/wp-config.php.bak", "<?php\ndefine('DB_NAME', 'shop');\ndefine('DB_USER', 'bob');\ndefine('DB_PASSWORD', 'fake1');", "settings: DB_NAME, DB_USER, DB_PASSWORD"},
		{wpConfigBackup, "/.wp-config.php.swp", "b0VIM 8.0\x00\x00DB_NAME DB_USER DB_PASSWORD fake1", "binary data"},
		{wpDebugLog, "/wp-content/debug.log", "[12-Jan-2026 14:01:42 UTC] PHP Warning:  mysqli(): failed in /var/www/db.php\n[12-Jan-2026 14:01:42 UTC] login with password fake1\n", ""},
		{joomlaConfigBackup, "/configuration.php.bak", "<?php\nclass JConfig {\n\tpublic $user = 'bob';\n\tpublic $password = 'fake1';\n\tpublic $secret = 'fake1';\n}", "settings: user, password, secret"},
		{actuatorExposed, "/actuator/env", `{"activeProfiles":[],"propertySources":[{"name":"env","properties":{"DB_PASSWORD":{"value":"fake1"}}}]}`, ""},
		{actuatorExposed, "/actuator/heapdump", "JAVA PROFILE 1.0.2\x00\x00\x00\x04password\x00fake1", ""},
		{renderConfigExposed, "/render.yaml", "services:\n  - type: web\n    envVars:\n      - key: API_KEY\n        value: fake1\n", "settings: type, key, value"},
		{railwayConfigExposed, "/railway.toml", "[build]\n[deploy]\nstartCommand = \"TOKEN=fake1 node .\"\n", "settings: startCommand"},
		{netlifyConfigExposed, "/_headers", "/admin\n  X-Frame-Options: DENY\n  Basic-Auth: bob:fake1\n", "settings: X-Frame-Options, Basic-Auth"},
		{vercelConfigExposed, "/vercel.json", `{"env":{"API_KEY":"fake1"},"rewrites":[]}`, "JSON, no setting names recognized"},
		{railsInfoExposed, "/rails/info/properties", "Rails version 7.1\nRuby version 3.3\nDatabase password fake1", ""},
		{pprofExposed, "/debug/pprof/", "Types of profiles available: fake1", ""},
		{drupalInstallPHP, "/install.php", "Drupal installation fake1", ""},
		{magentoVersion, "/magento_version", "Magento/2.4.6 fake1", ""},
		{checkLaravelDebug, bogusDebugProbePath, "<title>Whoops! No user with password fake1</title>", ""},
		{checkDjangoDebug, bogusDebugProbePath, "<title>DisallowedHost at /</title> fake1", ""},
		{checkSymfonyDebug, bogusDebugProbePath, "<!-- An Exception Occurred: fake1 symfony.com -->", ""},
	} {
		t.Run(c.check.CheckID+c.path, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != c.path {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "text/plain")
				fmt.Fprint(w, c.body)
			}))
			defer srv.Close()
			res, err := c.check.Run(context.Background(), &scancore.ScanContext{
				TargetScheme: "http",
				TargetHost:   strings.TrimPrefix(srv.URL, "http://"),
				HTTP:         httpclient.New(httpclient.Config{}),
				Catalog:      cat,
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Findings) != 1 || res.Findings[0].Outcome != finding.OutcomeFail {
				t.Fatalf("want one failed finding, got %+v", res)
			}
			f := res.Findings[0]
			out, err := json.Marshal(f)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(out), "fake1") {
				t.Errorf("finding holds the secret: %s", out)
			}
			if !strings.Contains(string(out), c.settings) {
				t.Errorf("does not say %q: %s", c.settings, out)
			}
			for _, gap := range []string{"<no value>", " ``", "review:", " ()"} {
				if strings.Contains(f.WhyMatters, gap) {
					t.Errorf("%q left in the text: %s", gap, f.WhyMatters)
				}
			}
			if c.settings == "" && strings.Contains(string(out), "BodyPreview") {
				t.Errorf("evidence holds part of the page: %v", f.Evidence)
			}
			if f.Fingerprint != "" {
				t.Errorf("fingerprint changed: %q", f.Fingerprint)
			}
		})
	}
}
