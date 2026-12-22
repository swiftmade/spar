package checks

import (
	"context"
	"regexp"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// versionDisclosure flags Server / X-Powered-By headers that leak specific
// version numbers. The version itself isn't a vulnerability — but it makes
// targeted CVE matching trivial for an attacker. Most CDN-fronted setups
// hide these by default; legacy / direct origins commonly leak.
type versionDisclosure struct{}

func (versionDisclosure) ID() string   { return "exposure.version-disclosure" }
func (versionDisclosure) Name() string { return "Server / X-Powered-By version disclosure" }

// reVersionInHeader matches a token followed by a digit-dotted version, like
// `nginx/1.18.0`, `Apache/2.4.41 (Ubuntu)`, `PHP/8.1.2`. We're conservative
// about what counts as a version — the simple `<word>/<num.num...>` shape.
var reVersionInHeader = regexp.MustCompile(`(?i)\b([A-Za-z][A-Za-z0-9._+-]*)\s*[/ ]\s*(\d+(?:\.\d+){1,3})`)

func (c versionDisclosure) Run(_ context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no recon data"}, nil
	}
	home := pickHomeResponse(sc.Recon)
	if home == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no home response"}, nil
	}

	type leak struct {
		Header  string
		Value   string
		Product string
		Version string
	}
	var leaks []leak

	for _, name := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"} {
		v := strings.TrimSpace(lookupHeader(home, name))
		if v == "" {
			continue
		}
		// Cheap "Server: cloudflare" / "Server: Vercel" are *not* version-
		// disclosure — they're brand names without versions. Only flag when
		// we see digits-dotted versions.
		m := reVersionInHeader.FindStringSubmatch(v)
		if len(m) < 3 {
			continue
		}
		leaks = append(leaks, leak{
			Header:  name,
			Value:   v,
			Product: m[1],
			Version: m[2],
		})
	}

	status := finding.StateGood
	ev := finding.Evidence{"Host": sc.TargetHost, "URL": home.URL}
	if len(leaks) > 0 {
		status = finding.StateWarn
		ev["Count"] = len(leaks)
		ev["Leaks"] = leaks
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}
