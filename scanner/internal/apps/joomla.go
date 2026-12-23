package apps

import (
	"regexp"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

func joomlaChecks() []scancore.Check {
	return []scancore.Check{
		joomlaManifest,
		joomlaConfigBackup,
	}
}

var reJoomlaVersion = regexp.MustCompile(`(?i)<version>([^<]+)</version>`)

// joomlaManifest probes the Joomla XML manifest for the installed version.
var joomlaManifest = scancore.PathProbe{
	CheckID:     "joomla.manifest",
	DisplayName: "Joomla manifest reveals version",
	Paths: []string{
		"/administrator/manifests/files/joomla.xml",
		"/language/en-GB/en-GB.xml",
	},
	MatchStatus: finding.StateWarn,
	Matcher: func(body []byte, ct string) bool {
		// Accept the response when either the content-type is xml OR the
		// body itself is a Joomla extension manifest (some setups send
		// text/plain for these files).
		if strings.Contains(ct, "xml") {
			s := bodyHead(body)
			return strings.Contains(s, "Joomla") || strings.Contains(s, "<extension")
		}
		s := bodyHead(body)
		return strings.Contains(s, "Joomla") && strings.Contains(s, "<extension")
	},
	Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
		if m := reJoomlaVersion.FindStringSubmatch(string(hits[0].Body)); len(m) > 1 {
			ev["Version"] = strings.TrimSpace(m[1])
		}
	},
}

// joomlaConfigBackup probes backup variants of configuration.php.
var joomlaConfigBackup = scancore.PathProbe{
	CheckID:     "joomla.config-backup",
	DisplayName: "Joomla configuration.php backup exposed",
	Paths: []string{
		"/configuration.php.bak",
		"/configuration.php~",
		"/configuration.php.old",
		"/configuration.php.save",
		"/configuration.php.swp",
		"/configuration.bak",
	},
	RejectContentTypes: []string{"html"},
	CollectAll:         true,
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		hits := 0
		for _, needle := range []string{
			"JConfig", "$dbtype", "$host", "$user", "$password",
			"$secret", "$mailfrom", "$sitename", "$tmp_path",
		} {
			if strings.Contains(s, needle) {
				hits++
			}
		}
		return hits >= 3
	},
	Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
		// Template renders {{range .Hits}} with Path/URL/Status/BodyPreview.
		// Build that shape from ProbeHits so the existing catalog template
		// keeps working without changes.
		type rendered struct {
			Path        string
			URL         string
			Status      int
			BodyPreview string
		}
		out := make([]rendered, 0, len(hits))
		for _, h := range hits {
			out = append(out, rendered{
				Path:        h.Path,
				URL:         h.URL,
				Status:      h.Status,
				BodyPreview: previewBody(h.Body, 240),
			})
		}
		ev["Hits"] = out
	},
}
