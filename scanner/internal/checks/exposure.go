package checks

import (
	"regexp"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/mask"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// envLineRegex matches the start of a line that looks like an env KEY=
// assignment. Real .env files have many of these; HTML responses do not.
var envLineRegex = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{1,}=`)

// looksLikeEnvFile returns true only when the body contains at least three
// distinct uppercase KEY= lines.
func looksLikeEnvFile(body []byte) bool {
	if len(body) > 8192 {
		body = body[:8192]
	}
	return len(envLineRegex.FindAll(body, -1)) >= 3
}

// looksLikeGitConfig requires a [core] section AND the
// repositoryformatversion directive — neither alone is enough.
func looksLikeGitConfig(body []byte) bool {
	if len(body) > 8192 {
		body = body[:8192]
	}
	s := string(body)
	return strings.Contains(s, "[core]") && strings.Contains(s, "repositoryformatversion")
}

// Concrete checks. Content signatures keep us honest — a generic 200 HTML
// catch-all from a misconfigured server won't match these.
var (
	checkGitConfig = scancore.PathProbe{
		CheckID:            "exposure.git-config",
		DisplayName:        "Public /.git/config",
		Paths:              []string{"/.git/config"},
		RejectContentTypes: []string{"html", "xml", "json"},
		Matcher:            func(b []byte, _ string) bool { return looksLikeGitConfig(b) },
		Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
			ev["BodyPreview"] = mask.GitConfig(hits[0].Body, 240)
		},
	}
	checkEnvFile = scancore.PathProbe{
		CheckID:            "exposure.env",
		DisplayName:        "Public /.env",
		Paths:              []string{"/.env"},
		RejectContentTypes: []string{"html", "xml", "json"},
		Matcher:            func(b []byte, _ string) bool { return looksLikeEnvFile(b) },
		Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
			ev["BodyPreview"] = mask.Env(hits[0].Body, 240)
		},
	}
)
