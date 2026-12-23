package apps

import (
	"regexp"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

func drupalChecks() []scancore.Check {
	return []scancore.Check{
		drupalChangelog,
		drupalInstallPHP,
		drupalUpdatePHP,
	}
}

var reDrupalVersion = regexp.MustCompile(`(?i)Drupal\s+(\d+\.\d+(?:\.\d+)?)`)

// drupalChangelog probes /CHANGELOG.txt and /core/CHANGELOG.txt. The default
// install ships these and they leak the Drupal core version.
var drupalChangelog = scancore.PathProbe{
	CheckID:     "drupal.changelog",
	DisplayName: "Drupal CHANGELOG.txt exposed",
	Paths:       []string{"/CHANGELOG.txt", "/core/CHANGELOG.txt"},
	MatchStatus: finding.StateWarn,
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		return strings.Contains(s, "Drupal") && reDrupalVersion.MatchString(s)
	},
	Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
		if m := reDrupalVersion.FindStringSubmatch(string(hits[0].Body)); len(m) > 1 {
			ev["Version"] = m[1]
		}
	},
}

// drupalInstallPHP probes /install.php. If it shows the installer wizard,
// anyone can hijack the installation flow.
var drupalInstallPHP = scancore.PathProbe{
	CheckID:     "drupal.install-php",
	DisplayName: "Drupal /install.php exposed",
	Paths:       []string{"/install.php"},
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		return strings.Contains(s, "Drupal installation") ||
			strings.Contains(s, "<title>Choose language") ||
			(strings.Contains(s, "install_profile") && strings.Contains(s, "Drupal"))
	},
	Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
		ev["BodyPreview"] = previewBody(hits[0].Body, 240)
	},
}

// drupalUpdatePHP probes /update.php and /core/update.php. If the update
// screen renders without auth, an attacker can run database updates.
var drupalUpdatePHP = scancore.PathProbe{
	CheckID:     "drupal.update-php",
	DisplayName: "Drupal /update.php exposed",
	Paths:       []string{"/update.php", "/core/update.php"},
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		return strings.Contains(s, "Drupal database update") ||
			(strings.Contains(s, "update.php") && strings.Contains(s, "Drupal"))
	},
}
