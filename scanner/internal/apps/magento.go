package apps

import (
	"regexp"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

func magentoChecks() []scancore.Check {
	return []scancore.Check{
		magentoVersion,
		magentoSetup,
	}
}

var reMagentoVersion = regexp.MustCompile(`(?i)Magento/(\d+\.\d+(?:\.\d+)?)`)

// magentoVersion probes /magento_version. The endpoint returns plaintext
// like "Magento/2.4.6 (Community)" when enabled.
var magentoVersion = scancore.PathProbe{
	CheckID:     "magento.version",
	DisplayName: "Magento version disclosure",
	Paths:       []string{"/magento_version"},
	MatchStatus: finding.StateWarn,
	Matcher: func(body []byte, _ string) bool {
		return reMagentoVersion.Match(body)
	},
	Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
		if m := reMagentoVersion.FindStringSubmatch(string(hits[0].Body)); len(m) > 1 {
			ev["Version"] = m[1]
		}
		ev["BodyPreview"] = previewBody(hits[0].Body, 120)
	},
}

// magentoSetup probes /setup/ and /setup/index.php for the install wizard.
var magentoSetup = scancore.PathProbe{
	CheckID:     "magento.setup",
	DisplayName: "Magento setup wizard exposed",
	Paths:       []string{"/setup/", "/setup/index.php"},
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		return strings.Contains(s, "Magento Setup Wizard") ||
			strings.Contains(s, "magento-init") ||
			(strings.Contains(s, "Magento") && strings.Contains(s, "Setup"))
	},
}
