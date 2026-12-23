package catalog

import (
	"strings"
	"testing"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/recon"
)

func TestNormalizeRemediation_PrefersAIPrompt(t *testing.T) {
	fix, ai := normalizeRemediation("human summary", "agent brief", nil)
	if fix != "" {
		t.Fatalf("fix = %q, want empty", fix)
	}
	if ai != "agent brief" {
		t.Fatalf("ai = %q", ai)
	}
}

func TestNormalizeRemediation_WrapsFixOnly(t *testing.T) {
	ev := finding.Evidence{
		"Host":                  "example.com",
		EvidenceTechnologiesSummary: "Cloudflare CDN",
	}
	_, ai := normalizeRemediation("Enable NTP on the host.", "", ev)
	for _, section := range []string{
		"## Observed stack",
		"## Goal",
		"## 1. Autonomous",
		"## Remediation notes",
		"Enable NTP on the host.",
		"example.com",
	} {
		if !strings.Contains(ai, section) {
			t.Fatalf("wrapped prompt missing %q:\n%s", section, ai)
		}
	}
}

func TestRenderBadStatesEmitPromptOnly(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	ev := EnrichEvidenceWithStack(finding.Evidence{"Host": "example.com"}, reconFingerprint())
	for id, states := range requiredEntries {
		for _, st := range states {
			if st == finding.StateGood || st == finding.StateInfo {
				continue
			}
			f, err := c.Render(id, st, ev)
			if err != nil {
				continue
			}
			hasFix := strings.TrimSpace(f.FixPrompt) != ""
			hasAI := strings.TrimSpace(f.AIPrompt) != ""
			if hasFix && hasAI {
				t.Errorf("%s/%s: both fix and ai_prompt on wire", id, st)
			}
			if hasFix && !hasAI {
				t.Errorf("%s/%s: fix without ai_prompt on wire", id, st)
			}
		}
	}
}

func reconFingerprint() recon.Fingerprint {
	return recon.Fingerprint{
		Technologies: []recon.Technology{
			{Name: "cloudflare", Display: "Cloudflare", Category: recon.CategoryCDN},
		},
	}
}
