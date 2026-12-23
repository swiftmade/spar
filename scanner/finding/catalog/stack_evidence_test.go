package catalog

import (
	"strings"
	"testing"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/recon"
)

func TestStackEvidenceFields_cloudflareRender(t *testing.T) {
	fp := recon.Fingerprint{
		Technologies: []recon.Technology{
			{Name: "cloudflare", Display: "Cloudflare", Category: recon.CategoryCDN},
			{Name: "render", Display: "Render", Category: recon.CategoryHosting},
			{Name: "next", Display: "Next.js", Category: recon.CategoryMetaFramework},
		},
		Stacks: []string{"cloudflare", "render", "next"},
	}
	fields := StackEvidenceFields(fp)

	if fields[EvidenceCDN] != "Cloudflare" {
		t.Fatalf("CDN = %q", fields[EvidenceCDN])
	}
	if fields[EvidenceHostingPlatform] != "Render" {
		t.Fatalf("HostingPlatform = %q", fields[EvidenceHostingPlatform])
	}
	if fields[EvidenceFramework] != "Next.js" {
		t.Fatalf("Framework = %q", fields[EvidenceFramework])
	}
	if !fields[EvidenceHasCloudflare].(bool) {
		t.Fatal("expected HasCloudflare")
	}
	if !fields[EvidenceHasRender].(bool) {
		t.Fatal("expected HasRender")
	}
	if fields[EvidenceHasVercel].(bool) {
		t.Fatal("did not expect HasVercel")
	}

	summary := fields[EvidenceTechnologiesSummary].(string)
	for _, want := range []string{"Cloudflare (CDN)", "Render (hosting)", "Next.js (framework)"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary %q missing %q", summary, want)
		}
	}
}

func TestStackEvidenceFields_emptyDegrades(t *testing.T) {
	fields := StackEvidenceFields(recon.Fingerprint{})
	if fields[EvidenceStackDetected].(bool) {
		t.Fatal("expected StackDetected false")
	}
	if fields[EvidenceTechnologiesSummary] != "" {
		t.Fatalf("summary = %q", fields[EvidenceTechnologiesSummary])
	}
	if fields[EvidenceHasCloudflare].(bool) {
		t.Fatal("expected HasCloudflare false")
	}
}

func TestEnrichEvidenceWithStack_preservesCheckEvidence(t *testing.T) {
	ev := finding.Evidence{"Host": "example.com", "URL": "https://example.com/.env"}
	out := EnrichEvidenceWithStack(ev, recon.Fingerprint{
		Technologies: []recon.Technology{
			{Name: "cloudflare", Display: "Cloudflare", Category: recon.CategoryCDN},
		},
	})
	if out["Host"] != "example.com" {
		t.Fatalf("Host = %v", out["Host"])
	}
	if !out[EvidenceHasCloudflare].(bool) {
		t.Fatal("expected stack enrichment")
	}
}

func TestStackRenderer_injectsIntoCatalogRender(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	r := NewStackRenderer(c, &recon.Result{
		Fingerprint: recon.Fingerprint{
			Technologies: []recon.Technology{
				{Name: "cloudflare", Display: "Cloudflare", Category: recon.CategoryCDN},
			},
		},
	})
	f, err := r.Render("exposure.vcs-files", finding.StateBad, finding.Evidence{
		"Host": "example.com",
		"Hits": []map[string]any{{"URL": "https://example.com/.env", "Kind": ".env", "Status": 200}},
	})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !strings.Contains(f.AIPrompt, "Cloudflare (CDN)") {
		t.Fatalf("ai_prompt missing stack summary: %q", f.AIPrompt)
	}
}
