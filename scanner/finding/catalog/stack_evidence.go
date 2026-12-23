package catalog

import (
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/recon"
)

// Stack evidence keys merged into every catalog render during a scan.
// Templates may reference these fields; they default to empty/false when
// recon did not detect a signal.
const (
	EvidenceHostingPlatform    = "HostingPlatform"
	EvidenceCDN                = "CDN"
	EvidenceFramework          = "Framework"
	EvidenceWebServer          = "WebServer"
	EvidenceTechnologiesSummary = "TechnologiesSummary"
	EvidenceStacksCSV          = "StacksCSV"
	EvidenceStackDetected      = "StackDetected"

	EvidenceHasCloudflare = "HasCloudflare"
	EvidenceHasVercel     = "HasVercel"
	EvidenceHasNetlify    = "HasNetlify"
	EvidenceHasRender     = "HasRender"
	EvidenceHasNginx      = "HasNginx"
	EvidenceHasApache     = "HasApache"
	EvidenceHasCaddy      = "HasCaddy"
	EvidenceHasAWS        = "HasAWS"
	EvidenceHasS3         = "HasS3"
	EvidenceHasCloudFront = "HasCloudFront"
)

var stackNameAliases = map[string][]string{
	EvidenceHasCloudflare: {"cloudflare"},
	EvidenceHasVercel:     {"vercel"},
	EvidenceHasNetlify:    {"netlify"},
	EvidenceHasRender:     {"render"},
	EvidenceHasNginx:      {"nginx"},
	EvidenceHasApache:     {"apache"},
	EvidenceHasCaddy:       {"caddy"},
	EvidenceHasAWS:        {"amazon-web-services", "aws"},
	EvidenceHasS3:         {"amazon-s3", "amazon-s3-static-website"},
	EvidenceHasCloudFront: {"amazon-cloudfront", "cloudfront"},
}

// EnrichEvidenceWithStack copies ev and adds recon fingerprint fields for
// catalog templates. Check-specific keys in ev are preserved; stack keys
// are always set (empty/false when unknown).
func EnrichEvidenceWithStack(ev finding.Evidence, fp recon.Fingerprint) finding.Evidence {
	out := make(finding.Evidence, len(ev)+24)
	for k, v := range ev {
		out[k] = v
	}
	for k, v := range StackEvidenceFields(fp) {
		out[k] = v
	}
	return out
}

// StackEvidenceFields builds the stack slice of catalog evidence from recon
// fingerprint data.
func StackEvidenceFields(fp recon.Fingerprint) finding.Evidence {
	fields := finding.Evidence{
		EvidenceHostingPlatform:     "",
		EvidenceCDN:                 "",
		EvidenceFramework:           "",
		EvidenceWebServer:           "",
		EvidenceTechnologiesSummary: "",
		EvidenceStacksCSV:           strings.Join(fp.Stacks, ", "),
		EvidenceStackDetected:       len(fp.Technologies) > 0,
	}

	for _, key := range []string{
		EvidenceHasCloudflare, EvidenceHasVercel, EvidenceHasNetlify,
		EvidenceHasRender, EvidenceHasNginx, EvidenceHasApache, EvidenceHasCaddy,
		EvidenceHasAWS, EvidenceHasS3, EvidenceHasCloudFront,
	} {
		fields[key] = hasStackName(fp, stackNameAliases[key]...)
	}

	for _, tech := range fp.Technologies {
		display := tech.Display
		if display == "" {
			display = tech.Name
		}
		switch tech.Category {
		case recon.CategoryHosting:
			if fields[EvidenceHostingPlatform] == "" {
				fields[EvidenceHostingPlatform] = display
			}
		case recon.CategoryCDN:
			if fields[EvidenceCDN] == "" {
				fields[EvidenceCDN] = display
			}
		case recon.CategoryMetaFramework, recon.CategoryFrontendFramework:
			if fields[EvidenceFramework] == "" {
				fields[EvidenceFramework] = display
			}
		case recon.CategoryWebServer:
			if fields[EvidenceWebServer] == "" {
				fields[EvidenceWebServer] = display
			}
		}
	}

	if fp.Server != "" && fields[EvidenceWebServer] == "" {
		fields[EvidenceWebServer] = fp.Server
	}

	fields[EvidenceTechnologiesSummary] = formatTechnologiesSummary(fp)
	return fields
}

func hasStackName(fp recon.Fingerprint, names ...string) bool {
	if len(names) == 0 {
		return false
	}
	want := make(map[string]struct{}, len(names))
	for _, n := range names {
		want[strings.ToLower(n)] = struct{}{}
	}
	for _, t := range fp.Technologies {
		if _, ok := want[strings.ToLower(t.Name)]; ok {
			return true
		}
	}
	for _, s := range fp.Stacks {
		if _, ok := want[strings.ToLower(s)]; ok {
			return true
		}
	}
	return false
}

func formatTechnologiesSummary(fp recon.Fingerprint) string {
	if len(fp.Technologies) == 0 {
		return ""
	}

	type bucket struct {
		category recon.TechCategory
		label    string
	}
	order := []bucket{
		{recon.CategoryCDN, "CDN"},
		{recon.CategoryHosting, "hosting"},
		{recon.CategoryMetaFramework, "framework"},
		{recon.CategoryFrontendFramework, "framework"},
		{recon.CategoryBackendFramework, "backend"},
		{recon.CategoryWebServer, "web server"},
		{recon.CategoryCMS, "CMS"},
	}

	seen := map[recon.TechCategory]string{}
	for _, tech := range fp.Technologies {
		cat := tech.Category
		if cat == recon.CategoryFrontendFramework && seen[recon.CategoryMetaFramework] != "" {
			continue
		}
		if _, ok := seen[cat]; ok {
			continue
		}
		display := tech.Display
		if display == "" {
			display = tech.Name
		}
		seen[cat] = display
	}

	var parts []string
	for _, b := range order {
		if name, ok := seen[b.category]; ok {
			parts = append(parts, name+" ("+b.label+")")
		}
	}
	return strings.Join(parts, ", ")
}
