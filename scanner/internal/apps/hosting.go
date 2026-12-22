package apps

import (
	"strings"

	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// Hosting-platform packs are thin: each probes the deploy config files for
// that platform (vercel.json, _redirects, render.yaml, etc.). These
// platforms don't normally serve those files publicly — they're build-time
// inputs — but misconfigured static-export setups occasionally do.

func vercelChecks() []scancore.Check  { return []scancore.Check{vercelConfigExposed} }
func netlifyChecks() []scancore.Check { return []scancore.Check{netlifyConfigExposed} }
func renderChecks() []scancore.Check  { return []scancore.Check{renderConfigExposed} }
func railwayChecks() []scancore.Check { return []scancore.Check{railwayConfigExposed} }

var vercelConfigExposed = scancore.PathProbe{
	CheckID:            "vercel.config-exposed",
	DisplayName:        "Vercel deploy config exposed",
	Paths:              []string{"/vercel.json", "/.vercel/output/config.json"},
	RejectContentTypes: []string{"html"},
	CollectAll:         true,
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		if !strings.HasPrefix(strings.TrimSpace(s), "{") {
			return false
		}
		return strings.Contains(s, `"buildCommand"`) ||
			strings.Contains(s, `"rewrites"`) ||
			strings.Contains(s, `"redirects"`) ||
			strings.Contains(s, `"functions"`) ||
			strings.Contains(s, `"headers"`) ||
			strings.Contains(s, `"routes"`)
	},
	Extract: probeHitsWithBodyPreview(200),
}

var netlifyConfigExposed = scancore.PathProbe{
	CheckID:            "netlify.config-exposed",
	DisplayName:        "Netlify deploy config files exposed",
	Paths:              []string{"/_redirects", "/_headers", "/netlify.toml"},
	RejectContentTypes: []string{"html"},
	CollectAll:         true,
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		trimmed := strings.TrimSpace(s)
		switch {
		case strings.HasPrefix(trimmed, "[build]"),
			strings.HasPrefix(trimmed, "[[redirects]]"),
			strings.HasPrefix(trimmed, "[functions]"):
			return true // netlify.toml
		case strings.Contains(s, " 301 ") || strings.Contains(s, " 302 ") || strings.Contains(s, "/*"):
			for _, l := range strings.Split(s, "\n") {
				l = strings.TrimSpace(l)
				if l == "" || strings.HasPrefix(l, "#") {
					continue
				}
				if strings.Contains(l, " ") && (strings.HasPrefix(l, "/") || strings.HasPrefix(l, "*")) {
					return true
				}
			}
		case strings.Contains(s, "X-Frame-Options"),
			strings.Contains(s, "Strict-Transport-Security"):
			return true
		}
		return false
	},
	Extract: probeHitsWithBodyPreview(200),
}

var renderConfigExposed = scancore.PathProbe{
	CheckID:            "render.config-exposed",
	DisplayName:        "Render deploy config exposed",
	Paths:              []string{"/render.yaml"},
	RejectContentTypes: []string{"html"},
	CollectAll:         true,
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		return strings.Contains(s, "services:") ||
			strings.Contains(s, "envVarGroups:") ||
			(strings.Contains(s, "type:") && (strings.Contains(s, "web") || strings.Contains(s, "worker")))
	},
	Extract: probeHitsWithBodyPreview(200),
}

var railwayConfigExposed = scancore.PathProbe{
	CheckID:            "railway.config-exposed",
	DisplayName:        "Railway deploy config exposed",
	Paths:              []string{"/railway.json", "/railway.toml"},
	RejectContentTypes: []string{"html"},
	CollectAll:         true,
	Matcher: func(body []byte, _ string) bool {
		s := bodyHead(body)
		trimmed := strings.TrimSpace(s)
		if strings.HasPrefix(trimmed, "{") {
			return strings.Contains(s, `"deploy"`) ||
				strings.Contains(s, `"build"`) ||
				(strings.Contains(s, `"$schema"`) && strings.Contains(s, "railway"))
		}
		return strings.HasPrefix(trimmed, "[build]") ||
			strings.HasPrefix(trimmed, "[deploy]") ||
			strings.Contains(s, "[build.nixpacks]")
	},
	Extract: probeHitsWithBodyPreview(200),
}
