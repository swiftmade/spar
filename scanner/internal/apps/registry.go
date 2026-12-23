// Package apps holds app-specific check packs that the engine fires when
// recon detects a matching stack (WordPress, Next.js, Shopify, ...). Each
// Pack is just a list of checks gated on a fingerprint stack label.
//
// Static registry — no plugin runtime. Adding a pack is a one-line edit
// to All().
package apps

import (
	"strings"

	"github.com/swiftmade/spar/scanner/internal/recon"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// Pack is one app-specific check bundle.
type Pack struct {
	Name   string // user-facing label, used in the phase event
	Stack  string // fingerprint stack label to match (case-insensitive)
	Checks []scancore.Check
}

// All returns every registered pack. The engine iterates this list, runs
// each pack whose Stack appears in the recon fingerprint, and emits a
// `phase.start/end` event with Phase=app:<name>.
func All() []Pack {
	return []Pack{
		{
			Name:   "wordpress",
			Stack:  "wordpress",
			Checks: wordpressChecks(),
		},
		// PHP runtime: phpinfo file probes apply to any PHP-powered site.
		// WordPress and other PHP-based stacks will also trigger this pack
		// because WordPress detection implies PHP via Wappalyzer's signature
		// graph.
		{
			Name:   "php",
			Stack:  "php",
			Checks: []scancore.Check{phpinfoExposed},
		},
		{
			Name:   "laravel",
			Stack:  "laravel",
			Checks: laravelChecks(),
		},
		{
			Name:   "drupal",
			Stack:  "drupal",
			Checks: drupalChecks(),
		},
		{
			Name:   "magento",
			Stack:  "magento",
			Checks: magentoChecks(),
		},
		{
			Name:   "joomla",
			Stack:  "joomla",
			Checks: joomlaChecks(),
		},
		{
			Name:   "jenkins",
			Stack:  "jenkins",
			Checks: jenkinsChecks(),
		},
		{
			Name:   "symfony",
			Stack:  "symfony",
			Checks: []scancore.Check{checkSymfonyDebug},
		},
		{
			Name:   "django",
			Stack:  "django",
			Checks: []scancore.Check{checkDjangoDebug},
		},
		{
			Name:   "rails",
			Stack:  "ruby on rails",
			Checks: []scancore.Check{railsInfoExposed},
		},
		{
			Name:   "spring",
			Stack:  "spring",
			Checks: []scancore.Check{actuatorExposed},
		},
		{
			Name:   "go",
			Stack:  "go",
			Checks: []scancore.Check{pprofExposed},
		},
		// Hosting platforms — thin config-file exposure packs.
		{Name: "vercel", Stack: "vercel", Checks: vercelChecks()},
		{Name: "netlify", Stack: "netlify", Checks: netlifyChecks()},
		{Name: "render", Stack: "render", Checks: renderChecks()},
		{Name: "railway", Stack: "railway", Checks: railwayChecks()},
		// BaaS providers — extract URL/anon-key from bundle, probe specific
		// misconfiguration surfaces.
		{Name: "firebase", Stack: "firebase", Checks: firebaseChecks()},
		{Name: "supabase", Stack: "supabase", Checks: supabaseChecks()},
	}
}

// PacksFor returns the subset of All() whose Stack matches one of the
// detected stacks on the fingerprint.
func PacksFor(fp recon.Fingerprint) []Pack {
	if len(fp.Stacks) == 0 {
		return nil
	}
	have := map[string]bool{}
	for _, s := range fp.Stacks {
		have[strings.ToLower(s)] = true
	}
	var out []Pack
	for _, p := range All() {
		if have[strings.ToLower(p.Stack)] {
			out = append(out, p)
		}
	}
	return out
}
