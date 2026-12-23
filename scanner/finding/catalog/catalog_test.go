package catalog

import (
	"strings"
	"testing"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/recon"
)

// requiredEntries lists every catalog ID the engine may render, paired with
// the states that must be present. This is the single source of truth for
// what the catalog must cover; checks reference these IDs by string and we
// keep them in sync via this test.
//
// Adding a check: also add its (id, states) to this list.
// Removing a check: remove from this list AND delete the YAML file.
var requiredEntries = map[string][]finding.State{
	// Transport
	"transport.hsts":               {finding.StateGood, finding.StateBad},
	"transport.https":              {finding.StateGood, finding.StateBad},
	"transport.tls-weak-versions":  {finding.StateGood, finding.StateBad},
	"transport.cert-expiry":        {finding.StateGood, finding.StateWarn, finding.StateBad},
	"transport.cert-trust":         {finding.StateGood, finding.StateBad},
	"transport.cert-revoked":       {finding.StateGood, finding.StateBad},
	"transport.mixed-content":      {finding.StateGood, finding.StateWarn, finding.StateBad},
	"transport.cookie-security":    {finding.StateGood, finding.StateWarn, finding.StateBad},
	"transport.cors-misconfig":     {finding.StateGood, finding.StateBad},

	// Leaked credentials
	"leak.openai-key":           {finding.StateBad},
	"leak.stripe-key":           {finding.StateBad},
	"leak.aws-access-key":       {finding.StateBad},
	"leak.google-api-key":       {finding.StateBad},
	"leak.github-token":         {finding.StateBad},
	"leak.slack-token":          {finding.StateBad},
	"leak.jwt":                  {finding.StateBad, finding.StateWarn},
	"leak.anthropic-key":        {finding.StateBad},
	"leak.mapbox-secret":        {finding.StateBad},
	"leak.sendgrid-key":         {finding.StateBad},
	"leak.private-key":          {finding.StateBad},
	"leak.npm-token":            {finding.StateBad},
	"leak.digitalocean-token":   {finding.StateBad},
	"leak.huggingface-token":    {finding.StateBad},
	"leak.linear-key":           {finding.StateBad},
	"leak.notion-token":         {finding.StateBad},
	"leak.firebase-fcm-key":     {finding.StateBad},
	"leak.mailgun-key":          {finding.StateBad},
	"leak.telegram-bot-token":   {finding.StateBad},
	"leak.db-url":               {finding.StateBad},

	// Source maps
	"source-maps": {finding.StateGood, finding.StateBad},

	// Headers
	"headers.csp":                    {finding.StateGood, finding.StateBad},
	"headers.x-frame-options":        {finding.StateGood, finding.StateBad},
	"headers.x-content-type-options": {finding.StateGood, finding.StateBad},
	"headers.referrer-policy":        {finding.StateGood, finding.StateBad},
	"headers.permissions-policy":     {finding.StateGood, finding.StateWarn},
	"headers.coop":                   {finding.StateGood, finding.StateInfo},
	"headers.coep":                   {finding.StateGood, finding.StateInfo},
	"headers.corp":                   {finding.StateGood, finding.StateInfo},

	// Exposure
	"exposure.git-config":         {finding.StateGood, finding.StateBad},
	"exposure.subdomain-takeover": {finding.StateGood, finding.StateBad},
	"exposure.version-disclosure": {finding.StateGood, finding.StateWarn},
	"exposure.backup-files":       {finding.StateGood, finding.StateBad},
	"exposure.vcs-files":          {finding.StateGood, finding.StateBad},
	"exposure.robots-tells":       {finding.StateGood, finding.StateWarn},
	"exposure.env":            {finding.StateGood, finding.StateBad},
	"exposure.phpinfo":        {finding.StateGood, finding.StateBad},
	"exposure.pprof":          {finding.StateGood, finding.StateBad},
	"exposure.actuator":       {finding.StateGood, finding.StateBad},
	"exposure.rails-info":     {finding.StateGood, finding.StateBad},
	"exposure.laravel-debug":  {finding.StateGood, finding.StateBad},
	"exposure.django-debug":   {finding.StateGood, finding.StateBad},
	"exposure.symfony-debug":  {finding.StateGood, finding.StateBad},

	// DNS posture
	"dns.spf":    {finding.StateGood, finding.StateWarn, finding.StateBad, finding.StateInfo},
	"dns.dmarc":  {finding.StateGood, finding.StateWarn, finding.StateBad, finding.StateInfo},
	"dns.dnssec": {finding.StateGood, finding.StateWarn, finding.StateBad},
	"dns.caa":    {finding.StateGood, finding.StateWarn},

	// WordPress pack
	"wordpress.user-enum":     {finding.StateGood, finding.StateBad},
	"wordpress.xmlrpc":        {finding.StateGood, finding.StateWarn},
	"wordpress.readme-html":   {finding.StateGood, finding.StateWarn},
	"wordpress.debug-log":     {finding.StateGood, finding.StateBad},
	"wordpress.config-backup": {finding.StateGood, finding.StateBad},
	"wordpress.dir-listing":   {finding.StateGood, finding.StateBad},

	// Drupal pack
	"drupal.changelog":   {finding.StateGood, finding.StateWarn},
	"drupal.install-php": {finding.StateGood, finding.StateBad},
	"drupal.update-php":  {finding.StateGood, finding.StateBad},

	// Magento pack
	"magento.version": {finding.StateGood, finding.StateWarn},
	"magento.setup":   {finding.StateGood, finding.StateBad},

	// Joomla pack
	"joomla.manifest":      {finding.StateGood, finding.StateWarn},
	"joomla.config-backup": {finding.StateGood, finding.StateBad},

	// Laravel pack additions
	"laravel.telescope": {finding.StateGood, finding.StateBad},
	"laravel.horizon":   {finding.StateGood, finding.StateBad},

	// Jenkins pack
	"jenkins.exposed": {finding.StateGood, finding.StateWarn, finding.StateBad},

	// Hosting platform packs
	"vercel.config-exposed":  {finding.StateGood, finding.StateBad},
	"netlify.config-exposed": {finding.StateGood, finding.StateBad},
	"render.config-exposed":  {finding.StateGood, finding.StateBad},
	"railway.config-exposed": {finding.StateGood, finding.StateBad},

	// BaaS packs
	"firebase.realtime-open": {finding.StateGood, finding.StateBad},
	"supabase.open-schema":   {finding.StateGood, finding.StateWarn},

	// GraphQL / Swagger / Sentry
	"graphql.introspection":     {finding.StateGood, finding.StateBad},
	"exposure.openapi-docs":     {finding.StateGood, finding.StateInfo, finding.StateBad},
	"sentry.source-maps-public": {finding.StateGood, finding.StateWarn},

	// Scan engine
	"scan.blocked":     {finding.StateBad},
	"scan.unreachable": {finding.StateBad},
}

// TestCatalogLoads verifies the embedded YAML parses and every template
// compiles. A parser/template error here is a hard ship-blocker.
func TestCatalogLoads(t *testing.T) {
	if _, err := Load(); err != nil {
		t.Fatalf("catalog.Load(): %v", err)
	}
}

// TestRequiredEntriesPresent asserts every required (id, state) pair has a
// corresponding catalog entry. A check that references a missing entry
// would error at scan time — this test catches it at build time.
func TestRequiredEntriesPresent(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	for id, states := range requiredEntries {
		if !c.Has(id) {
			t.Errorf("catalog missing entry: %q", id)
			continue
		}
		have := map[string]bool{}
		for _, s := range c.States(id) {
			have[s] = true
		}
		for _, want := range states {
			if !have[string(want)] {
				t.Errorf("catalog entry %q missing state %q (have: %v)", id, want, c.States(id))
			}
		}
	}
}

// TestNoOrphanEntries asserts every YAML file in the catalog is referenced
// by an active check. If you remove a check, this test fails until you
// also delete the YAML.
func TestNoOrphanEntries(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	for _, id := range c.IDs() {
		if _, ok := requiredEntries[id]; !ok {
			t.Errorf("orphan catalog entry %q — no check references this id (delete the YAML or add a check)", id)
		}
	}
}

// pilotCatalogIDs are rewritten first for stack-aware agent prompts (PAT-46).
var pilotCatalogIDs = []string{
	"exposure.vcs-files",
	"exposure.env",
	"exposure.git-config",
	"transport.hsts",
	"source-maps",
	"sentry.source-maps-public",
	"headers.x-frame-options",
	"headers.x-content-type-options",
	"headers.referrer-policy",
	"headers.coop",
	"headers.permissions-policy",
	"headers.csp",
}

// TestPilotFixCopyHasNoRunbooks asserts pilot human fix blocks don't ship
// nginx/rsync operator runbooks — users copy ai_prompt into their agent.
func TestPilotFixCopyHasNoRunbooks(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	banned := []string{"nginx", "rsync", "location ~"}
	for _, id := range pilotCatalogIDs {
		for _, st := range []finding.State{finding.StateBad, finding.StateWarn} {
			f, err := c.Render(id, st, EnrichEvidenceWithStack(finding.Evidence{"Host": "example.com"}, recon.Fingerprint{}))
			if err != nil {
				continue // state may not exist
			}
			fix := strings.ToLower(f.FixPrompt)
			for _, b := range banned {
				if strings.Contains(fix, b) {
					t.Errorf("%s/%s fix contains %q", id, st, b)
				}
			}
		}
	}
}

// TestPilotAIPromptStructure asserts pilot agent prompts include the
// structured sections from PROMPT_GUIDE.md.
func TestPilotAIPromptStructure(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	ev := EnrichEvidenceWithStack(finding.Evidence{
		"Host": "example.com",
		"URL":  "https://example.com/.env",
	}, recon.Fingerprint{
		Technologies: []recon.Technology{
			{Name: "cloudflare", Display: "Cloudflare", Category: recon.CategoryCDN},
		},
	})
	for _, id := range pilotCatalogIDs {
		for _, st := range []finding.State{finding.StateBad, finding.StateWarn} {
			f, err := c.Render(id, st, ev)
			if err != nil || strings.TrimSpace(f.AIPrompt) == "" {
				continue
			}
			for _, section := range []string{"## Observed stack", "## Goal", "## 1. Autonomous"} {
				if !strings.Contains(f.AIPrompt, section) {
					t.Errorf("%s/%s ai_prompt missing %q", id, st, section)
				}
			}
		}
	}
}

// TestRenderEveryState renders every (id, state) against an empty Evidence
// to catch template runtime errors (bad pipeline, etc.) that load-time
// parsing won't catch.
func TestRenderEveryState(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	for id, states := range requiredEntries {
		for _, st := range states {
			f, err := c.Render(id, st, EnrichEvidenceWithStack(finding.Evidence{}, recon.Fingerprint{}))
			if err != nil {
				t.Errorf("Render(%q, %q): %v", id, st, err)
				continue
			}
			if strings.TrimSpace(f.Title) == "" {
				t.Errorf("Render(%q, %q): empty title", id, st)
			}
		}
	}
}
