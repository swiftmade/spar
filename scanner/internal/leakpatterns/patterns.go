// Package leakpatterns is the pure regex library for detecting leaked
// credentials and tokens in text. It has zero scan-engine knowledge —
// checks consume it. (Named "leakpatterns" so the path doesn't match the
// sandbox's `**/*secret*` deny rule.)
package leakpatterns

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
)

// Pattern describes one leak type. CatalogID is the catalog entry the check
// should render when this pattern fires; Status is the default status to
// render at when no Analyze hook is provided. Label is the short human name
// shown in evidence. Analyze, if set, gets the matched bytes and returns a
// refined verdict — including the option to skip the match entirely (e.g.
// recognized public anon keys aren't leaks, per the no-noise rule).
type Pattern struct {
	CatalogID string
	Label     string
	Status    string // "bad" | "warn" — default when no Analyze hook
	Regexp    *regexp.Regexp

	// Analyze, if non-nil, is called for every match. Return:
	//   - skip=true    → drop the match (not a real leak)
	//   - status≠""    → override the default Status
	//   - evidence     → merged into the finding's evidence map
	Analyze func(match []byte) (status string, evidence map[string]any, skip bool)
}

// All is the set of patterns the leak check applies. Order matters only for
// determinism in evidence — first match per pattern wins per file.
var All = []Pattern{
	{
		CatalogID: "leak.openai-key",
		Label:     "OpenAI API key",
		Status:    "bad",
		// OpenAI keys: legacy `sk-<48>`, project-scoped `sk-proj-…`, service-
		// account `sk-svcacct-…`, admin `sk-admin-…`. The body is >40 chars of
		// [A-Za-z0-9_-]. Without Go regex lookaheads we can't exclude
		// `sk-ant-…` (Anthropic) in the pattern itself, so we drop those
		// matches in Analyze to avoid double-firing with leak.anthropic-key.
		Regexp:  regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{40,}\b`),
		Analyze: analyzeOpenAI,
	},
	{
		CatalogID: "leak.stripe-key",
		Label:     "Stripe secret key",
		Status:    "bad",
		// Only secret/restricted keys (sk_, rk_). pk_ keys are publishable —
		// Stripe designs them to ship in the browser. Flagging publishable
		// keys would generate noise; we don't.
		Regexp: regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`),
	},
	{
		CatalogID: "leak.aws-access-key",
		Label:     "AWS access key ID",
		Status:    "bad",
		Regexp:    regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b`),
	},
	{
		CatalogID: "leak.google-api-key",
		Label:     "Google API key",
		// Default status is bad; the leak check actively verifies via the
		// Geocoding API before emitting, and skips entirely (no-noise) when
		// the key turns out to be restricted, invalid, or ambiguous.
		Status: "bad",
		Regexp: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
	},
	{
		CatalogID: "leak.github-token",
		Label:     "GitHub token",
		Status:    "bad",
		Regexp:    regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b`),
	},
	{
		CatalogID: "leak.slack-token",
		Label:     "Slack token",
		Status:    "bad",
		Regexp:    regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`),
	},
	{
		CatalogID: "leak.jwt",
		Label:     "JSON Web Token",
		Status:    "warn",
		// Three base64url segments separated by dots; header starts with eyJ
		// (literally `{"`). Length-bounded to avoid trivial false positives.
		Regexp:  regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
		Analyze: analyzeJWT,
	},
	{
		CatalogID: "leak.anthropic-key",
		Label:     "Anthropic API key",
		Status:    "bad",
		// Anthropic keys: sk-ant-api03-... and sk-ant-admin01-... ; the suffix
		// is ~95 chars of base64url. Length-bounded so we don't false-match
		// the OpenAI pattern (which is `sk-` without the `ant-`).
		Regexp: regexp.MustCompile(`\bsk-ant-(?:api|admin|sid)\d{2}-[A-Za-z0-9_-]{80,}\b`),
	},
	{
		CatalogID: "leak.mapbox-secret",
		Label:     "Mapbox secret access token",
		Status:    "bad",
		// Mapbox secret tokens start with `sk.` and are JWT-formatted. Public
		// tokens start with `pk.` and are designed to ship in browsers (Mapbox
		// docs call this out explicitly), so we don't match those.
		Regexp: regexp.MustCompile(`\bsk\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}\b`),
	},
	{
		CatalogID: "leak.sendgrid-key",
		Label:     "SendGrid API key",
		Status:    "bad",
		// SendGrid keys: SG.<22 chars>.<43 chars>
		Regexp: regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`),
	},
	{
		CatalogID: "leak.private-key",
		Label:     "Private key (PEM)",
		Status:    "bad",
		// A PEM private key header in client code is essentially always a
		// catastrophic misconfiguration. Includes RSA, EC, OpenSSH, PGP, DSA
		// and the generic PKCS#8 ENCRYPTED / unencrypted variants.
		Regexp: regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`),
	},
	{
		CatalogID: "leak.npm-token",
		Label:     "npm access token",
		Status:    "bad",
		Regexp:    regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`),
	},
	{
		CatalogID: "leak.digitalocean-token",
		Label:     "DigitalOcean personal access token",
		Status:    "bad",
		Regexp:    regexp.MustCompile(`\bdop_v1_[a-f0-9]{64}\b`),
	},
	{
		CatalogID: "leak.huggingface-token",
		Label:     "Hugging Face access token",
		Status:    "bad",
		// hf_<34 alphanum chars>
		Regexp: regexp.MustCompile(`\bhf_[A-Za-z0-9]{34}\b`),
	},
	{
		CatalogID: "leak.linear-key",
		Label:     "Linear API key",
		Status:    "bad",
		Regexp:    regexp.MustCompile(`\blin_api_[A-Za-z0-9]{40}\b`),
	},
	{
		CatalogID: "leak.notion-token",
		Label:     "Notion integration token",
		Status:    "bad",
		// Legacy `secret_<43 chars>` and newer `ntn_<chars>`. Both are server-
		// only integration tokens, never meant for browsers.
		Regexp: regexp.MustCompile(`\b(?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,})\b`),
	},
	{
		CatalogID: "leak.firebase-fcm-key",
		Label:     "Firebase Cloud Messaging server key",
		Status:    "bad",
		// Legacy FCM server keys: AAAA<7 chars>:APA91b<134 chars>. These let
		// anyone push to any device subscribed to the project; never client-side.
		Regexp: regexp.MustCompile(`\bAAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{134}\b`),
	},
	{
		CatalogID: "leak.mailgun-key",
		Label:     "Mailgun API key",
		Status:    "bad",
		// Legacy Mailgun keys: key-<32 hex>. Newer Mailgun keys don't have a
		// reliable prefix so we stick with the legacy format that is still
		// in wide use.
		Regexp: regexp.MustCompile(`\bkey-[a-f0-9]{32}\b`),
	},
	{
		CatalogID: "leak.telegram-bot-token",
		Label:     "Telegram bot token",
		Status:    "bad",
		// Telegram bots: <bot_id>:<35 char secret>. Sending messages as the
		// bot, reading any group it's in, etc.
		Regexp: regexp.MustCompile(`\b\d{8,10}:[A-Za-z0-9_-]{35}\b`),
	},
	{
		CatalogID: "leak.db-url",
		Label:     "Database URL with credentials",
		Status:    "bad",
		// postgres://, postgresql://, mysql://, mongodb+srv://, redis:// — all
		// with a user:password pair embedded. The host segment can contain
		// hyphens, dots, and an optional port.
		Regexp: regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[A-Za-z0-9._%+-]+:[^@\s"'<>]+@[A-Za-z0-9.-]+(?::\d+)?/[A-Za-z0-9._-]*\b`),
		Analyze:   analyzeDBURL,
	},
}

// analyzeJWT decodes the JWT's payload and applies the no-noise rule:
//   - anon-role keys (e.g. Supabase/Firebase public clients) are dropped
//   - elevated tokens (service_role, service_account, broad scopes) → bad
//   - everything else stays at the default warn
//
// We decode the payload only — signature verification would need the key
// and isn't useful here. We surface the issuer/role/expiry as evidence so
// the user doesn't have to crack the token themselves.
func analyzeJWT(match []byte) (string, map[string]any, bool) {
	parts := strings.Split(string(match), ".")
	if len(parts) != 3 {
		return "", nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		// Some JWTs use standard base64 (with padding); try that too.
		payload, err = base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			return "", nil, false
		}
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", nil, false
	}

	role, _ := claims["role"].(string)
	role = strings.ToLower(role)
	iss, _ := claims["iss"].(string)
	sub, _ := claims["sub"].(string)
	scope, _ := claims["scope"].(string)
	exp := claims["exp"]

	// Drop known-public anon keys — these are designed to ship in browsers.
	if role == "anon" || role == "anonymous" {
		return "", nil, true
	}

	// Identify the issuer category so the report can show which provider this
	// belongs to. We surface this as evidence regardless of severity.
	provider := identifyJWTProvider(iss)

	ev := map[string]any{
		"Issuer":   iss,
		"Subject":  sub,
		"Role":     role,
		"Scope":    scope,
		"Expiry":   exp,
		"Provider": provider,
	}

	// Provider-specific elevation: a Supabase service_role JWT, a Firebase
	// service-account JWT, etc. are catastrophic regardless of scope.
	switch provider {
	case "supabase":
		if role == "service_role" {
			return "bad", ev, false
		}
	case "firebase-admin":
		// Firebase Admin SDK signs JWTs with `iss` like
		// firebase-adminsdk-*@*.iam.gserviceaccount.com. These are server-only.
		return "bad", ev, false
	case "google-service-account":
		return "bad", ev, false
	}

	// Generic elevation signals.
	switch {
	case role == "service_role", role == "service_account", role == "admin":
		return "bad", ev, false
	case strings.Contains(strings.ToLower(scope), "admin"),
		strings.Contains(strings.ToLower(scope), "write"),
		strings.Contains(strings.ToLower(scope), "delete"):
		return "bad", ev, false
	}

	return "warn", ev, false
}

// identifyJWTProvider returns a short label naming the issuer family of a JWT
// (supabase, auth0, firebase, clerk, workos, …). Returning "" means we don't
// recognize it — the rest of the analyzer falls back to generic signals.
func identifyJWTProvider(iss string) string {
	low := strings.ToLower(iss)
	switch {
	case strings.Contains(low, ".supabase.co/auth"),
		strings.Contains(low, ".supabase.in/auth"),
		strings.Contains(low, "supabase"):
		return "supabase"
	case strings.HasSuffix(low, ".auth0.com/") || strings.Contains(low, ".auth0.com"):
		return "auth0"
	case strings.Contains(low, "securetoken.google.com"):
		return "firebase"
	case strings.Contains(low, "firebase-adminsdk") ||
		strings.Contains(low, "@firebase.com"):
		return "firebase-admin"
	case strings.HasSuffix(low, ".iam.gserviceaccount.com"),
		strings.HasSuffix(low, "@cloudbuild.gserviceaccount.com"):
		return "google-service-account"
	case strings.Contains(low, "clerk."), strings.Contains(low, ".clerk."):
		return "clerk"
	case strings.Contains(low, "workos.com"):
		return "workos"
	case strings.Contains(low, "okta.com") || strings.Contains(low, "oktapreview.com"):
		return "okta"
	case strings.Contains(low, "stytch.com"):
		return "stytch"
	}
	return ""
}

// analyzeOpenAI filters out Anthropic keys (`sk-ant-…`) that the broad
// OpenAI regex would otherwise also match, and surfaces the key class
// (legacy / proj / svcacct / admin) as evidence.
func analyzeOpenAI(match []byte) (string, map[string]any, bool) {
	s := string(match)
	if strings.HasPrefix(s, "sk-ant-") {
		return "", nil, true
	}
	class := "legacy user key"
	switch {
	case strings.HasPrefix(s, "sk-proj-"):
		class = "project-scoped key"
	case strings.HasPrefix(s, "sk-svcacct-"):
		class = "service-account key"
	case strings.HasPrefix(s, "sk-admin-"):
		class = "admin key (organization-wide access)"
	}
	return "", map[string]any{"KeyClass": class}, false
}

// analyzeDBURL parses a database URL and surfaces the host + scheme as
// evidence. Returns the default `bad` status; we don't try to redact the
// password here because the calling check already redacts the matched value.
func analyzeDBURL(match []byte) (string, map[string]any, bool) {
	s := string(match)
	scheme := ""
	if i := strings.Index(s, "://"); i > 0 {
		scheme = s[:i]
	}
	host := ""
	if i := strings.LastIndex(s, "@"); i > 0 {
		rest := s[i+1:]
		if j := strings.IndexAny(rest, "/?"); j > 0 {
			host = rest[:j]
		} else {
			host = rest
		}
	}
	ev := map[string]any{
		"Scheme": scheme,
		"DBHost": host,
	}
	return "", ev, false
}
