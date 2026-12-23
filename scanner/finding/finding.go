// Package finding defines the data model for scan findings. Copy lives in
// the catalog (see ./catalog); checks supply structured evidence that gets
// rendered into a Finding at emit time.
package finding

import "time"

// State is the catalog state key — selects which copy variant the catalog
// renders for a single check. Multiple states fold into one user-facing
// Outcome at render time (good/info → pass, warn/bad → fail). State is
// an *internal* dimension; the wire format and the report UI never expose
// "warn" vs "bad" — they expose Outcome + Severity.
//
// We keep four state keys because individual checks legitimately need up
// to three or four prose variants: dns.spf has different fix advice for
// "no SPF" (bad) vs "ends with ?all" (warn) vs "all good" (good).
type State string

const (
	StateBad  State = "bad"  // a problem the user should act on
	StateWarn State = "warn" // a soft concern or best-practice gap
	StateGood State = "good" // explicitly verified to be in a good state
	StateInfo State = "info" // fact about the target, no judgment
)

// Outcome is the user-facing answer to "did this check pass?" The wire
// format uses this (not State). The HTML report's PASS / FAIL bucketing
// is keyed off Outcome. Two values, no nuance — that's the point.
type Outcome string

const (
	OutcomePass Outcome = "pass"
	OutcomeFail Outcome = "fail"
)

// OutcomeFor maps a catalog State to the user-facing Outcome.
func OutcomeFor(s State) Outcome {
	switch s {
	case StateBad, StateWarn:
		return OutcomeFail
	}
	return OutcomePass
}

// Severity grades a fail finding's urgency — what the report sorts by
// inside the FAIL bucket. For pass findings, severity is SeverityInfo as
// a placeholder. The check can override the catalog default by passing
// a severity to Render.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Evidence carries the structured facts that produced the finding. The catalog
// templates render against this map. Keep values to JSON-serializable types
// (strings, numbers, bools, slices, nested maps) so reporters can pass them
// through unchanged.
type Evidence map[string]any

// Finding is one entry in the scan report. The CheckID + Catalog ID identify
// what produced it; the rendered Title/Subtitle/Why/FixPrompt are filled in
// by the catalog. Evidence carries machine-readable detail for consumers.
//
// Wire-format dimensions are Outcome + Severity. State is preserved on
// the struct (and in JSON for diagnostics) so consumers that want to
// branch on the specific catalog variant still can.
type Finding struct {
	CheckID   string `json:"check_id"`
	CatalogID string `json:"catalog_id"`

	// Fingerprint is the within-(CatalogID, Target) discriminator. Stable
	// across scans for the same underlying issue, so dashboards can match
	// new findings against suppression lists.
	//
	// Convention:
	//
	//   - Single-emission checks (most): leave empty. The dashboard's
	//     stable identity is (Target, CatalogID); Fingerprint adds nothing.
	//
	//   - Multi-emission checks (a check that emits >1 Finding in a single
	//     scan — currently only the leaked-credential checks): MUST set
	//     Fingerprint to a deterministic, redacted value derived from the
	//     specific entity. For credential leaks we use the redacted form of
	//     the secret (first 4 + last 4 chars) — same key across scans
	//     produces the same fingerprint; key rotation produces a new one.
	//
	// The fingerprint must not contain the raw secret or any value that
	// would leak data to dashboard consumers.
	Fingerprint string `json:"fingerprint,omitempty"`

	Outcome  Outcome  `json:"outcome"`
	Severity Severity `json:"severity"`
	State    State    `json:"state,omitempty"`
	Category string   `json:"category,omitempty"`

	// Tags carries open-ended labels from the catalog entry. The dashboard
	// uses these to filter what appears in the baseline view — today the
	// only value is "extra-hardening" for findings (DNSSEC, COOP/COEP/CORP,
	// CAA, clock-skew) that are real but only meaningful under special
	// circumstances and would otherwise dilute the report.
	Tags []string `json:"tags,omitempty"`

	Title      string `json:"title"`
	Subtitle   string `json:"subtitle,omitempty"`
	WhyMatters string `json:"why_matters,omitempty"`

	// FixPrompt is the operator-facing "how to fix" — plain English
	// numbered steps the user reads in the dashboard. Names frameworks
	// but stays scannable; no full code blocks.
	FixPrompt string `json:"fix_prompt,omitempty"`

	// AIPrompt is the LLM-targeted prompt — code-heavy, framework-specific
	// instructions optimized for paste-into-Claude-Code / Cursor / Copilot.
	// Only set when the finding has a code or config fix an LLM can
	// reasonably perform; operational-only findings (key rotation, DNS
	// changes, firewall edits) leave this empty.
	AIPrompt string `json:"ai_prompt,omitempty"`

	Target     string    `json:"target,omitempty"`
	Evidence   Evidence  `json:"evidence,omitempty"`
	DetectedAt time.Time `json:"detected_at"`
}
