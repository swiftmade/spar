// Package report defines the streaming output contract for the scanner.
// All scan output flows through Event values to Reporter.OnEvent. Concrete
// reporters (NDJSON, JSON file, webhook) live alongside this file.
package report

import (
	"time"

	"github.com/swiftmade/spar/scanner/finding"
)

// SchemaVersion is the version of the Event wire format. Bump on breaking
// changes; consumers should read it from every event.
// SchemaVersion 2: finding's `status` field renamed → `state` (catalog
// state key, internal copy variant), `outcome` field added (pass / fail —
// the user-facing answer). Severity unchanged. Consumers reading the wire
// format should switch to `outcome` for pass/fail bucketing and
// `severity` for sort order; `state` is still there for code that wants
// the catalog-state nuance.
const SchemaVersion = 2

// EventKind enumerates the lifecycle events emitted during a scan.
type EventKind string

const (
	EventScanStart     EventKind = "scan.start"
	EventPhaseStart    EventKind = "phase.start"
	EventPhaseEnd      EventKind = "phase.end"
	EventReconSnapshot EventKind = "recon.snapshot"
	EventSiteIcon      EventKind = "site.icon"
	EventCheckStart    EventKind = "check.start"
	EventCheckEnd      EventKind = "check.end"
	EventFinding       EventKind = "finding"
	EventError         EventKind = "error"
	EventScanEnd       EventKind = "scan.end"
)

// Summary is attached to EventScanEnd to give consumers a one-shot rollup.
type Summary struct {
	ChecksRun     int            `json:"checks_run"`
	ChecksSkipped int            `json:"checks_skipped"`
	Findings      int            `json:"findings"`
	BySeverity    map[string]int `json:"by_severity,omitempty"`
	ByStatus      map[string]int `json:"by_status,omitempty"`
	DurationMS    int64          `json:"duration_ms"`

	// Grade is the overall letter assessment of the scan. Worst-finding
	// rule: any critical → F, any high → C, any medium → B, any low → A,
	// zero fails → A+. A "—" grade means we couldn't assess (scan blocked
	// or every check skipped). See ComputeGrade for the source of truth.
	Grade string `json:"grade,omitempty"`

	// Engine telemetry. Useful for ops visibility (how much work did this
	// scan actually do) and cost modeling (bandwidth, rate-limit waits).
	HTTPRequestsIssued int   `json:"http_requests_issued"`
	HTTPCacheHits      int   `json:"http_cache_hits"`
	HTTPBytesDownloaded int64 `json:"http_bytes_downloaded"`
	DNSQueriesIssued   int   `json:"dns_queries_issued"`
	RateLimitWaitMS    int64 `json:"rate_limit_wait_ms"`
}

// Event is the single tagged-union value emitted by the scan engine. Fields
// are populated by Kind; consumers should switch on Kind and read only the
// relevant fields. JSON tags are stable wire format — adding fields is fine,
// renaming is a SchemaVersion bump.
type Event struct {
	SchemaVersion int       `json:"schema_version"`
	Kind          EventKind `json:"kind"`
	At            time.Time `json:"at"`
	Target        string    `json:"target,omitempty"`

	Phase    string `json:"phase,omitempty"`    // "recon" | "checks" | "app:<name>"
	CheckID  string `json:"check_id,omitempty"` // for check.* and finding events
	Skipped  bool   `json:"skipped,omitempty"`
	SkipNote string `json:"skip_reason,omitempty"`

	// On check.end. Incomplete tells a check that could not look, or not
	// everywhere, from one that was skipped because it does not apply.
	CheckName  string `json:"check_name,omitempty"`
	Incomplete bool   `json:"incomplete,omitempty"`

	// Finding is set when Kind == EventFinding.
	Finding *finding.Finding `json:"finding,omitempty"`

	// Recon is set when Kind == EventReconSnapshot. It's a flat,
	// JSON-serializable map so internal types never leak through reporters.
	Recon map[string]any `json:"recon,omitempty"`

	// Icon is set when Kind == EventSiteIcon.
	Icon *Icon `json:"icon,omitempty"`

	// Err is set when Kind == EventError.
	Err string `json:"error,omitempty"`

	// Summary is set when Kind == EventScanEnd.
	Summary *Summary `json:"summary,omitempty"`
}

// Icon is the site's favicon, for showing next to its name. Data is base64 in JSON.
type Icon struct {
	ContentType string `json:"content_type"`
	Data        []byte `json:"data"`
}

// Reporter consumes scan events. Implementations must be safe for concurrent
// OnEvent calls (the engine serializes calls already, but reporters may be
// shared across scans).
type Reporter interface {
	OnEvent(Event)
}

// ReporterCloser is the optional Close() hook for reporters that buffer or
// hold resources (file handles, network connections). The engine calls
// Close on scan end if the reporter implements it.
type ReporterCloser interface {
	Reporter
	Close() error
}

// NewEvent stamps SchemaVersion and At. Phase/Kind/etc. are caller-set.
func NewEvent(kind EventKind) Event {
	return Event{
		SchemaVersion: SchemaVersion,
		Kind:          kind,
		At:            time.Now().UTC(),
	}
}
