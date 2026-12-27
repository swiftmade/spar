// Package scancore defines the engine's shared types — ScanContext, Check,
// CheckResult. It lives in internal/ so both the root scanner package
// (which orchestrates) and internal/checks (which implements checks) can
// import it without a cycle.
package scancore

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/finding/catalog"
	"github.com/swiftmade/spar/scanner/internal/dnsx"
	"github.com/swiftmade/spar/scanner/internal/httpclient"
	"github.com/swiftmade/spar/scanner/internal/recon"
	"github.com/swiftmade/spar/scanner/report"
)

// ScanContext is the shared state passed to every check. Recon is fully
// populated by the time checks run; checks must not refetch URLs recon
// already cached. The Target* fields are primitive strings (not a scanner.
// Target) so this package can stay free of any dependency on the root
// scanner package — that's what avoids the import cycle with internal/checks.
type ScanContext struct {
	TargetHost   string
	TargetScheme string

	HTTP    *httpclient.Client
	DNS     dnsx.Resolver
	Recon   *recon.Result
	Catalog catalog.Renderer

	Emit    func(report.Event)
	checkID string
}

// TargetURL returns "scheme://host" — handy for building absolute URLs.
func (sc *ScanContext) TargetURL() string {
	return sc.TargetScheme + "://" + sc.TargetHost
}

// SetCheckID is used by the engine to stamp the current check on emit-helpers.
// Checks themselves should not call this.
func (sc *ScanContext) SetCheckID(id string) { sc.checkID = id }

// CurrentCheckID returns the engine-set check ID.
func (sc *ScanContext) CurrentCheckID() string { return sc.checkID }

// EmitFinding is the common case — stamp defaults and emit a Finding event.
func (sc *ScanContext) EmitFinding(f finding.Finding) {
	if f.DetectedAt.IsZero() {
		f.DetectedAt = time.Now().UTC()
	}
	if f.Target == "" {
		f.Target = sc.TargetURL()
	}
	if f.CheckID == "" {
		f.CheckID = sc.checkID
	}
	e := report.NewEvent(report.EventFinding)
	e.CheckID = sc.checkID
	e.Target = sc.TargetURL()
	e.Finding = &f
	sc.Emit(e)
}

// Check is one unit of detection work. ID is stable and used as both the
// engine-side key and the catalog key for the finding(s) the check produces.
// Run reads from sc and returns CheckResult. Returning an error means the
// engine itself failed (panic, ctx cancel) — "the server returned 500" is
// not an error but a missing answer: see Conclude. Name is shown to people when
// the check could not look, so it names the subject and not a verdict.
type Check interface {
	ID() string
	Name() string
	Run(ctx context.Context, sc *ScanContext) (CheckResult, error)
}

// CheckResult is what a Check returns. Findings are emitted by the engine
// after a successful Run. Skipped + SkipReason are surfaced as a check.end
// event: the check does not apply to this site or, with Incomplete set, could
// not look, or not everywhere. An incomplete check may still carry the problems it did find; what it doesn't report stays unknown,
// where a check that ended cleanly vouches that it is gone.
type CheckResult struct {
	Findings   []finding.Finding
	Skipped    bool
	SkipReason string
	Incomplete bool
}

// Conclude is the result of a check with a single finding. A problem is
// reported whatever else went wrong, but a pass needs an answer from
// everything the check asked: unanswered names what gave none.
func Conclude(f finding.Finding, unanswered []string) CheckResult {
	if f.Outcome == finding.OutcomePass && len(unanswered) > 0 {
		return Incomplete(nil, unanswered)
	}
	return CheckResult{Findings: []finding.Finding{f}}
}

// NoAnswer starts the reason that Incomplete gives.
const NoAnswer = "no usable answer from "

// Incomplete is the result of a check that got no answer from some of what it
// asked, with the problems it found elsewhere.
func Incomplete(found []finding.Finding, unanswered []string) CheckResult {
	const maxNamed = 3
	reason := NoAnswer + strings.Join(unanswered[:min(maxNamed, len(unanswered))], ", ")
	if more := len(unanswered) - maxNamed; more > 0 {
		reason += fmt.Sprintf(" and %d more", more)
	}
	return CheckResult{Findings: found, Skipped: true, SkipReason: reason, Incomplete: true}
}

// CouldNotLook is Incomplete for a check that failed for the given reason.
func CouldNotLook(reason string) CheckResult {
	return CheckResult{Skipped: true, SkipReason: reason, Incomplete: true}
}
