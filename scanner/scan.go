// Package scanner checks a site from outside. Given a Target it runs
// reconnaissance, generic security checks, and app-specific check packs,
// emitting structured events through a Reporter.
package scanner

import (
	"context"
	"time"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/finding/catalog"
	"github.com/swiftmade/spar/scanner/internal/apps"
	"github.com/swiftmade/spar/scanner/internal/checks"
	"github.com/swiftmade/spar/scanner/internal/dnsx"
	"github.com/swiftmade/spar/scanner/internal/httpclient"
	"github.com/swiftmade/spar/scanner/internal/recon"
	"github.com/swiftmade/spar/scanner/internal/scancore"
	"github.com/swiftmade/spar/scanner/report"
)

// Scan runs a full scan against target, emitting events to reporter. It
// blocks until the scan ends, the context is canceled, or the overall
// timeout from opts.Timeout expires.
func Scan(ctx context.Context, target Target, opts ScanOptions, r report.Reporter) error {
	opts = opts.withDefaults()

	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	emit := func(e report.Event) {
		if e.SchemaVersion == 0 {
			e.SchemaVersion = report.SchemaVersion
		}
		if e.At.IsZero() {
			e.At = time.Now().UTC()
		}
		if e.Target == "" {
			e.Target = target.String()
		}
		r.OnEvent(e)
	}

	startedAt := time.Now()
	emit(report.Event{Kind: report.EventScanStart, Target: target.String()})

	cat, err := catalog.Load()
	if err != nil {
		emit(report.Event{Kind: report.EventError, Err: "load catalog: " + err.Error()})
		return err
	}

	resolver := dnsx.New(dnsx.Config{Server: opts.DNSServer})
	httpc := httpclient.New(httpclient.Config{
		UserAgent:      opts.UserAgent,
		PerHostRPS:     opts.PerHostRequestsPerSecond,
		AllowCrossHost: false,
		Dialer:         recon.NewDialFunc(resolver, recon.DialOptions{AllowPrivateIPs: opts.AllowPrivateIPs}),
	})

	sc := &scancore.ScanContext{
		TargetHost:   target.Host,
		TargetScheme: target.Scheme,
		HTTP:         httpc,
		DNS:          resolver,
		Catalog:      cat,
		Emit:         emit,
	}

	// --- Recon phase ---
	emit(report.Event{Kind: report.EventPhaseStart, Phase: "recon"})
	// PageCrawlLimit semantics differ between the public ScanOptions and
	// recon.Input: opts uses 0 = default, -1 = disabled (Go zero-value
	// convention); recon uses 0 = disabled, negative = default. Translate.
	reconCrawlLimit := opts.PageCrawlLimit
	if reconCrawlLimit == 0 {
		reconCrawlLimit = -1 // default
	} else if reconCrawlLimit < 0 {
		reconCrawlLimit = 0 // disable
	}
	sc.Recon = recon.Run(ctx, recon.Input{
		Host:           target.Host,
		Scheme:         target.Scheme,
		DNS:            resolver,
		HTTP:           httpc,
		AllowCrossHost: opts.AllowCrossHostAssets,
		PageCrawlLimit: reconCrawlLimit,
	})
	sc.Catalog = catalog.NewStackRenderer(cat, sc.Recon)
	emit(report.Event{Kind: report.EventReconSnapshot, Phase: "recon", Recon: sc.Recon.Snapshot()})
	emit(report.Event{Kind: report.EventPhaseEnd, Phase: "recon"})

	summary := report.Summary{
		BySeverity: map[string]int{},
		ByStatus:   map[string]int{},
	}

	// --- Reachability gates: we abort the scan when the site couldn't be
	// probed in any meaningful way. Two failure modes:
	//
	//   1. WAF / firewall block — got a response, but it's a challenge or
	//      block page, not the real site. Body-scanning checks would
	//      silently false-pass against the challenge HTML.
	//   2. Network unreachable — both schemes errored out (timeout, DNS
	//      fail, connection refused). DNS-side checks could still run on
	//      whatever recon got, but the overall scan can't be trusted as a
	//      site assessment.
	//
	// In both cases we emit a single high-severity finding and skip the
	// rest of the check pipeline. The grade computation downstream sees
	// siteAssessed=false and returns "—". ---
	siteAssessed := true

	if sc.Recon.Blocked.Vendor != "" {
		siteAssessed = false
		f, err := sc.Catalog.Render("scan.blocked", finding.StateBad, finding.Evidence{
			"Host":   target.Host,
			"Vendor": sc.Recon.Blocked.Vendor,
			"Kind":   sc.Recon.Blocked.Kind,
			"Reason": sc.Recon.Blocked.Reason,
			"URL":    sc.Recon.Blocked.URL,
			"Status": sc.Recon.Blocked.Status,
		})
		if err == nil {
			f.CheckID = "scan.blocked"
			f.Target = target.String()
			f.DetectedAt = time.Now().UTC()
			summary.Findings++
			summary.BySeverity[string(f.Severity)]++
			summary.ByStatus[string(f.State)]++
			fcopy := f
			emit(report.Event{Kind: report.EventFinding, CheckID: "scan.blocked", Finding: &fcopy})
		}
	} else if !homeReachable(sc.Recon) {
		siteAssessed = false
		f, err := sc.Catalog.Render("scan.unreachable", finding.StateBad, finding.Evidence{
			"Host":       target.Host,
			"HTTPSError": homeError(sc.Recon, "https"),
			"HTTPError":  homeError(sc.Recon, "http"),
		})
		if err == nil {
			f.CheckID = "scan.unreachable"
			f.Target = target.String()
			f.DetectedAt = time.Now().UTC()
			summary.Findings++
			summary.BySeverity[string(f.Severity)]++
			summary.ByStatus[string(f.State)]++
			fcopy := f
			emit(report.Event{Kind: report.EventFinding, CheckID: "scan.unreachable", Finding: &fcopy})
		}
	} else {
		if icon := recon.Favicon(ctx, httpc, &sc.Recon.HTTP); icon != nil {
			emit(report.Event{Kind: report.EventSiteIcon, Phase: "recon", Icon: icon})
		}

		// --- Checks phase ---
		emit(report.Event{Kind: report.EventPhaseStart, Phase: "checks"})
		s := runChecks(ctx, sc, checks.All(), opts)
		mergeSummary(&summary, &s)
		emit(report.Event{Kind: report.EventPhaseEnd, Phase: "checks"})

		// --- App-specific packs ---
		for _, pack := range apps.PacksFor(sc.Recon.Fingerprint) {
			phase := "app:" + pack.Name
			emit(report.Event{Kind: report.EventPhaseStart, Phase: phase})
			s := runChecks(ctx, sc, pack.Checks, opts)
			mergeSummary(&summary, &s)
			emit(report.Event{Kind: report.EventPhaseEnd, Phase: phase})
		}
	}

	summary.DurationMS = time.Since(startedAt).Milliseconds()

	// Overall letter grade. "—" when the scan couldn't actually assess the
	// site (blocked or unreachable) so we don't issue a misleading letter
	// for a half-completed run.
	anyRan := summary.ChecksRun > 0 || summary.Findings > 0
	summary.Grade = report.ComputeGrade(summary.BySeverity, anyRan, siteAssessed)

	// Engine telemetry. The HTTP client and resolver expose atomic-counter
	// snapshots; we read them once at scan end so consumers (NDJSON / JSON /
	// webhook / HTML) all get the same numbers.
	httpStats := httpc.Stats()
	summary.HTTPRequestsIssued = httpStats.RequestsIssued
	summary.HTTPCacheHits = httpStats.CacheHits
	summary.HTTPBytesDownloaded = httpStats.BytesDownloaded
	summary.RateLimitWaitMS = httpStats.RateLimitWait.Milliseconds()
	// resolver is *dnsx.Client (concrete) — read Stats directly.
	dnsStats := resolver.Stats()
	summary.DNSQueriesIssued = dnsStats.QueriesIssued

	emit(report.Event{Kind: report.EventScanEnd, Summary: &summary})
	return nil
}

// runChecks executes checks with bounded concurrency and collects a summary.
func runChecks(ctx context.Context, sc *scancore.ScanContext, all []scancore.Check, opts ScanOptions) report.Summary {
	summary := report.Summary{
		BySeverity: map[string]int{},
		ByStatus:   map[string]int{},
	}

	allow := filterFn(opts.Only, opts.Skip)

	filtered := make([]scancore.Check, 0, len(all))
	for _, chk := range all {
		if allow(chk.ID()) {
			filtered = append(filtered, chk)
		}
	}

	sem := make(chan struct{}, opts.Concurrency)
	resultCh := make(chan checkOutcome, len(filtered))

	for _, chk := range filtered {
		chk := chk
		sem <- struct{}{}
		go func() {
			defer func() { <-sem }()
			scLocal := *sc
			scLocal.SetCheckID(chk.ID())
			sc.Emit(report.Event{Kind: report.EventCheckStart, CheckID: chk.ID()})
			res, err := chk.Run(ctx, &scLocal)
			resultCh <- checkOutcome{id: chk.ID(), res: res, err: err}
		}()
	}

	for range filtered {
		out := <-resultCh
		if out.err != nil {
			sc.Emit(report.Event{Kind: report.EventError, CheckID: out.id, Err: out.err.Error()})
			sc.Emit(report.Event{Kind: report.EventCheckEnd, CheckID: out.id})
			continue
		}
		if out.res.Skipped {
			summary.ChecksSkipped++
			sc.Emit(report.Event{Kind: report.EventCheckEnd, CheckID: out.id, Skipped: true, SkipNote: out.res.SkipReason})
			continue
		}
		summary.ChecksRun++
		for _, f := range out.res.Findings {
			if f.DetectedAt.IsZero() {
				f.DetectedAt = time.Now().UTC()
			}
			if f.Target == "" {
				f.Target = sc.TargetURL()
			}
			summary.Findings++
			summary.BySeverity[string(f.Severity)]++
			summary.ByStatus[string(f.State)]++
			fcopy := f
			sc.Emit(report.Event{Kind: report.EventFinding, CheckID: out.id, Finding: &fcopy})
		}
		sc.Emit(report.Event{Kind: report.EventCheckEnd, CheckID: out.id})
	}

	return summary
}

type checkOutcome struct {
	id  string
	res scancore.CheckResult
	err error
}

// mergeSummary folds one summary into another. Used to roll up the generic-
// checks and app-pack phases into a single scan-end summary.
func mergeSummary(dst, src *report.Summary) {
	dst.ChecksRun += src.ChecksRun
	dst.ChecksSkipped += src.ChecksSkipped
	dst.Findings += src.Findings
	if dst.BySeverity == nil {
		dst.BySeverity = map[string]int{}
	}
	if dst.ByStatus == nil {
		dst.ByStatus = map[string]int{}
	}
	for k, v := range src.BySeverity {
		dst.BySeverity[k] += v
	}
	for k, v := range src.ByStatus {
		dst.ByStatus[k] += v
	}
}

func filterFn(only, skip []string) func(id string) bool {
	hasPrefix := func(list []string, id string) bool {
		for _, p := range list {
			if p == id || (len(p) > 0 && len(id) >= len(p) && id[:len(p)] == p) {
				return true
			}
		}
		return false
	}
	return func(id string) bool {
		if len(only) > 0 && !hasPrefix(only, id) {
			return false
		}
		if hasPrefix(skip, id) {
			return false
		}
		return true
	}
}

// homeReachable reports whether either scheme's home request actually
// completed — a 2xx/3xx/4xx/5xx counts (server responded); only timeouts /
// connection refused / DNS failures count as unreachable.
func homeReachable(r *recon.Result) bool {
	if r == nil {
		return false
	}
	for _, scheme := range []string{"https", "http"} {
		info := r.HTTP.Home[scheme]
		if info != nil && info.Status > 0 && info.Error == "" {
			return true
		}
	}
	return false
}

// homeError returns the recorded fetch error for a given scheme, or "" if
// recon never recorded one (used to build evidence for scan.unreachable).
func homeError(r *recon.Result, scheme string) string {
	if r == nil {
		return ""
	}
	if info := r.HTTP.Home[scheme]; info != nil {
		return info.Error
	}
	return ""
}
