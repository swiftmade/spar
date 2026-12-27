// Package scanner checks a site from outside. Given a Target it runs
// reconnaissance, generic security checks, and app-specific check packs,
// emitting structured events through a Reporter.
package scanner

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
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
	//   2. Unreachable — neither scheme gave a usable home page: a network
	//      error (timeout, DNS fail, connection refused) or a server error
	//      (5xx). DNS-side checks could still run on whatever recon got,
	//      but the overall scan can't be trusted as a site assessment.
	//
	// In both cases we emit a single high-severity finding and skip the
	// rest of the check pipeline. The grade computation downstream sees
	// siteAssessed=false and returns "—".
	//
	// One exception: a server error can itself be the mark of a domain anyone
	// can claim (see checks.OnServerError). That finding then replaces
	// scan.unreachable: it says why the site is down, and spar's server drops
	// everything in a scan that carries scan.unreachable. ---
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
		explained := false
		if homeServerError(sc.Recon) != 0 {
			emit(report.Event{Kind: report.EventPhaseStart, Phase: "checks"})
			s := runChecks(ctx, sc, checks.OnServerError(), opts)
			mergeSummary(&summary, &s)
			emit(report.Event{Kind: report.EventPhaseEnd, Phase: "checks"})
			explained = s.ByStatus[string(finding.StateBad)] > 0
		}
		f, err := sc.Catalog.Render("scan.unreachable", finding.StateBad, finding.Evidence{
			"Host":         target.Host,
			"HTTPSError":   homeError(sc.Recon, "https"),
			"HTTPError":    homeError(sc.Recon, "http"),
			"ServerStatus": homeServerError(sc.Recon),
		})
		if err == nil && !explained {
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
			// Past the deadline recon and the check may both have been cut short.
			if ctx.Err() != nil && !res.Incomplete {
				res.Skipped, res.Incomplete, res.SkipReason = true, true, "the scan ran out of time"
				res.Findings = slices.DeleteFunc(res.Findings, func(f finding.Finding) bool { return f.Outcome == finding.OutcomePass })
			}
			if err != nil {
				res = scancore.CouldNotLook("the check failed: " + err.Error())
			}
			if strings.HasPrefix(res.SkipReason, scancore.NoAnswer) && sc.HTTP.DeniesAll() {
				res.SkipReason += " (the site answers 403 to every unknown address, so it may be blocking spar)"
			}
			res.SkipReason = bareURLs(res.SkipReason)
			resultCh <- checkOutcome{id: chk.ID(), name: chk.Name(), res: res, err: err}
		}()
	}

	for range filtered {
		out := <-resultCh
		if out.err != nil {
			sc.Emit(report.Event{Kind: report.EventError, CheckID: out.id, Err: bareURLs(out.err.Error())})
			sc.Emit(checkEnd(out))
			continue
		}
		if out.res.Skipped {
			summary.ChecksSkipped++
		} else {
			summary.ChecksRun++
		}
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
		sc.Emit(checkEnd(out))
	}

	return summary
}

type checkOutcome struct {
	id   string
	name string
	res  scancore.CheckResult
	err  error
}

func checkEnd(o checkOutcome) report.Event {
	return report.Event{
		Kind: report.EventCheckEnd, CheckID: o.id, CheckName: o.name,
		Skipped: o.res.Skipped, SkipNote: o.res.SkipReason, Incomplete: o.res.Incomplete,
	}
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

var urlInText = regexp.MustCompile(`(?i)(https?://)([^\s"'<>]+)`)

// bareURLs cuts the URLs in a message down to scheme, host and path. The rest
// can hold passwords and tokens, and the message is stored and shown.
func bareURLs(s string) string {
	return urlInText.ReplaceAllStringFunc(s, func(u string) string {
		m := urlInText.FindStringSubmatch(u)
		rest := strings.TrimRight(m[2], ",.;:)")
		end := m[2][len(rest):]
		if i := strings.IndexAny(rest, "?#"); i >= 0 {
			rest = rest[:i]
		}
		host, path, _ := strings.Cut(rest, "/")
		if path != "" || strings.HasSuffix(rest, "/") {
			path = "/" + path
		}
		return m[1] + host[strings.LastIndex(host, "@")+1:] + path + end
	})
}

// homeReachable reports whether the site is up over either scheme. A 404 or
// 403 counts; a 5xx does not, as a site that is down says nothing about
// what it serves when it is up. One working scheme is enough: checks that need
// the other one end as skipped. So do those that need a page when the site
// answers 403 to everything; its certificate and DNS can still be judged.
func homeReachable(r *recon.Result) bool {
	if r == nil {
		return false
	}
	for _, home := range r.HTTP.Home {
		if home.Answered() || home != nil && home.Forbidden {
			return true
		}
	}
	return false
}

// homeError says why a given scheme gave no usable home page, or "" if recon
// recorded nothing (used to build evidence for scan.unreachable).
func homeError(r *recon.Result, scheme string) string {
	if r == nil {
		return ""
	}
	info := r.HTTP.Home[scheme]
	switch {
	case info == nil:
		return ""
	case info.Error == "" && info.Status > 0:
		return fmt.Sprintf("HTTP %d", info.Status)
	}
	return info.Error
}

// homeServerError returns the status of a home page that answered with a
// server error, https first, or 0 if neither scheme answered at all.
func homeServerError(r *recon.Result) int {
	if r == nil {
		return 0
	}
	for _, scheme := range []string{"https", "http"} {
		if info := r.HTTP.Home[scheme]; info != nil && info.Error == "" && info.Status > 0 {
			return info.Status
		}
	}
	return 0
}
