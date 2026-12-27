package scancore

import (
	"context"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
)

// PathProbe collapses the "probe one or more paths, body-match the response,
// emit a catalog-driven finding" pattern that ~20 checks were each
// open-coding. The shape is: GET each path under the target's scheme/host,
// reject responses that aren't 2xx or whose content-type lands in
// RejectContentTypes, run Matcher against the body, and emit good/bad. No
// match is only good if every path was answered (see Conclude).
//
// Single-finding mode (CollectAll=false, default): first matching path wins;
// evidence carries Host, Candidates, URL, Path, Status.
//
// Collect-all mode (CollectAll=true): every matching path is captured as a
// ProbeHit in evidence as `Hits`. Used by checks where the catalog template
// renders a {{range .Hits}} block.
//
// Custom evidence is added via Extract — called with the list of hits and
// the evidence map. Use it for version extraction, body previews, computed
// fields, or to transform []ProbeHit into a check-specific shape before it
// reaches the catalog template.
type PathProbe struct {
	CheckID     string
	DisplayName string
	Paths       []string

	Matcher ProbeMatcherFunc

	// Content-type filters. RejectContentTypes drops any response whose
	// Content-Type substring matches one of these (typical use: "html" to
	// reject catch-all 200 pages). RequireContentType, if non-empty, must
	// be a substring of the Content-Type for the response to be considered.
	RejectContentTypes []string
	RequireContentType string

	CollectAll bool

	Extract ProbeExtractFunc

	// Status overrides. Default MissingStatus is StatusGood and default
	// MatchStatus is StatusBad — set these to deviate (e.g. version-
	// disclosure checks fire warn on match).
	MissingStatus finding.State
	MatchStatus   finding.State
}

// ProbeMatcherFunc decides whether a response body — paired with its
// content-type — is a real hit for the probe (not e.g. a generic HTML 404
// that snuck past the status check).
type ProbeMatcherFunc func(body []byte, contentType string) bool

// ProbeExtractFunc decorates the finding's evidence map with check-specific
// fields. Called only when len(hits) > 0; hits is the list of confirmed
// matches (length 1 in single-finding mode).
type ProbeExtractFunc func(hits []ProbeHit, ev finding.Evidence)

// ProbeHit is one matched probe result. Body is an alias of the cached
// response body — callers must not mutate it.
type ProbeHit struct {
	Path        string
	URL         string
	Status      int
	SizeBytes   int
	ContentType string
	Body        []byte
}

// ID returns the catalog / check ID.
func (p PathProbe) ID() string { return p.CheckID }

// Name returns a display label for the check; falls back to ID when unset.
func (p PathProbe) Name() string {
	if p.DisplayName != "" {
		return p.DisplayName
	}
	return p.CheckID
}

// Run implements Check.Run.
func (p PathProbe) Run(ctx context.Context, sc *ScanContext) (CheckResult, error) {
	var hits []ProbeHit
	var unanswered []string
	for _, path := range p.Paths {
		url := sc.TargetURL() + path
		resp, err := sc.HTTP.Get(ctx, url)
		if err != nil || !resp.Answered() {
			unanswered = append(unanswered, path)
			continue
		}
		if resp.Status < 200 || resp.Status >= 300 {
			continue
		}
		ct := ""
		if resp.Header != nil {
			ct = strings.ToLower(resp.Header.Get("Content-Type"))
		}
		if p.contentTypeRejected(ct) {
			continue
		}
		if p.RequireContentType != "" && !strings.Contains(ct, p.RequireContentType) {
			continue
		}
		if p.Matcher != nil && !p.Matcher(resp.Body, ct) {
			continue
		}
		hits = append(hits, ProbeHit{
			Path:        path,
			URL:         url,
			Status:      resp.Status,
			SizeBytes:   len(resp.Body),
			ContentType: ct,
			Body:        resp.Body,
		})
		if !p.CollectAll {
			break
		}
	}

	status := p.MissingStatus
	if status == "" {
		status = finding.StateGood
	}
	ev := finding.Evidence{
		"Host":       sc.TargetHost,
		"Candidates": len(p.Paths),
	}
	if len(hits) > 0 {
		matchStatus := p.MatchStatus
		if matchStatus == "" {
			matchStatus = finding.StateBad
		}
		status = matchStatus
		ev["URL"] = hits[0].URL
		ev["Path"] = hits[0].Path
		ev["Status"] = hits[0].Status
		if p.CollectAll {
			ev["Hits"] = hits
		}
		if p.Extract != nil {
			p.Extract(hits, ev)
		}
	}

	f, err := sc.Catalog.Render(p.CheckID, status, ev)
	if err != nil {
		return CheckResult{}, err
	}
	f.CheckID = p.CheckID
	return Conclude(f, unanswered), nil
}

func (p PathProbe) contentTypeRejected(ct string) bool {
	for _, bad := range p.RejectContentTypes {
		if strings.Contains(ct, bad) {
			return true
		}
	}
	return false
}
