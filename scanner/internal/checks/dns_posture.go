package checks

import (
	"context"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/dnsx"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// mailIsEnabled returns true when the domain has at least one usable MX
// record. Per RFC 7505, a null MX (priority 0, target ".") means the domain
// explicitly declares it does not send or receive mail — we treat that the
// same as "no MX" for SPF/DMARC severity purposes.
func mailIsEnabled(mx []dnsx.MX) bool {
	if len(mx) == 0 {
		return false
	}
	for _, m := range mx {
		host := strings.TrimSpace(strings.TrimSuffix(m.Host, "."))
		if host == "" && m.Priority == 0 {
			// Null MX (RFC 7505).
			continue
		}
		return true
	}
	return false
}

// spfCheck inspects the target's TXT records for an SPF policy. A modern
// SPF setup is `v=spf1 ... -all` or `... ~all`. Missing SPF or `+all` (allow
// anything) means anyone can spoof email from your domain.
type spfCheck struct{}

func (spfCheck) ID() string   { return "dns.spf" }
func (spfCheck) Name() string { return "SPF email-spoofing policy" }

func (c spfCheck) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no recon data"}, nil
	}
	for _, record := range []string{"TXT", "MX"} {
		if msg := sc.Recon.DNS.Errors[record]; msg != "" {
			return scancore.CouldNotLook("spf lookup: " + msg), nil
		}
	}

	var spf string
	for _, txt := range sc.Recon.DNS.TXT {
		if strings.HasPrefix(txt, "v=spf1") {
			spf = txt
			break
		}
	}

	mailOn := mailIsEnabled(sc.Recon.DNS.MX)
	status := finding.StateBad
	ev := finding.Evidence{
		"Host":        hostOnly(sc.TargetHost),
		"MailEnabled": mailOn,
	}

	switch {
	case spf == "":
		// Missing SPF. Bad when the domain actively does mail; info when it
		// doesn't (the domain still ought to publish `v=spf1 -all` to prevent
		// spoofing-as-this-domain, but it's not urgent).
		if !mailOn {
			status = finding.StateInfo
			ev["Reason"] = "no MX records — domain doesn't appear to handle mail"
		}
	case strings.Contains(spf, "+all"):
		// `+all` is "wildcard allow" — anyone can spoof. Always bad, even
		// without MX (an attacker can still send mail claiming to be from
		// this domain).
		status = finding.StateBad
		ev["Record"] = spf
		ev["Reason"] = "+all (wildcard allow)"
	case strings.HasSuffix(strings.TrimSpace(spf), "?all"):
		// Neutral policy. Warn when mail is configured; info otherwise.
		if mailOn {
			status = finding.StateWarn
		} else {
			status = finding.StateInfo
		}
		ev["Record"] = spf
		ev["Reason"] = "?all (neutral)"
	default:
		status = finding.StateGood
		ev["Record"] = spf
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

// dmarcCheck looks up _dmarc.<host> TXT and reports policy.
//   - good:  policy=reject  (or quarantine)
//   - warn:  policy=none    (monitoring-only)
//   - bad:   no record found
type dmarcCheck struct{}

func (dmarcCheck) ID() string   { return "dns.dmarc" }
func (dmarcCheck) Name() string { return "DMARC email-spoofing policy" }

func (c dmarcCheck) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	host := hostOnly(sc.TargetHost)
	if sc.DNS == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no DNS resolver"}, nil
	}
	records, err := sc.DNS.TXT(ctx, "_dmarc."+host)
	if err != nil {
		// Treat resolver error as a skip — we don't know if DMARC exists.
		return scancore.CouldNotLook("dmarc lookup: " + err.Error()), nil
	}
	// Nor whether the domain does mail, which decides if a missing policy is a problem.
	if msg := sc.Recon.DNS.Errors["MX"]; msg != "" {
		return scancore.CouldNotLook("mx lookup: " + msg), nil
	}

	var record string
	for _, r := range records {
		if strings.HasPrefix(strings.ToLower(r), "v=dmarc1") {
			record = r
			break
		}
	}

	mailOn := mailIsEnabled(sc.Recon.DNS.MX)
	status := finding.StateBad
	ev := finding.Evidence{
		"Host":        host,
		"MailEnabled": mailOn,
	}
	if record == "" {
		// No DMARC record. Bad when mail is on; info otherwise — a domain
		// that doesn't do mail benefits from DMARC mostly via parent-domain
		// inheritance, which is a separate (and harder to verify) check.
		if !mailOn {
			status = finding.StateInfo
			ev["Reason"] = "no MX records — domain doesn't appear to handle mail"
		}
		f, err := sc.Catalog.Render(c.ID(), status, ev)
		if err != nil {
			return scancore.CheckResult{}, err
		}
		f.CheckID = c.ID()
		return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
	}

	ev["Record"] = record
	policy := extractDMARCTag(record, "p")
	ev["Policy"] = policy
	switch strings.ToLower(policy) {
	case "reject", "quarantine":
		status = finding.StateGood
	case "none":
		// Monitoring-only — warn when mail is on; info otherwise.
		if mailOn {
			status = finding.StateWarn
		} else {
			status = finding.StateInfo
		}
	default:
		if mailOn {
			status = finding.StateWarn
		} else {
			status = finding.StateInfo
		}
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

// caaCheck inspects the target's CAA records. Without CAA, any public CA
// can issue a cert for the domain; with CAA, only the CAs you've authorized
// can. Missing CAA is a warn (best practice but not catastrophic); having
// CAA is good. We don't try to parse exotic flags — just presence.
type caaCheck struct{}

func (caaCheck) ID() string   { return "dns.caa" }
func (caaCheck) Name() string { return "DNS CAA (Certificate Authority Authorization)" }

func (c caaCheck) Run(_ context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no recon data"}, nil
	}
	if msg, ok := sc.Recon.DNS.Errors["CAA"]; ok && msg != "" {
		return scancore.CouldNotLook("caa lookup: " + msg), nil
	}
	host := hostOnly(sc.TargetHost)
	caas := sc.Recon.DNS.CAA

	ev := finding.Evidence{"Host": host, "Count": len(caas)}

	if len(caas) == 0 {
		// Missing CAA. Warn — it's best practice but not universal.
		f, err := sc.Catalog.Render(c.ID(), finding.StateWarn, ev)
		if err != nil {
			return scancore.CheckResult{}, err
		}
		f.CheckID = c.ID()
		return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
	}

	type caaSummary struct {
		Tag   string
		Value string
	}
	records := make([]caaSummary, 0, len(caas))
	for _, r := range caas {
		records = append(records, caaSummary{Tag: r.Tag, Value: r.Value})
	}
	ev["Records"] = records

	f, err := sc.Catalog.Render(c.ID(), finding.StateGood, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

// dnssecCheck reports whether the target's DNS zone is DNSSEC-signed and
// validated by our resolver. Three states:
//   - good: AD bit set on the resolver response → answers are authenticated.
//   - bad:  half-configured chain (DNSKEY without DS, or DS without DNSKEY).
//          This is a real misconfiguration — the zone owner thinks they
//          have DNSSEC but it doesn't validate end-to-end.
//   - warn: no DNSSEC records at all. Common; not catastrophic on its own,
//          but worth surfacing so the user can decide.
type dnssecCheck struct{}

func (dnssecCheck) ID() string   { return "dns.dnssec" }
func (dnssecCheck) Name() string { return "DNSSEC validation status" }

func (c dnssecCheck) Run(_ context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no recon data"}, nil
	}
	if msg, ok := sc.Recon.DNS.Errors["DNSSEC"]; ok && msg != "" {
		return scancore.CouldNotLook("dnssec lookup: " + msg), nil
	}

	st := sc.Recon.DNS.DNSSEC
	host := hostOnly(sc.TargetHost)
	ev := finding.Evidence{
		"Host":          host,
		"Authenticated": st.Authenticated,
		"HasDNSKEY":     st.HasDNSKEY,
		"HasDS":         st.HasDS,
		"Notes":         st.Notes,
	}

	var status finding.State
	switch {
	case st.Authenticated:
		status = finding.StateGood
	case st.HasDNSKEY && !st.HasDS:
		// Zone publishes DNSKEY but parent has no DS — chain is broken.
		status = finding.StateBad
		ev["Reason"] = "DNSKEY present, DS missing — chain broken"
	case st.HasDS && !st.HasDNSKEY:
		// Parent has DS but zone publishes no DNSKEY — also broken, the
		// other direction.
		status = finding.StateBad
		ev["Reason"] = "DS present, DNSKEY missing — chain broken"
	default:
		// No DNSSEC records at all. Common; flag as warn so the user sees it.
		status = finding.StateWarn
		ev["Reason"] = "no DNSSEC records found"
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

func extractDMARCTag(record, tag string) string {
	prefix := tag + "="
	for _, part := range strings.Split(record, ";") {
		p := strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(p), prefix) {
			return strings.TrimSpace(p[len(prefix):])
		}
	}
	return ""
}

func hostOnly(h string) string {
	if i := strings.LastIndex(h, ":"); i >= 0 {
		return h[:i]
	}
	return h
}
