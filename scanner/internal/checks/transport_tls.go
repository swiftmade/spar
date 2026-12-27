package checks

import (
	"context"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/httpclient"
	"github.com/swiftmade/spar/scanner/internal/recon"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// tlsWeakVersions fires when TLS 1.0 or TLS 1.1 is reachable on the target.
// Both are deprecated by every major browser and most compliance frameworks.
// Skips cleanly when TLS wasn't attempted (target uses http://).
type tlsWeakVersions struct{}

func (tlsWeakVersions) ID() string   { return "transport.tls-weak-versions" }
func (tlsWeakVersions) Name() string { return "Old TLS versions" }

func (c tlsWeakVersions) Run(_ context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil || !sc.Recon.TLS.Attempted {
		return scancore.CheckResult{Skipped: true, SkipReason: "TLS not probed (HTTP target)"}, nil
	}
	if !sc.Recon.TLS.Reachable {
		return noHTTPS(sc.Recon), nil
	}

	status := finding.StateGood
	ev := finding.Evidence{
		"Host":     sc.TargetHost,
		"Versions": strings.Join(sc.Recon.TLS.SupportedVersions, ", "),
	}
	if len(sc.Recon.TLS.WeakVersions) > 0 {
		status = finding.StateBad
		ev["WeakVersions"] = strings.Join(sc.Recon.TLS.WeakVersions, ", ")
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	var untested []string
	for _, v := range sc.Recon.TLS.UntestedVersions {
		if v == "TLS 1.0" || v == "TLS 1.1" {
			untested = append(untested, v)
		}
	}
	return scancore.Conclude(f, untested), nil
}

// httpsAvailable fires bad when the target answers on http:// but not on
// https://. Modern web has no excuse for HTTP-only: Let's Encrypt is free,
// most CDNs include termination, and every major browser shoves users
// towards HTTPS. Skips cleanly if neither scheme responds (network issue).
type httpsAvailable struct{}

func (httpsAvailable) ID() string   { return "transport.https" }
func (httpsAvailable) Name() string { return "HTTPS" }

func (c httpsAvailable) Run(_ context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no recon data"}, nil
	}
	httpsResp := sc.Recon.HTTP.Home["https"]
	httpResp := sc.Recon.HTTP.Home["http"]

	httpsResponded := httpsResp != nil && httpsResp.Status > 0 && httpsResp.Error == ""
	httpResponded := httpResp != nil && httpResp.Status > 0 && httpResp.Error == ""

	// "HTTPS works" means the request finishes on https://, not redirected
	// down to http://. A site that returns 301 https://→http:// is
	// downgrade-attacking its own users — *worse* than no HTTPS, because
	// users think they're protected.
	httpsEndedOnHTTPS := httpsResponded &&
		(httpsResp.FinalURL == "" || strings.HasPrefix(strings.ToLower(httpsResp.FinalURL), "https://"))

	ev := finding.Evidence{"Host": sc.TargetHost}

	if httpsEndedOnHTTPS {
		if !httpclient.AnsweredStatus(httpsResp.Status) { // a 403 to everything is still https
			return scancore.Incomplete(nil, []string{httpsResp.URL}), nil
		}
		ev["HTTPSStatus"] = httpsResp.Status
		f, err := sc.Catalog.Render(c.ID(), finding.StateGood, ev)
		if err != nil {
			return scancore.CheckResult{}, err
		}
		f.CheckID = c.ID()
		return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
	}

	if !httpsResponded && (httpsResp == nil || httpsResp.Failure == "") {
		return scancore.Incomplete(nil, []string{"https://" + sc.TargetHost + "/"}), nil
	}
	if !httpResponded && !httpsResponded {
		// Neither responds — not actionable from outside.
		return scancore.CheckResult{Skipped: true, SkipReason: "neither HTTP nor HTTPS responded"}, nil
	}

	// HTTPS missing OR downgrading → bad.
	failureMode := "no-https"
	if httpsResponded && !httpsEndedOnHTTPS {
		failureMode = "downgrade-to-http"
		ev["HTTPSFinalURL"] = httpsResp.FinalURL
		ev["HTTPSStatus"] = httpsResp.Status
	}
	if httpsResp != nil && httpsResp.Error != "" {
		ev["HTTPSError"] = httpsResp.Error
	}
	if httpResp != nil {
		ev["HTTPStatus"] = httpResp.Status
	}
	ev["FailureMode"] = failureMode
	f, err := sc.Catalog.Render(c.ID(), finding.StateBad, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

// tlsCertTrust fires bad when the served certificate doesn't validate
// against the system root pool — that covers self-signed certs, untrusted
// CA chains, hostname mismatches, and any other reason x509.Verify would
// fail. We classify the failure into a sub-issue ("hostname-mismatch",
// "self-signed", "unknown-authority", "other") so the catalog renders the
// right fix prompt.
type tlsCertTrust struct{}

func (tlsCertTrust) ID() string   { return "transport.cert-trust" }
func (tlsCertTrust) Name() string { return "TLS certificate trust" }

func (c tlsCertTrust) Run(_ context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil || !sc.Recon.TLS.Attempted {
		return scancore.CheckResult{Skipped: true, SkipReason: "TLS not probed (HTTP target)"}, nil
	}
	if !sc.Recon.TLS.Reachable || sc.Recon.TLS.Cert == nil {
		return noHTTPS(sc.Recon), nil
	}
	cert := sc.Recon.TLS.Cert

	ev := finding.Evidence{
		"Host":        sc.TargetHost,
		"Subject":     cert.Subject,
		"Issuer":      cert.Issuer,
		"DNSNames":    strings.Join(cert.DNSNames, ", "),
		"HostMatches": cert.HostMatches,
	}

	if cert.Trusted {
		f, err := sc.Catalog.Render(c.ID(), finding.StateGood, ev)
		if err != nil {
			return scancore.CheckResult{}, err
		}
		f.CheckID = c.ID()
		return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
	}

	// Classify the failure. The error strings from crypto/x509 are stable
	// enough to substring-match reliably; we double-check with structural
	// signals (HostMatches, Chain[*].SelfSigned) where we can.
	errMsg := strings.ToLower(cert.TrustError)
	issue := "other"
	switch {
	case !cert.HostMatches,
		strings.Contains(errMsg, "doesn't contain any ip sans"),
		strings.Contains(errMsg, "not valid for any names"),
		strings.Contains(errMsg, "certificate is valid for"),
		strings.Contains(errMsg, "hostname"):
		issue = "hostname-mismatch"
	case strings.Contains(errMsg, "signed by unknown authority"),
		strings.Contains(errMsg, "self-signed certificate"),
		strings.Contains(errMsg, "self signed certificate"):
		// crypto/x509 reports "self-signed certificate" for a single-cert
		// chain where leaf == root. For server-presented chains where the
		// root isn't in the system pool, it reports "unknown authority".
		// Both look the same to a browser: untrusted. Disambiguate via the
		// chain.
		if isSelfSignedChain(cert) {
			issue = "self-signed"
		} else {
			issue = "unknown-authority"
		}
	case strings.Contains(errMsg, "expired"), strings.Contains(errMsg, "not yet valid"):
		// Already handled by transport.cert-expiry; treat as the same issue
		// in evidence but route to a generic "other" so we don't double-fire.
		issue = "other"
	}
	ev["Issue"] = issue
	ev["TrustError"] = cert.TrustError

	f, err := sc.Catalog.Render(c.ID(), finding.StateBad, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

func isSelfSignedChain(cert *recon.CertInfo) bool {
	if cert.Subject == cert.Issuer {
		return true
	}
	if len(cert.Chain) == 1 && cert.Chain[0].SelfSigned {
		return true
	}
	return false
}

// tlsCertRevoked fires bad when an OCSP query against the cert's issuer
// returned a "revoked" status. We only emit a finding when the verdict is
// definitive — unknown / probe failure / no OCSP server in the cert all
// stay silent per the no-noise policy (the inside-out scanner can answer
// authoritatively).
type tlsCertRevoked struct{}

func (tlsCertRevoked) ID() string   { return "transport.cert-revoked" }
func (tlsCertRevoked) Name() string { return "TLS certificate revocation status" }

func (c tlsCertRevoked) Run(_ context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil || !sc.Recon.TLS.Attempted {
		return scancore.CheckResult{Skipped: true, SkipReason: "TLS not probed (HTTP target)"}, nil
	}
	if !sc.Recon.TLS.Reachable || sc.Recon.TLS.Cert == nil {
		return noHTTPS(sc.Recon), nil
	}
	cert := sc.Recon.TLS.Cert

	ev := finding.Evidence{
		"Host":             sc.TargetHost,
		"Subject":          cert.Subject,
		"Issuer":           cert.Issuer,
		"RevocationStatus": cert.RevocationStatus,
	}

	switch cert.RevocationStatus {
	case "revoked":
		ev["RevokedAt"] = cert.RevokedAt.Format("2006-01-02")
		ev["RevocationReason"] = cert.RevocationReason
		f, err := sc.Catalog.Render(c.ID(), finding.StateBad, ev)
		if err != nil {
			return scancore.CheckResult{}, err
		}
		f.CheckID = c.ID()
		return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
	case "good":
		f, err := sc.Catalog.Render(c.ID(), finding.StateGood, ev)
		if err != nil {
			return scancore.CheckResult{}, err
		}
		f.CheckID = c.ID()
		return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
	case "unknown":
		return scancore.CouldNotLook("the certificate authority does not know this certificate"), nil
	default:
		if cert.RevocationError != "" {
			return scancore.CouldNotLook("OCSP error: " + cert.RevocationError), nil
		}
		return scancore.CheckResult{Skipped: true, SkipReason: "the certificate names no OCSP responder"}, nil
	}
}

// tlsCertExpiry fires bad when the certificate expires in <14 days, warn
// when it expires in <30 days, good otherwise. We use the days-to-expiry
// the recon layer already computed.
type tlsCertExpiry struct{}

func (tlsCertExpiry) ID() string   { return "transport.cert-expiry" }
func (tlsCertExpiry) Name() string { return "TLS certificate expiry" }

func (c tlsCertExpiry) Run(_ context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil || !sc.Recon.TLS.Attempted {
		return scancore.CheckResult{Skipped: true, SkipReason: "TLS not probed (HTTP target)"}, nil
	}
	if !sc.Recon.TLS.Reachable || sc.Recon.TLS.Cert == nil {
		return noHTTPS(sc.Recon), nil
	}
	days := sc.Recon.TLS.Cert.DaysToExpiry

	status := finding.StateGood
	switch {
	case days < 14:
		status = finding.StateBad
	case days < 30:
		status = finding.StateWarn
	}

	ev := finding.Evidence{
		"Host":         sc.TargetHost,
		"DaysToExpiry": days,
		"NotAfter":     sc.Recon.TLS.Cert.NotAfter.Format("2006-01-02"),
		"Subject":      sc.Recon.TLS.Cert.Subject,
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}
