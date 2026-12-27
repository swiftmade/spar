package checks

import (
	"context"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/mask"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// cookieSecurity inspects every Set-Cookie header on the HTTPS home page
// and reports cookies missing Secure / HttpOnly / SameSite attributes when
// the cookie's content suggests it carries session state.
//
// We aggregate into one finding per scan because the action is the same for
// every offending cookie (fix the server-side cookie config). Cookies that
// don't look session-relevant get a softer treatment.
type cookieSecurity struct{}

func (cookieSecurity) ID() string   { return "transport.cookie-security" }
func (cookieSecurity) Name() string { return "Cookie security flags" }

// looksLikeSessionCookie is a name-based heuristic for cookies that almost
// always carry authentication state. False positives are cheap (we'd suggest
// adding Secure/HttpOnly to a cookie that's already fine); false negatives
// are the real cost.
func looksLikeSessionCookie(name string) bool {
	low := strings.ToLower(name)
	for _, needle := range []string{
		"session", "sess", "auth", "token", "jwt", "remember",
		"phpsessid", "jsessionid", "asp.net_sessionid", "connect.sid",
		"_csrf", "csrftoken", "xsrf",
		"wp_session", "wordpress_logged_in",
		"laravel_session", "next-auth.session-token",
		"__secure-", "__host-",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func (c cookieSecurity) Run(_ context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	if sc.Recon == nil {
		return scancore.CheckResult{Skipped: true, SkipReason: "no recon data"}, nil
	}
	httpsResp := sc.Recon.HTTP.Home["https"]
	if httpsResp == nil || len(httpsResp.SetCookies) == 0 {
		return scancore.CheckResult{Skipped: true, SkipReason: "no cookies set on the https home"}, nil
	}

	type cookieIssue struct {
		Name           string
		Session        bool
		MissingSecure  bool
		MissingHTTPOnly bool
		SameSite       string // empty if missing
		Raw            string // truncated Set-Cookie line for evidence, its value masked
	}
	var problems []cookieIssue
	totalSession := 0
	totalCookies := 0

	for _, raw := range httpsResp.SetCookies {
		totalCookies++
		name, attrs := parseSetCookie(raw)
		if name == "" {
			continue
		}
		isSession := looksLikeSessionCookie(name)
		if isSession {
			totalSession++
		}

		hasSecure := false
		hasHTTPOnly := false
		sameSite := ""
		for _, a := range attrs {
			lowerA := strings.ToLower(strings.TrimSpace(a))
			switch {
			case lowerA == "secure":
				hasSecure = true
			case lowerA == "httponly":
				hasHTTPOnly = true
			case strings.HasPrefix(lowerA, "samesite="):
				sameSite = strings.TrimPrefix(lowerA, "samesite=")
			}
		}

		// Surface only when there's at least one issue. Non-session cookies
		// missing HttpOnly aren't surfaced (it's normal for client-readable
		// tracking cookies). Non-session missing Secure on HTTPS sites IS
		// surfaced regardless — those leak over plaintext if the user ever
		// hits an http:// page under the domain.
		missingSecure := !hasSecure
		missingHTTPOnly := !hasHTTPOnly && isSession
		missingSameSite := sameSite == "" && isSession
		if !missingSecure && !missingHTTPOnly && !missingSameSite {
			continue
		}

		problems = append(problems, cookieIssue{
			Name:            name,
			Session:         isSession,
			MissingSecure:   missingSecure,
			MissingHTTPOnly: missingHTTPOnly,
			SameSite:        sameSite,
			Raw:             truncate(mask.Cookie(raw), 200),
		})
	}

	status := finding.StateGood
	ev := finding.Evidence{
		"Host":         sc.TargetHost,
		"CookieCount":  totalCookies,
		"SessionCount": totalSession,
	}
	if len(problems) > 0 {
		ev["IssueCount"] = len(problems)
		ev["Issues"] = problems
		// Any session cookie missing Secure or HttpOnly → bad; otherwise warn.
		anyBad := false
		for _, p := range problems {
			if p.Session && (p.MissingSecure || p.MissingHTTPOnly) {
				anyBad = true
				break
			}
		}
		if anyBad {
			status = finding.StateBad
		} else {
			status = finding.StateWarn
		}
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.CheckResult{Findings: []finding.Finding{f}}, nil
}

// parseSetCookie splits a Set-Cookie value into the name and the rest of the
// attribute list. We don't validate semantics — checks downstream do that.
func parseSetCookie(line string) (name string, attrs []string) {
	parts := strings.Split(line, ";")
	if len(parts) == 0 {
		return "", nil
	}
	nv := strings.SplitN(parts[0], "=", 2)
	if len(nv) < 2 {
		return "", nil
	}
	name = strings.TrimSpace(nv[0])
	for _, p := range parts[1:] {
		attrs = append(attrs, strings.TrimSpace(p))
	}
	return name, attrs
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
