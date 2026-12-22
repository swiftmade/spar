package recon

import (
	"net/http"
	"strings"
)

// WAFBlock captures whether the home response looks like a WAF / firewall /
// challenge page rather than the real site. An empty Vendor means "not
// blocked" — the scan can proceed normally. A non-empty Vendor means the
// scanner should treat the home as unreadable and stop running checks that
// rely on the body, otherwise we'd emit false-OK findings (the catch-all
// CF challenge page has no meta tags, no favicon link, no version headers,
// etc., and every body-scanning check would silently report "all good").
type WAFBlock struct {
	Vendor string `json:"vendor,omitempty"` // "Cloudflare", "Sucuri", "Akamai", "AWS WAF", "Imperva", "DataDome", "F5 BIG-IP", "PerimeterX"
	Kind   string `json:"kind,omitempty"`   // "challenge" | "block" | "rate-limit"
	Reason string `json:"reason,omitempty"` // human-readable signal that fired
	URL    string `json:"url,omitempty"`    // the URL where the block was observed
	Status int    `json:"status,omitempty"` // HTTP status of the block response
}

// detectWAFBlock inspects a single response for signals that we got a WAF
// challenge or block page instead of the real site. We err on the side of
// confident detection — false positives here halt the scan, so a noisy
// matcher is bad. Each branch requires multiple corroborating signals.
func detectWAFBlock(url string, status int, headers http.Header, body []byte) WAFBlock {
	// Cap body for matching — challenge pages are small (<8 KiB usually).
	bodyBytes := body
	if len(bodyBytes) > 16*1024 {
		bodyBytes = bodyBytes[:16*1024]
	}
	bodyStr := string(bodyBytes)
	low := strings.ToLower(bodyStr)

	hget := func(name string) string { return headers.Get(name) }

	// --- Cloudflare ---
	// Explicit challenge marker (newer CF).
	if strings.EqualFold(hget("cf-mitigated"), "challenge") {
		return WAFBlock{Vendor: "Cloudflare", Kind: "challenge", URL: url, Status: status, Reason: "cf-mitigated: challenge header"}
	}
	if strings.Contains(bodyStr, "<title>Just a moment...</title>") ||
		strings.Contains(bodyStr, "challenges.cloudflare.com/turnstile") {
		return WAFBlock{Vendor: "Cloudflare", Kind: "challenge", URL: url, Status: status, Reason: "Cloudflare interactive challenge page"}
	}
	// CF managed-block / firewall-block page.
	if hget("server") == "cloudflare" && status >= 400 &&
		(strings.Contains(bodyStr, "Sorry, you have been blocked") ||
			strings.Contains(bodyStr, "Cloudflare Ray ID") && strings.Contains(low, "blocked")) {
		return WAFBlock{Vendor: "Cloudflare", Kind: "block", URL: url, Status: status, Reason: "Cloudflare firewall block page"}
	}
	// Cloudflare-specific status codes that ONLY come from CF and indicate
	// blocking (520-527 are CF origin errors, 530 = WAF rate limit / 1xxx
	// challenge codes).
	if hget("server") == "cloudflare" && status == 503 &&
		strings.Contains(low, "checking your browser") {
		return WAFBlock{Vendor: "Cloudflare", Kind: "challenge", URL: url, Status: status, Reason: "Cloudflare JS challenge (legacy)"}
	}

	// --- Sucuri ---
	if hget("x-sucuri-id") != "" && status >= 400 {
		return WAFBlock{Vendor: "Sucuri", Kind: "block", URL: url, Status: status, Reason: "x-sucuri-id header on " + statusText(status)}
	}
	if strings.Contains(bodyStr, "Sucuri WebSite Firewall") &&
		strings.Contains(low, "access denied") {
		return WAFBlock{Vendor: "Sucuri", Kind: "block", URL: url, Status: status, Reason: "Sucuri block page"}
	}

	// --- Akamai ---
	if strings.Contains(hget("server"), "AkamaiGHost") && status >= 400 &&
		strings.Contains(bodyStr, "Reference") {
		return WAFBlock{Vendor: "Akamai", Kind: "block", URL: url, Status: status, Reason: "Akamai block page (reference ID)"}
	}
	if strings.Contains(bodyStr, "akamai.com/site") && strings.Contains(low, "access denied") {
		return WAFBlock{Vendor: "Akamai", Kind: "block", URL: url, Status: status, Reason: "Akamai access-denied page"}
	}

	// --- AWS WAF ---
	// AWS WAF blocks return 403 with a distinctive body referencing
	// "Request blocked" + an AWS request ID header.
	if status == 403 && hget("x-amzn-requestid") != "" &&
		(strings.Contains(low, "request blocked") || strings.Contains(bodyStr, "AWS WAF")) {
		return WAFBlock{Vendor: "AWS WAF", Kind: "block", URL: url, Status: status, Reason: "AWS WAF 403 block"}
	}
	// CloudFront-fronted AWS WAF returns a slightly different page.
	if status == 403 && strings.Contains(hget("server"), "CloudFront") &&
		strings.Contains(bodyStr, "Request blocked") {
		return WAFBlock{Vendor: "AWS WAF", Kind: "block", URL: url, Status: status, Reason: "AWS WAF via CloudFront 403"}
	}

	// --- Imperva / Incapsula ---
	if strings.Contains(bodyStr, "_Incapsula_Resource") ||
		strings.Contains(bodyStr, "incap_ses_") ||
		(strings.Contains(low, "incapsula incident") && status >= 400) {
		return WAFBlock{Vendor: "Imperva", Kind: "challenge", URL: url, Status: status, Reason: "Imperva / Incapsula challenge or block"}
	}

	// --- DataDome ---
	if hget("x-datadome") != "" || hget("x-dd-b") != "" ||
		(strings.Contains(bodyStr, "https://js.datadome.co/") && status >= 400) {
		return WAFBlock{Vendor: "DataDome", Kind: "challenge", URL: url, Status: status, Reason: "DataDome challenge"}
	}

	// --- F5 BIG-IP ASM ---
	if strings.Contains(bodyStr, "The requested URL was rejected") &&
		strings.Contains(bodyStr, "Please consult with your administrator") {
		return WAFBlock{Vendor: "F5 BIG-IP", Kind: "block", URL: url, Status: status, Reason: "F5 BIG-IP ASM rejection page"}
	}

	// --- PerimeterX (now HUMAN) ---
	if hget("x-px-block") != "" ||
		(strings.Contains(bodyStr, "PerimeterX") && strings.Contains(low, "blocked")) ||
		strings.Contains(bodyStr, "humansecurity.com") && status >= 400 {
		return WAFBlock{Vendor: "PerimeterX/HUMAN", Kind: "challenge", URL: url, Status: status, Reason: "PerimeterX / HUMAN challenge"}
	}

	// --- Generic 429 — explicit rate-limit ---
	// Always treat as a block since further checks will be denied too.
	if status == 429 {
		return WAFBlock{Vendor: "unknown", Kind: "rate-limit", URL: url, Status: status, Reason: "HTTP 429 Too Many Requests"}
	}

	return WAFBlock{} // not blocked
}

func statusText(s int) string {
	switch s {
	case 403:
		return "403 Forbidden"
	case 429:
		return "429 Too Many Requests"
	case 503:
		return "503 Service Unavailable"
	}
	return ""
}
