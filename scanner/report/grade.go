package report

// ComputeGrade reduces a per-severity finding count map into a single
// letter grade. Worst-finding rule:
//
//   - "F"  — any critical-severity fail
//   - "C"  — any high-severity fail (no critical)
//   - "B"  — any medium-severity fail (no high/critical)
//   - "A"  — any low-severity fail (no medium/high/critical)
//   - "A+" — zero fail-severity findings
//   - "—"  — site couldn't be assessed (no checks ran, or the scanner was
//     blocked / unreachable / timed out before it could probe the site)
//
// `info` severity doesn't degrade the grade — those are positive findings
// or contextual notes. We deliberately skip "D" / "E" / count modifiers
// to keep the grade easy for users to reason about ("what would move me
// from B to A?" has an unambiguous answer).
//
// siteAssessed must be false when the scan couldn't actually probe the
// site (WAF blocked us, both schemes returned errors, the target was
// unreachable). Without that flag a half-completed scan that only
// gathered DNS data would be graded based on DNS-only findings — a
// misleading "A" when the rest of the surface was never checked.
func ComputeGrade(bySeverity map[string]int, anyChecksRan bool, siteAssessed bool) string {
	if !anyChecksRan || !siteAssessed {
		return "—"
	}
	if bySeverity["critical"] > 0 {
		return "F"
	}
	if bySeverity["high"] > 0 {
		return "C"
	}
	if bySeverity["medium"] > 0 {
		return "B"
	}
	if bySeverity["low"] > 0 {
		return "A"
	}
	return "A+"
}
