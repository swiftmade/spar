package checks

// Shared helpers used by multiple checks. Keeping these in one file makes it
// obvious which utilities are the canonical ones and avoids the previous
// situation where `previewBody` was redefined per package.

// maxBodySnippet is the byte ceiling for any body-shape recognizer that
// inspects HTTP response content. 16 KiB is enough to see file headers,
// magic bytes, JSON preambles, and the first few elements of every HTML /
// XML / config file we look at — well within the response cache size and
// well past the point where a body matcher should be deciding from the
// response shape alone.
const maxBodySnippet = 16 * 1024

// previewBody returns a stripped, single-line preview of the first n bytes
// of `body` suitable for evidence: newlines/tabs collapsed to spaces, other
// control characters dropped, no length-padding. Single source of truth for
// any place we want to surface "a peek at what came back" in a finding.
func previewBody(body []byte, n int) string {
	if len(body) > n {
		body = body[:n]
	}
	out := make([]byte, 0, len(body))
	for _, b := range body {
		switch {
		case b == '\n' || b == '\r' || b == '\t':
			out = append(out, ' ')
		case b < 0x20:
			// Drop non-tab/newline/CR control characters.
		default:
			out = append(out, b)
		}
	}
	return string(out)
}
