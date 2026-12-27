package checks

// Shared helpers used by multiple checks. Keeping these in one file makes it
// obvious which utilities are the canonical ones. For a peek at a response in
// evidence, use internal/mask: findings are stored and shared, so nothing from
// a response goes into one unmasked.

// maxBodySnippet is the byte ceiling for any body-shape recognizer that
// inspects HTTP response content. 16 KiB is enough to see file headers,
// magic bytes, JSON preambles, and the first few elements of every HTML /
// XML / config file we look at — well within the response cache size and
// well past the point where a body matcher should be deciding from the
// response shape alone.
const maxBodySnippet = 16 * 1024
