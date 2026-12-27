// Package mask takes the secrets out of what a site returned before any of it
// goes into a finding. Findings are stored, shown, and pasted into AI agents.
//
// Names are enough to know what to rotate. When in doubt, it masks. What it
// hides is gone; to tell one leaked key from another, see redact in checks.
package mask

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/swiftmade/spar/scanner/internal/leakpatterns"
)

// Masked stands for a value that was left out.
const Masked = "•••"

// maxInput is far more than any preview shows. Masking comes before cutting:
// half a secret, or one whose opening quote was cut off, is not recognizable.
const maxInput = 64 * 1024

// Env returns the first n characters of a .env file on one line, with
// everything but the names masked.
func Env(body []byte, n int) string { return preview(body, n, env) }

// GitConfig is Env for .git/config. It keeps the settings known to be harmless.
func GitConfig(body []byte, n int) string { return preview(body, n, gitConfig) }

func preview(body []byte, n int, f func(string) string) string {
	if len(body) > maxInput {
		body = body[:maxInput]
	}
	s := string(body)
	if strings.ContainsRune(s, 0) {
		return cut("(binary data)", n)
	}
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 0x20:
			return -1
		}
		return r
	}, f(strings.ToValidUTF8(s, string(utf8.RuneError))))
	return cut(s, n)
}

func cut(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

// secretName is what counts as the name of a secret, for the whole scanner. It
// goes by whole parts of a name: api_key and apiKey, not keyword or author.
// The server has the same words in apps/server/src/pentest/nuclei-output.ts
// (SECRET_PART), where a test compares the two.
const secretName = `\b(?:[\w.$-]*(?:password|passwd|passphrase|pwd|secret|token|credential|cookie|session|sessid|sessionid|signature|authorization|extraheader|(?:api|access|auth|app|client|private|secret|master|encryption|signing|license)key|(?:db|user|smtp|mail|ftp|admin)pass)` +
	`|(?:[\w.$-]*[_.$-])?(?:pass|key|auth|salt|dsn|sid|sig|jwt)` +
	`|[\w.$-]*[a-z0-9](?-i:Pass|Key|Auth|Salt|Dsn|Sid|Sig|Jwt))` +
	`s?\d*(?:[_.$-][\w.$-]*|(?-i:[A-Z][a-z])[\w.$-]*)?`

var (
	rePEM = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----(?s:.*?)(?:-----END [A-Z0-9 ]*-----|\z)`)
	// Up to the last @, for passwords that hold one.
	reURLUser = regexp.MustCompile("(\\w[\\w+.-]*://)([^\\s\"'`<>]*)@")
	reAuth    = regexp.MustCompile(`(?i)\b(?:bearer|basic)[ \t]+[\w+/.=~-]{8,}`)
	// A telling name, and its value: a quoted one, else the rest of the line.
	reNamed = regexp.MustCompile(`(?i)(` + secretName +
		"[\"'`\\])]*[ \\t]*(?:=>|[=:>]|\\b(?:is|was)\\b)[ \\t]*)" +
		`(` + Masked + `|"(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?|[^\s{\[][^\r\n]*)`)
	reWord = regexp.MustCompile(`[A-Za-z0-9_+-]{20,}`)
	reHex  = regexp.MustCompile(`^[a-fA-F0-9]{32,}$`)
)

// Text masks what is recognizable as a secret anywhere: private keys, known
// kinds of tokens, credentials in URLs, and values with a telling name.
func Text(s string) string {
	s = rePEM.ReplaceAllString(s, Masked)
	s = reURLUser.ReplaceAllStringFunc(s, func(m string) string {
		p := reURLUser.FindStringSubmatch(m)
		if p[2] == "git" {
			return m
		}
		return p[1] + Masked + "@"
	})
	s = reAuth.ReplaceAllString(s, Masked)
	for _, p := range leakpatterns.All {
		s = p.Regexp.ReplaceAllString(s, Masked)
	}
	s = reNamed.ReplaceAllStringFunc(s, func(m string) string {
		p := reNamed.FindStringSubmatch(m)
		if q := p[2][:1]; q == `"` || q == `'` {
			return p[1] + q + Masked + q
		}
		return p[1] + Masked
	})
	return reWord.ReplaceAllStringFunc(s, func(w string) string {
		if random(w) {
			return Masked
		}
		return w
	})
}

// random says whether a word looks generated rather than written.
func random(w string) bool {
	if reHex.MatchString(w) {
		return true
	}
	return len(w) >= 20 && strings.ContainsAny(w, "0123456789") &&
		strings.ToLower(w) != w && strings.ToUpper(w) != w
}

// Cookie masks the value in a Set-Cookie header.
func Cookie(header string) string {
	pair, attrs, more := strings.Cut(header, ";")
	name, value, ok := strings.Cut(pair, "=")
	switch {
	case !ok:
		pair = Masked
	case value != "":
		pair = name + "=" + Masked
	}
	if more {
		return pair + ";" + attrs
	}
	return pair
}

var (
	reCodeWord = regexp.MustCompile("[^\\s\"'`=:,;(){}\\[\\]<>]+")
	reName     = regexp.MustCompile(`^[A-Za-z_$][\w$-]{0,39}$`)
	reAssigns  = regexp.MustCompile("^[\"'`]?[ \\t]*[=:]")
	// The = at the end of base64, not one that assigns.
	rePadding = regexp.MustCompile("^=+[\"'`][,;)}\\]]")
)

// Nearby masks code from around a secret, which may start or end in the middle
// of another one. Only names that something is assigned to are kept.
func Nearby(code string) string {
	var out strings.Builder
	end := 0
	for _, at := range reCodeWord.FindAllStringIndex(code, -1) {
		word, after := code[at[0]:at[1]], code[at[1]:]
		if !reName.MatchString(word) || random(word) || !reAssigns.MatchString(after) || rePadding.MatchString(after) {
			word = Masked
		}
		out.WriteString(code[end:at[0]] + word)
		end = at[1]
	}
	return out.String() + code[end:]
}

// eachLine replaces every line, and keeps the line breaks.
func eachLine(s string, f func(string) string) string {
	var out strings.Builder
	for {
		i := strings.IndexAny(s, "\r\n")
		if i < 0 {
			return out.String() + f(s)
		}
		out.WriteString(f(s[:i]) + s[i:i+1])
		s = s[i+1:]
	}
}

var reEnvLine = regexp.MustCompile(`^(\s*(?:#\s*)*(?:export\s+)?)([A-Za-z_][\w.-]*)(\s*[=:]\s*)(.*)$`)

func env(s string) string {
	// Set while in a value of several lines: whether it ends on this one.
	var ends func(line string) bool
	return eachLine(s, func(line string) string {
		if ends != nil {
			if ends(line) {
				ends = nil
			}
			if line == "" {
				return ""
			}
			return Masked
		}
		if strings.TrimSpace(line) == "" {
			return line
		}
		p := reEnvLine.FindStringSubmatch(line)
		if p == nil || random(p[2]) {
			return Masked
		}
		value := p[4]
		if value == "" {
			return line
		}
		if q := value[0]; strings.IndexByte("\"'`", q) >= 0 {
			if closing(value[1:], q) < 0 {
				ends = func(l string) bool { return closing(l, q) >= 0 }
			}
		} else if strings.Contains(value, "-----BEGIN") && !strings.Contains(value, "-----END") {
			ends = func(l string) bool { return strings.Contains(l, "-----END") }
		}
		return p[1] + p[2] + p[3] + Masked
	})
}

// closing is where the quote q ends s, or -1.
func closing(s string, q byte) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case q:
			return i
		}
	}
	return -1
}

var (
	reGitSection = regexp.MustCompile(`^\s*\[[^\]]*\]\s*$`)
	reGitSetting = regexp.MustCompile(`^(\s*([A-Za-z][\w-]*)\s*=\s*)(.*)$`)
	gitHarmless  = map[string]bool{
		"repositoryformatversion": true, "filemode": true, "bare": true, "logallrefupdates": true,
		"ignorecase": true, "precomposeunicode": true, "symlinks": true, "autocrlf": true,
		"url": true, "pushurl": true, "insteadof": true, "pushinsteadof": true, "fetch": true, "push": true,
		"remote": true, "merge": true, "rebase": true, "active": true, "name": true, "email": true,
	}
)

func gitConfig(s string) string {
	return eachLine(s, func(line string) string {
		if strings.TrimSpace(line) == "" {
			return line
		}
		if reGitSection.MatchString(line) {
			return Text(line)
		}
		p := reGitSetting.FindStringSubmatch(line)
		switch {
		case p == nil:
			return Masked
		case gitHarmless[strings.ToLower(p[2])]:
			return p[1] + Text(p[3])
		}
		return p[1] + Masked
	})
}

const maxSettings = 10

var (
	reSetting = regexp.MustCompile(`^\s*(?:- +)?(?:(?:export|var|public|protected|private|const)\s+)?` +
		`(?:define\(\s*["'](\w{1,40})["']\s*,|["']?\$?([A-Za-z_][\w.-]{0,39})["']?\s*(?:=>|=|:\s))\s*[^\s=]`)
	reComment = regexp.MustCompile(`^\s*(?:#|//|;|/?\*)`)
	// The value goes on in the next lines, where anything can look like a setting.
	reGoesOn = regexp.MustCompile(`<<<|"""|'''|-----BEGIN|(?:[|>][\d+-]*|\\)\s*(?:#.*)?\s*$`)
)

// Settings names the settings in a config file, in whatever language, and shows
// nothing else of it. It leaves out every line that is not clearly a name with
// its whole value, and stops where a value goes on in the next line.
func Settings(body []byte) string {
	s := string(body[:min(len(body), maxInput)])
	if strings.ContainsRune(s, 0) {
		return "binary data"
	}
	var names []string
	inComment := false
	for line := range strings.Lines(s) {
		if inComment || reComment.MatchString(line) {
			inComment = (inComment || strings.Contains(line, "/*")) && !strings.Contains(line, "*/")
			continue
		}
		if quoteOpen(line) || reGoesOn.MatchString(line) {
			break
		}
		p := reSetting.FindStringSubmatch(line)
		if p == nil {
			continue
		}
		name := p[1] + p[2]
		if random(name) || slices.Contains(names, name) {
			continue
		}
		if len(names) == maxSettings {
			names = append(names, "…")
			break
		}
		names = append(names, name)
	}
	if len(names) > 0 {
		return "settings: " + strings.Join(names, ", ")
	}
	kind := "text"
	if t := strings.TrimSpace(s); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
		kind = "JSON"
	}
	return kind + ", no setting names recognized"
}

// quoteOpen says whether a quote in line does not end there.
func quoteOpen(line string) bool {
	for {
		i := strings.IndexAny(line, `"'`)
		if i < 0 {
			return false
		}
		end := closing(line[i+1:], line[i])
		if end < 0 {
			return true
		}
		line = line[i+end+2:]
	}
}
