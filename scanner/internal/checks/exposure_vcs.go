package checks

import (
	"context"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// vcsExposed probes for accidental publishing of dev artifacts: SVN/Hg dirs
// (we already have .git/config), .DS_Store, .idea/.vscode, .npmrc, etc.
type vcsExposed struct{}

func (vcsExposed) ID() string   { return "exposure.vcs-files" }
func (vcsExposed) Name() string { return "Version-control and editor files" }

var vcsCandidates = []struct {
	path        string
	contentType string // substring required in Content-Type (empty = any)
	matcher     func(body []byte) bool
}{
	{"/.svn/entries", "", looksLikeSVNEntries},
	{"/.svn/wc.db", "", looksLikeSQLite},
	{"/.hg/store/00manifest.i", "", nil},
	{"/.bzr/branch-format", "", looksLikeBzrFormat},
	{"/.DS_Store", "", looksLikeDSStore},
	{"/.idea/workspace.xml", "", looksLikeIdeaWorkspace},
	{"/.vscode/settings.json", "json", looksLikeJSONObject},
	{"/.npmrc", "", looksLikeNpmrc},
	{"/.dockerignore", "", looksLikeDotIgnore},
	{"/.gitignore", "", looksLikeDotIgnore},
	{"/composer.lock", "json", looksLikeComposerLock},
	{"/package-lock.json", "json", looksLikeNpmLock},
	{"/yarn.lock", "", looksLikeYarnLock},
	{"/Gemfile.lock", "", looksLikeGemfileLock},
}

func (c vcsExposed) Run(ctx context.Context, sc *scancore.ScanContext) (scancore.CheckResult, error) {
	type hit struct {
		Path   string
		URL    string
		Status int
		Kind   string
	}
	var hits []hit
	var unanswered []string

	for _, cand := range vcsCandidates {
		url := sc.TargetURL() + cand.path
		resp, err := sc.HTTP.Get(ctx, url)
		if err != nil || !resp.Answered() {
			unanswered = append(unanswered, cand.path)
			continue
		}
		if resp.Status < 200 || resp.Status >= 300 {
			continue
		}
		ct := ""
		if resp.Header != nil {
			ct = strings.ToLower(resp.Header.Get("Content-Type"))
		}
		if cand.contentType != "" && !strings.Contains(ct, cand.contentType) {
			continue
		}
		if cand.contentType == "" && strings.Contains(ct, "html") {
			// Non-JSON candidates: reject HTML (catch-all 200).
			continue
		}
		if cand.matcher != nil && !cand.matcher(resp.Body) {
			continue
		}
		hits = append(hits, hit{
			Path:   cand.path,
			URL:    url,
			Status: resp.Status,
			Kind:   vcsKindOf(cand.path),
		})
	}

	status := finding.StateGood
	ev := finding.Evidence{
		"Host":       sc.TargetHost,
		"Candidates": len(vcsCandidates),
	}
	if len(hits) > 0 {
		status = finding.StateBad
		ev["Hits"] = hits
		ev["URL"] = hits[0].URL
		ev["Path"] = hits[0].Path
	}

	f, err := sc.Catalog.Render(c.ID(), status, ev)
	if err != nil {
		return scancore.CheckResult{}, err
	}
	f.CheckID = c.ID()
	return scancore.Conclude(f, unanswered), nil
}

func vcsKindOf(p string) string {
	switch {
	case strings.HasPrefix(p, "/.svn/"):
		return "SVN working copy"
	case strings.HasPrefix(p, "/.hg/"):
		return "Mercurial repository"
	case strings.HasPrefix(p, "/.bzr/"):
		return "Bazaar repository"
	case p == "/.DS_Store":
		return "macOS Finder metadata"
	case strings.HasPrefix(p, "/.idea/"), strings.HasPrefix(p, "/.vscode/"):
		return "IDE config"
	case p == "/.npmrc":
		return "npm config (often holds auth tokens)"
	case strings.HasSuffix(p, ".lock"), strings.Contains(p, "package-lock"):
		return "dependency lock file (reveals full dep + version list)"
	case p == "/.dockerignore", p == "/.gitignore":
		return "ignore file"
	}
	return "exposed dev artifact"
}

func looksLikeSVNEntries(b []byte) bool {
	s := string(b)
	if len(s) > 4096 {
		s = s[:4096]
	}
	return strings.Contains(s, "svn:")
}

func looksLikeBzrFormat(b []byte) bool {
	return strings.Contains(string(b), "Bazaar")
}

func looksLikeDSStore(b []byte) bool {
	// .DS_Store starts with `\0\0\0\1Bud1`.
	return len(b) >= 8 && string(b[4:8]) == "Bud1"
}

func looksLikeIdeaWorkspace(b []byte) bool {
	return strings.HasPrefix(strings.TrimSpace(string(b[:min(64, len(b))])), "<?xml") &&
		strings.Contains(string(b[:min(4096, len(b))]), "<project")
}

func looksLikeJSONObject(b []byte) bool {
	s := strings.TrimSpace(string(b[:min(64, len(b))]))
	return strings.HasPrefix(s, "{")
}

func looksLikeNpmrc(b []byte) bool {
	s := string(b)
	if len(s) > 4096 {
		s = s[:4096]
	}
	// .npmrc lines look like `registry=https://...` or `//<registry>/:_authToken=`.
	return strings.Contains(s, "registry=") || strings.Contains(s, ":_authToken")
}

func looksLikeDotIgnore(b []byte) bool {
	s := string(b)
	if len(s) > 4096 {
		s = s[:4096]
	}
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return false
	}
	return strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "*") ||
		strings.HasPrefix(trimmed, ".") ||
		strings.HasPrefix(trimmed, "/")
}

func looksLikeComposerLock(b []byte) bool {
	return strings.Contains(string(b[:min(4096, len(b))]), `"packages"`)
}

func looksLikeNpmLock(b []byte) bool {
	s := string(b[:min(4096, len(b))])
	if !strings.Contains(s, `"lockfileVersion"`) && !strings.Contains(s, `"dependencies"`) {
		return false
	}
	// Lovable apps commonly expose a stub `{ "lockfileVersion": 1 }` with no
	// dependency data — not a real exposure. Require more than 3 lines so we
	// only flag lockfiles that actually contain package info.
	return strings.Count(string(b), "\n") > 3
}

func looksLikeYarnLock(b []byte) bool {
	s := string(b[:min(1024, len(b))])
	return strings.HasPrefix(strings.TrimSpace(s), "# THIS IS AN AUTOGENERATED FILE")
}

func looksLikeGemfileLock(b []byte) bool {
	return strings.Contains(string(b[:min(1024, len(b))]), "GEM\n")
}
