package checks

import (
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// backupFiles probes a list of common backup-file paths at the site root.
// A body-content signal is required in addition to a 200 status — most
// hits are SQL dump preambles, ZIP magic bytes, or tar headers.
var backupFiles = scancore.PathProbe{
	CheckID:     "exposure.backup-files",
	DisplayName: "Backup files publicly accessible",
	Paths: []string{
		"/backup.sql",
		"/backup.zip",
		"/backup.tar.gz",
		"/backup.tgz",
		"/db.sql",
		"/dump.sql",
		"/database.sql",
		"/site.zip",
		"/www.zip",
		"/site.tar.gz",
		"/www.tar.gz",
		"/database.sqlite",
		"/data.sqlite",
	},
	RejectContentTypes: []string{"html"},
	CollectAll:         true,
	// Try every file-type sniff and accept the first that matches. The
	// matcher doesn't see the path; this is cheap enough not to worry
	// about it.
	Matcher: func(body []byte, _ string) bool {
		return looksLikeSQLDump(body) ||
			looksLikeZIP(body) ||
			looksLikeGzip(body) ||
			looksLikeSQLite(body)
	},
	Extract: func(hits []scancore.ProbeHit, ev finding.Evidence) {
		type rendered struct {
			Path   string
			URL    string
			Status int
			Size   int
			Kind   string
		}
		out := make([]rendered, 0, len(hits))
		for _, h := range hits {
			out = append(out, rendered{
				Path:   h.Path,
				URL:    h.URL,
				Status: h.Status,
				Size:   h.SizeBytes,
				Kind:   kindOf(h.Path),
			})
		}
		ev["Hits"] = out
	},
}

func kindOf(p string) string {
	low := strings.ToLower(p)
	switch {
	case strings.HasSuffix(low, ".sql"):
		return "SQL dump"
	case strings.HasSuffix(low, ".zip"):
		return "ZIP archive"
	case strings.HasSuffix(low, ".tar.gz"), strings.HasSuffix(low, ".tgz"):
		return "gzip archive"
	case strings.HasSuffix(low, ".sqlite"):
		return "SQLite database"
	}
	return "backup file"
}

func looksLikeSQLDump(body []byte) bool {
	head := body
	if len(head) > 4096 {
		head = head[:4096]
	}
	s := string(head)
	return strings.Contains(s, "-- phpMyAdmin") ||
		strings.Contains(s, "-- MySQL dump") ||
		strings.Contains(s, "-- PostgreSQL database dump") ||
		(strings.Contains(s, "CREATE TABLE") && strings.Contains(s, "INSERT INTO"))
}

func looksLikeZIP(body []byte) bool {
	return len(body) >= 4 && body[0] == 0x50 && body[1] == 0x4B &&
		(body[2] == 0x03 || body[2] == 0x05 || body[2] == 0x07)
}
func looksLikeGzip(body []byte) bool {
	return len(body) >= 2 && body[0] == 0x1F && body[1] == 0x8B
}
func looksLikeSQLite(body []byte) bool {
	if len(body) < 16 {
		return false
	}
	return string(body[:16]) == "SQLite format 3\x00"
}
