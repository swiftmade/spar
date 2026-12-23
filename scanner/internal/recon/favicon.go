package recon

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/html"

	"github.com/swiftmade/spar/scanner/internal/httpclient"
	"github.com/swiftmade/spar/scanner/report"
)

const (
	maxIconBytes = 100 * 1024
	maxIconTries = 4
)

// Favicon returns the site's icon, or nil when it has none worth showing: the icons its home page names, best
// first, then /favicon.ico. What an icon is comes from its bytes, never from its headers: plenty of sites
// answer /favicon.ico with an HTML page.
func Favicon(ctx context.Context, client *httpclient.Client, info *HTTPInfo) *report.Icon {
	for _, scheme := range []string{"https", "http"} {
		home := info.Home[scheme]
		if home == nil || home.Status == 0 || home.Error != "" {
			continue
		}
		page, err := client.Get(ctx, home.URL)
		if err != nil || page.FetchError != nil || page.Final == nil {
			continue
		}
		hrefs := append(iconHrefs(page.Body), "/favicon.ico")
		for i, href := range hrefs {
			if i >= maxIconTries && i < len(hrefs)-1 {
				continue
			}
			if icon := loadIcon(ctx, client, page.Final, href); icon != nil {
				return icon
			}
		}
		return nil
	}
	return nil
}

func loadIcon(ctx context.Context, client *httpclient.Client, base *url.URL, href string) *report.Icon {
	var data []byte
	if strings.HasPrefix(strings.ToLower(href), "data:") {
		data = dataURL(href)
	} else {
		u, err := base.Parse(href)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
			return nil
		}
		resp, err := client.Get(ctx, u.String())
		if err != nil || resp.FetchError != nil || resp.Status != 200 || resp.Truncated {
			return nil
		}
		data = resp.Body
	}
	if len(data) == 0 || len(data) > maxIconBytes {
		return nil
	}
	if kind := imageType(data); kind != "" {
		return &report.Icon{ContentType: kind, Data: data}
	}
	return nil
}

func dataURL(href string) []byte {
	meta, payload, ok := strings.Cut(href[len("data:"):], ",")
	if !ok {
		return nil
	}
	raw, err := url.PathUnescape(payload)
	if err != nil {
		return nil
	}
	if !strings.HasSuffix(strings.ToLower(meta), ";base64") {
		return []byte(raw)
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil
	}
	return b
}

func imageType(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		return "image/png"
	case bytes.HasPrefix(b, []byte{0, 0, 1, 0}):
		return "image/x-icon"
	case bytes.HasPrefix(b, []byte("GIF8")):
		return "image/gif"
	case bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}):
		return "image/jpeg"
	case len(b) > 12 && bytes.HasPrefix(b, []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")):
		return "image/webp"
	}
	head := bytes.ToLower(b[:min(len(b), 2048)])
	if bytes.HasPrefix(bytes.TrimSpace(head), []byte("<")) && bytes.Contains(head, []byte("<svg")) && !bytes.Contains(head, []byte("<html")) {
		return "image/svg+xml"
	}
	return ""
}

// iconHrefs lists the icons a page declares, best for a small square first: SVG, then the smallest that is at
// least 32px, then the rest as written, then Apple's touch icon.
func iconHrefs(page []byte) []string {
	type candidate struct {
		href string
		rank int
	}
	var found []candidate
	z := html.NewTokenizer(bytes.NewReader(page))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		t := z.Token()
		if t.Data == "body" {
			break
		}
		if t.Data != "link" {
			continue
		}
		a := map[string]string{}
		for _, attr := range t.Attr {
			a[attr.Key] = strings.TrimSpace(attr.Val)
		}
		rel := " " + strings.ToLower(a["rel"]) + " "
		href := a["href"]
		if href == "" {
			continue
		}
		switch {
		case strings.Contains(rel, " icon "):
			rank := 5000
			side, _, _ := strings.Cut(strings.ToLower(a["sizes"]), "x")
			n, err := strconv.Atoi(side)
			switch {
			case strings.Contains(a["type"], "svg") || strings.HasSuffix(strings.ToLower(href), ".svg"):
				rank = 0
			case err == nil && n >= 32 && n < 5000:
				rank = n
			}
			found = append(found, candidate{href, rank})
		case strings.Contains(rel, " apple-touch-icon "):
			found = append(found, candidate{href, 6000})
		}
	}
	out := make([]string, 0, len(found))
	for len(found) > 0 {
		best := 0
		for i := range found {
			if found[i].rank < found[best].rank {
				best = i
			}
		}
		out = append(out, found[best].href)
		found = append(found[:best], found[best+1:]...)
	}
	return out
}
