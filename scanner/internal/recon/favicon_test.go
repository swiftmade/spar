package recon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/swiftmade/spar/scanner/internal/httpclient"
)

func TestIconHrefs(t *testing.T) {
	page := `<head><link rel="apple-touch-icon" href="/touch.png"><link rel="icon" sizes="192x192" href="/192.png">
<link rel="shortcut icon" href="/old.ico"><link rel=icon sizes=32x32 href="/32.png"><link rel="icon" type="image/svg+xml" href="/a.svg?x=1&amp;y=2">
<link rel="mask-icon" href="/mask.svg"></head><body><link rel="icon" href="/injected.png">`
	want := []string{"/a.svg?x=1&y=2", "/32.png", "/192.png", "/old.ico", "/touch.png"}
	if got := iconHrefs([]byte(page)); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestFavicon(t *testing.T) {
	png := "\x89PNG\r\n\x1a\nrest"
	for name, tc := range map[string]struct{ home, ico, want string }{
		"declared icon":              {`<link rel="icon" href="/i.png">`, "", "image/png"},
		"falls back to /favicon.ico": {`<p>no icon</p>`, "\x00\x00\x01\x00ico", "image/x-icon"},
		"an HTML page is no icon":    {`<p>no icon</p>`, "<!doctype html><html><svg></svg></html>", ""},
		"inline SVG":                 {`<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg'/%3E">`, "", "image/svg+xml"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					_, _ = w.Write([]byte(tc.home))
				case "/i.png":
					_, _ = w.Write([]byte(png))
				case "/favicon.ico":
					_, _ = w.Write([]byte(tc.ico))
				}
			}))
			defer srv.Close()
			info := &HTTPInfo{Home: map[string]*ResponseInfo{"http": {URL: srv.URL + "/", Status: 200}}}
			got := ""
			if icon := Favicon(context.Background(), httpclient.New(httpclient.Config{PerHostRPS: 100}), info); icon != nil {
				got = icon.ContentType
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
