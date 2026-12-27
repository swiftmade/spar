package recon

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/swiftmade/spar/scanner/internal/httpclient"
)

func TestSnapshotHoldsNoCookieValues(t *testing.T) {
	info := responseInfo(&httpclient.Response{Header: http.Header{"Set-Cookie": {"sid=fake1; Path=/"}}})
	r := &Result{HTTP: HTTPInfo{Home: map[string]*ResponseInfo{"https": info}}}
	out, err := json.Marshal(r.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "fake1") {
		t.Errorf("snapshot holds the cookie: %s", out)
	}
	if info.SetCookies[0] != "sid=fake1; Path=/" {
		t.Errorf("checks no longer see the cookie: %q", info.SetCookies)
	}
}
