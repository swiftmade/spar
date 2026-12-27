package recon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/swiftmade/spar/scanner/internal/dnsx"
	"github.com/swiftmade/spar/scanner/internal/httpclient"
)

func TestHomePage(t *testing.T) {
	https, plain := &ResponseInfo{URL: "https", Status: 200}, &ResponseInfo{URL: "http", Status: 200}
	broken, refused := &ResponseInfo{Status: 503}, &ResponseInfo{Error: "connection refused", Failure: FailureAbsent}
	timeout, badCert := &ResponseInfo{Error: "timeout"}, &ResponseInfo{Error: "x509: expired", Failure: FailureTLS}
	for name, tc := range map[string]struct{ https, http, want *ResponseInfo }{
		"https first":                         {https, plain, https},
		"https fine, http broken":             {https, broken, https},
		"no https":                            {refused, plain, plain},
		"https broken, whatever http has":     {broken, plain, nil},
		"https timed out, whatever http has":  {timeout, plain, nil},
		"https has a bad cert, whatever http": {badCert, plain, nil},
		"no https, http broken":               {refused, broken, nil},
		"never fetched":                       {nil, nil, nil},
	} {
		info := &HTTPInfo{Home: map[string]*ResponseInfo{"https": tc.https, "http": tc.http}}
		if got := info.HomePage(); got != tc.want {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

// listen serves each connection with handle, and returns the address.
func listen(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = c.Read(make([]byte, 1024)) // the client's hello
				handle(c)
			}()
		}
	}()
	return l.Addr().String()
}

func TestWhyHTTPSFailed(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	_ = l.Close()
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	untrusted := httptest.NewUnstartedServer(http.NotFoundHandler())
	untrusted.Config.ErrorLog = log.New(io.Discard, "", 0)
	untrusted.StartTLS()
	defer untrusted.Close()
	// Trusted by the client below, so only where it leads fails.
	redirecting := httptest.NewTLSServer(http.RedirectHandler("https://"+closed+"/", http.StatusFound))
	defer redirecting.Close()
	trusting := redirecting.Client().Transport.(*http.Transport).TLSClientConfig

	for name, tc := range map[string]struct {
		host string
		cfg  httpclient.Config
		want Failure
	}{
		"nothing listens":           {closed, httpclient.Config{}, FailureAbsent},
		"the port speaks http":      {plain.Listener.Addr().String(), httpclient.Config{}, FailureAbsent},
		"the port speaks something": {listen(t, func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n")) }), httpclient.Config{}, FailureAbsent},
		"untrusted certificate":     {untrusted.Listener.Addr().String(), httpclient.Config{}, FailureTLS},
		"handshake refused":         {listen(t, func(c net.Conn) { _, _ = c.Write([]byte{21, 3, 3, 0, 2, 2, 40}) }), httpclient.Config{}, FailureTLS},
		"timeout":                   {listen(t, func(net.Conn) { time.Sleep(time.Second) }), httpclient.Config{RequestTimeout: 100 * time.Millisecond}, ""},
		"hangs up":                  {listen(t, func(net.Conn) {}), httpclient.Config{}, ""},
		"DNS does not answer": {"example.com", httpclient.Config{Dialer: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("resolve example.com: SERVFAIL")
		}}, ""},
		"redirects to a closed port": {redirecting.Listener.Addr().String(), httpclient.Config{TLSClientConfig: trusting}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			tc.cfg.PerHostRPS = 200
			var info HTTPInfo
			gatherHTTP(context.Background(), tc.host, "http", httpclient.New(tc.cfg), &info)
			if got := info.Home["https"]; got.Error == "" || got.Failure != tc.want {
				t.Errorf("got %q for %q, want %q", got.Failure, got.Error, tc.want)
			}
		})
	}
}

// A firewall that drops port 443 looks like a timeout, but the site has no https all the same.
func TestPort443DroppedByAFirewall(t *testing.T) {
	page := httptest.NewServer(http.NotFoundHandler())
	defer page.Close()
	toHTTPS := httptest.NewServer(http.RedirectHandler("https://example.com/", http.StatusFound))
	defer toHTTPS.Close()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer down.Close()
	timeout := &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}

	for name, tc := range map[string]struct {
		http  *httptest.Server
		drops int // how many connections to 443 time out before one gets another error
		want  Failure
	}{
		"always":                   {page, 100, FailureAbsent},
		"once":                     {page, 1, ""},
		"http leads to https":      {toHTTPS, 100, ""},
		"http is down too":         {down, 100, ""},
		"http cannot be connected": {nil, 100, ""},
	} {
		t.Run(name, func(t *testing.T) {
			left := tc.drops
			dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == "example.com:80" && tc.http != nil {
					return new(net.Dialer).DialContext(ctx, network, tc.http.Listener.Addr().String())
				}
				if addr == "example.com:443" {
					if left--; left < 0 {
						return nil, errors.New("connection reset")
					}
				}
				return nil, fmt.Errorf("dial example.com: %w", timeout)
			}
			var info HTTPInfo
			gatherHTTP(context.Background(), "example.com", "http", httpclient.New(httpclient.Config{PerHostRPS: 200, Dialer: dial}), &info)
			if got := info.Home["https"]; got.Error == "" || got.Failure != tc.want {
				t.Errorf("got %q for %q, want %q", got.Failure, got.Error, tc.want)
			}
		})
	}
}

type addresses struct {
	dnsx.Resolver
	ips []net.IP
}

func (a addresses) A(context.Context, string) ([]net.IP, error) { return a.ips, nil }

// One address refusing says nothing about a host whose other address could not be reached.
func TestDialIsRefusedOnlyWhenEveryAddressRefuses(t *testing.T) {
	refuses, unreachable := net.IPv4(127, 0, 0, 1), net.IPv4(240, 0, 0, 1)
	for name, tc := range map[string]struct {
		ips  []net.IP
		want bool
	}{
		"refused":                   {[]net.IP{refuses}, true},
		"unreachable, then refused": {[]net.IP{unreachable, refuses}, false},
	} {
		_, err := NewDialFunc(addresses{ips: tc.ips}, DialOptions{AllowPrivateIPs: true})(context.Background(), "tcp", "example.com:1")
		if got := errors.Is(err, syscall.ECONNREFUSED); got != tc.want {
			t.Errorf("%s: refused %t (%v)", name, got, err)
		}
	}
}

func TestCrawlNamesPagesThatDidNotLoad(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<a href="/about">About</a><a href="/drops">Drops</a>`))
		case "/drops":
			panic(http.ErrAbortHandler)
		}
	}))
	defer srv.Close()
	got := crawlPages(context.Background(), httpclient.New(httpclient.Config{PerHostRPS: 200}), srv.URL+"/", PageCrawlOptions{DepthLimit: 1})
	if want := []string{srv.URL + "/drops"}; !reflect.DeepEqual(got.Unreached, want) || len(got.Pages) != 2 {
		t.Errorf("got %d pages and unreached %q, want 2 and %q", len(got.Pages), got.Unreached, want)
	}
}

func TestTLSVersionsTheServerNeverRefused(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	for name, tc := range map[string]struct {
		connections int // how many connections succeed; versions are tried newest first
		want        []string
	}{
		"old versions refused":  {4, nil},
		"connections cut short": {2, []string{"TLS 1.1", "TLS 1.0"}},
	} {
		left := tc.connections
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			if left--; left < 0 {
				return nil, errors.New("connection timed out")
			}
			return new(net.Dialer).DialContext(ctx, network, addr)
		}
		var info TLSInfo
		gatherTLS(context.Background(), host, port, dial, &info)
		if !info.Reachable || len(info.WeakVersions) != 0 || !reflect.DeepEqual(info.UntestedVersions, tc.want) {
			t.Errorf("%s: got %+v, want untested %q", name, info, tc.want)
		}
	}
}
