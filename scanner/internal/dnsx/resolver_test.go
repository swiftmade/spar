package dnsx

import (
	"context"
	"net"
	"testing"

	"github.com/miekg/dns"
)

// serve starts a DNS server that answers each record type with the given code, without records.
func serve(t *testing.T, rcodes map[uint16]int) *Client {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(q, rcodes[q.Question[0].Qtype]))
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return New(Config{Server: l.Addr().String()})
}

func TestFailedLookupIsNotAnEmptyAnswer(t *testing.T) {
	for name, tc := range map[string]struct {
		rcode   int
		wantErr bool
	}{
		"no such record": {dns.RcodeSuccess, false},
		"no such name":   {dns.RcodeNameError, false},
		"SERVFAIL":       {dns.RcodeServerFailure, true},
		"REFUSED":        {dns.RcodeRefused, true},
	} {
		c := serve(t, map[uint16]int{dns.TypeTXT: tc.rcode})
		if txt, err := c.TXT(context.Background(), "example.com"); (err != nil) != tc.wantErr || len(txt) != 0 {
			t.Errorf("%s: got %q, %v", name, txt, err)
		}
	}
}

func TestDNSSECNeedsBothLookups(t *testing.T) {
	for _, failing := range []uint16{dns.TypeDS, dns.TypeDNSKEY} {
		c := serve(t, map[uint16]int{failing: dns.RcodeServerFailure})
		if st, err := c.DNSSEC(context.Background(), "example.com"); err == nil {
			t.Errorf("%s lookup failed, but got %+v", dns.TypeToString[failing], st)
		}
	}
	if _, err := serve(t, nil).DNSSEC(context.Background(), "example.com"); err != nil {
		t.Errorf("unsigned zone: %v", err)
	}
}
