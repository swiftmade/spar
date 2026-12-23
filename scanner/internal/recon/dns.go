package recon

import (
	"context"

	"github.com/swiftmade/spar/scanner/internal/dnsx"
)

// gatherDNS fills in DNS records for the target host. Failures per record
// type are captured in DNSInfo.Errors so checks can read them; we never
// propagate a single record failure up to the engine.
func gatherDNS(ctx context.Context, host string, r dnsx.Resolver, out *DNSInfo) {
	out.Errors = map[string]string{}

	if ips, err := r.A(ctx, host); err != nil {
		out.Errors["A"] = err.Error()
	} else {
		for _, ip := range ips {
			out.A = append(out.A, ip.String())
		}
	}
	if ips, err := r.AAAA(ctx, host); err != nil {
		out.Errors["AAAA"] = err.Error()
	} else {
		for _, ip := range ips {
			out.AAAA = append(out.AAAA, ip.String())
		}
	}
	if cname, err := r.CNAME(ctx, host); err != nil {
		out.Errors["CNAME"] = err.Error()
	} else {
		out.CNAME = cname
	}
	if mxs, err := r.MX(ctx, host); err != nil {
		out.Errors["MX"] = err.Error()
	} else {
		out.MX = mxs
	}
	if ns, err := r.NS(ctx, host); err != nil {
		out.Errors["NS"] = err.Error()
	} else {
		out.NS = ns
	}
	if txt, err := r.TXT(ctx, host); err != nil {
		out.Errors["TXT"] = err.Error()
	} else {
		out.TXT = txt
	}
	if st, err := r.DNSSEC(ctx, host); err != nil {
		out.Errors["DNSSEC"] = err.Error()
	} else {
		out.DNSSEC = st
	}
	if caa, err := r.CAA(ctx, host); err != nil {
		out.Errors["CAA"] = err.Error()
	} else {
		out.CAA = caa
	}
}
