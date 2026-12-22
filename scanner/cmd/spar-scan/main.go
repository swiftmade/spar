// Command spar-scan checks a site from outside (headers, TLS, DNS, exposed files, leaked keys) and writes
// one JSON event per line to stdout. spar's server runs it for each verified domain.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	scanner "github.com/swiftmade/spar/scanner"
	"github.com/swiftmade/spar/scanner/report"
)

func main() {
	fs := flag.NewFlagSet("spar-scan", flag.ExitOnError)
	var (
		timeout         = fs.Duration("timeout", 0, "overall scan budget (default 2m)")
		pageCrawlLimit  = fs.Int("page-crawl-limit", 0, "max pages to crawl; 0 = default (10), -1 = home page only")
		only            = fs.String("only", "", "comma-separated check ID prefixes to run")
		skip            = fs.String("skip", "", "comma-separated check ID prefixes to skip")
		allowPrivateIPs = fs.Bool("allow-private-ips", false, "allow private and loopback addresses (internal sites)")
		dnsServer       = fs.String("dns-server", "", "resolver as host:port or a DNS-over-HTTPS URL (default 1.1.1.1:53)")
	)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: spar-scan [flags] <target>\n\n")
		fs.PrintDefaults()
	}
	_ = fs.Parse(os.Args[1:])
	if fs.NArg() != 1 {
		fs.Usage()
		os.Exit(2)
	}
	target, err := scanner.ParseTarget(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	opts := scanner.ScanOptions{
		Timeout:         *timeout,
		PageCrawlLimit:  *pageCrawlLimit,
		AllowPrivateIPs: *allowPrivateIPs,
		DNSServer:       *dnsServer,
		Only:            split(*only),
		Skip:            split(*skip),
	}
	out := report.NewNDJSON(os.Stdout)
	defer out.Close()
	if err := scanner.Scan(context.Background(), target, opts, out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func split(s string) []string {
	if s = strings.TrimSpace(s); s == "" {
		return nil
	}
	return strings.Split(s, ",")
}
