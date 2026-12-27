package recon

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/ocsp"
)

// tlsVersionLabel maps the uint16 from crypto/tls to the user-facing label.
var tlsVersionLabel = map[uint16]string{
	tls.VersionTLS10: "TLS 1.0",
	tls.VersionTLS11: "TLS 1.1",
	tls.VersionTLS12: "TLS 1.2",
	tls.VersionTLS13: "TLS 1.3",
}

// gatherTLS attempts handshakes at TLS 1.0/1.1/1.2/1.3 to learn which
// versions the server accepts, and captures the cert chain from the best
// successful handshake. We do not enumerate cipher suites (slow + noisy);
// that's deferred. dialer is the *net.Dialer the engine uses elsewhere so
// connection routing matches.
func gatherTLS(ctx context.Context, host string, port string, dialer func(ctx context.Context, network, address string) (net.Conn, error), out *TLSInfo) {
	out.Attempted = true
	out.UnreachableVersions = map[string]string{}
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)

	versions := []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10}

	var best *tls.ConnectionState
	for _, v := range versions {
		state, err := dialTLSVersion(ctx, dialer, host, addr, v)
		label := tlsVersionLabel[v]
		if err != nil {
			out.UnreachableVersions[label] = err.Error()
			// Servers refuse a version with an alert or by hanging up. No
			// connection or no reply is not a refusal.
			var timeout net.Error
			if errors.Is(err, errDial) || errors.As(err, &timeout) && timeout.Timeout() {
				out.UntestedVersions = append(out.UntestedVersions, label)
			}
			continue
		}
		out.SupportedVersions = append(out.SupportedVersions, label)
		out.Reachable = true
		if v == tls.VersionTLS10 || v == tls.VersionTLS11 {
			out.WeakVersions = append(out.WeakVersions, label)
		}
		// Pick the highest successful handshake for cert chain capture.
		if best == nil || state.Version > best.Version {
			s := state
			best = &s
		}
	}

	if best != nil {
		out.Cert = describeCert(host, best)
	} else if len(out.UnreachableVersions) > 0 {
		// Pick a stable, deterministic error to surface at the top level.
		for _, label := range []string{"TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0"} {
			if msg, ok := out.UnreachableVersions[label]; ok {
				out.HandshakeError = label + ": " + msg
				break
			}
		}
	}
}

var errDial = errors.New("dial")

func dialTLSVersion(ctx context.Context, dial func(ctx context.Context, network, address string) (net.Conn, error), host, addr string, version uint16) (tls.ConnectionState, error) {
	rawConn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, fmt.Errorf("%w: %w", errDial, err)
	}
	// We verify the chain ourselves (against host) — InsecureSkipVerify lets
	// us complete the handshake against misconfigured hosts so we can still
	// inspect their cert.
	cfg := &tls.Config{
		ServerName:         host,
		MinVersion:         version,
		MaxVersion:         version,
		InsecureSkipVerify: true,
	}
	conn := tls.Client(rawConn, cfg)
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	_ = rawConn.SetDeadline(deadline)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return tls.ConnectionState{}, err
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	return state, nil
}

func describeCert(host string, state *tls.ConnectionState) *CertInfo {
	if len(state.PeerCertificates) == 0 {
		return nil
	}
	leaf := state.PeerCertificates[0]
	info := &CertInfo{
		Subject:   leaf.Subject.String(),
		Issuer:    leaf.Issuer.String(),
		SerialHex: hex.EncodeToString(leaf.SerialNumber.Bytes()),
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
		DNSNames:  append([]string(nil), leaf.DNSNames...),
		SigAlg:    leaf.SignatureAlgorithm.String(),
	}
	info.HostMatches = matchesHost(host, leaf)
	info.DaysToExpiry = int(time.Until(leaf.NotAfter).Hours() / 24)
	for _, c := range state.PeerCertificates[1:] {
		info.Chain = append(info.Chain, ChainCert{
			Subject:    c.Subject.String(),
			Issuer:     c.Issuer.String(),
			NotAfter:   c.NotAfter,
			IsCA:       c.IsCA,
			SelfSigned: c.Subject.String() == c.Issuer.String(),
		})
	}

	// Verify the chain against the system root pool. We did the handshake
	// with InsecureSkipVerify=true so we could observe broken certs; now we
	// run the real verification to populate Trusted / TrustError.
	opts := x509.VerifyOptions{
		DNSName:       host,
		Intermediates: x509.NewCertPool(),
	}
	for _, c := range state.PeerCertificates[1:] {
		opts.Intermediates.AddCert(c)
	}
	if _, err := leaf.Verify(opts); err == nil {
		info.Trusted = true
	} else {
		info.Trusted = false
		info.TrustError = err.Error()
	}

	// OCSP revocation. Needs both the leaf and its direct issuer; we use the
	// first intermediate from the chain as the issuer. Errors here are
	// non-fatal — the recon snapshot still emits, just without a revocation
	// verdict.
	if len(state.PeerCertificates) >= 2 && len(leaf.OCSPServer) > 0 {
		issuer := state.PeerCertificates[1]
		if status, revokedAt, reason, err := checkOCSP(leaf, issuer); err != nil {
			info.RevocationError = err.Error()
		} else {
			info.RevocationStatus = ocspStatusName(status)
			info.RevokedAt = revokedAt
			info.RevocationReason = ocspRevocationReason(reason)
		}
	}

	return info
}

// checkOCSP builds an OCSP request for (leaf, issuer), POSTs it to the
// responder named in leaf.OCSPServer, and parses the response. Returns the
// raw status code, revocation timestamp (zero if not revoked), and the
// revocation reason code (-1 if not revoked).
func checkOCSP(leaf, issuer *x509.Certificate) (int, time.Time, int, error) {
	req, err := ocsp.CreateRequest(leaf, issuer, nil)
	if err != nil {
		return 0, time.Time{}, -1, fmt.Errorf("ocsp request: %w", err)
	}
	httpReq, err := http.NewRequest(http.MethodPost, leaf.OCSPServer[0], bytes.NewReader(req))
	if err != nil {
		return 0, time.Time{}, -1, fmt.Errorf("ocsp http request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/ocsp-request")
	httpReq.Header.Set("Accept", "application/ocsp-response")

	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return 0, time.Time{}, -1, fmt.Errorf("ocsp http do: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return 0, time.Time{}, -1, fmt.Errorf("ocsp read: %w", err)
	}
	parsed, err := ocsp.ParseResponse(body, issuer)
	if err != nil {
		return 0, time.Time{}, -1, fmt.Errorf("ocsp parse: %w", err)
	}
	return parsed.Status, parsed.RevokedAt, parsed.RevocationReason, nil
}

func ocspStatusName(s int) string {
	switch s {
	case ocsp.Good:
		return "good"
	case ocsp.Revoked:
		return "revoked"
	case ocsp.Unknown:
		return "unknown"
	}
	return ""
}

// ocspRevocationReason maps CRLReason codes (RFC 5280 §5.3.1) to short
// human labels. We only surface them when status=revoked.
func ocspRevocationReason(reason int) string {
	switch reason {
	case -1:
		return ""
	case 0:
		return "unspecified"
	case 1:
		return "key-compromise"
	case 2:
		return "ca-compromise"
	case 3:
		return "affiliation-changed"
	case 4:
		return "superseded"
	case 5:
		return "cessation-of-operation"
	case 6:
		return "certificate-hold"
	case 8:
		return "remove-from-crl"
	case 9:
		return "privilege-withdrawn"
	case 10:
		return "aa-compromise"
	}
	return fmt.Sprintf("code %d", reason)
}

func matchesHost(host string, cert *x509.Certificate) bool {
	if err := cert.VerifyHostname(host); err == nil {
		return true
	}
	// VerifyHostname is strict; fall back to a manual loose comparison for
	// cases where the host has a port stripped.
	h := strings.ToLower(host)
	for _, name := range cert.DNSNames {
		if strings.EqualFold(name, h) {
			return true
		}
		if strings.HasPrefix(name, "*.") && strings.HasSuffix(h, strings.TrimPrefix(name, "*")) {
			return true
		}
	}
	return false
}
