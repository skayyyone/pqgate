// Package network probes live TLS and SSH endpoints and reports the key
// exchange groups, protocol versions, cipher suites and certificate keys
// they accept. It only performs handshakes; it never sends application
// data. Probe only systems you are authorized to test.
package network

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Options tune probing.
type Options struct {
	Timeout time.Duration // per connection; default 5s
	// Delay between handshakes to the same endpoint (politeness).
	Delay time.Duration
	// ServerName overrides SNI (defaults to the host part of the target).
	ServerName string
	// Dialer is used for connections (tests inject one).
	Dialer *net.Dialer
}

func (o *Options) defaults() {
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Dialer == nil {
		o.Dialer = &net.Dialer{Timeout: o.Timeout}
	}
}

// Probed TLS groups, PQ hybrids first.
var probeGroups = []tls.CurveID{
	tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
	tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521,
}

var probeVersions = []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10}

// CertSummary is a certificate seen in a handshake.
type CertSummary struct {
	Raw []byte
}

// TLSResult is what a TLS probe learned.
type TLSResult struct {
	Endpoint        string
	Negotiated      Negotiated
	Groups          []string
	Versions        []string
	CipherSuites    []string
	Chain           []CertSummary
	VerifyError     string
	HandshakeErrors []string
}

// Negotiated describes what Go's default modern client agreed on.
type Negotiated struct {
	Version     string
	CipherSuite string
	Group       string
}

// SplitTarget validates host:port and returns host, port.
func SplitTarget(target string) (string, string, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", "", fmt.Errorf("target %q: want host:port: %w", target, err)
	}
	if host == "" || port == "" {
		return "", "", fmt.Errorf("target %q: want host:port", target)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("target %q: invalid port %q", target, port)
	}
	return host, port, nil
}

func (o *Options) handshake(ctx context.Context, target string, cfg *tls.Config) (tls.ConnectionState, error) {
	d := &tls.Dialer{NetDialer: o.Dialer, Config: cfg}
	cctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	conn, err := d.DialContext(cctx, "tcp", target)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState(), nil
}

func (o *Options) pause(ctx context.Context) error {
	if o.Delay <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(o.Delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ProbeTLS runs the TLS probe against target (host:port).
func ProbeTLS(ctx context.Context, target string, opt Options) (*TLSResult, error) {
	opt.defaults()
	host, _, err := SplitTarget(target)
	if err != nil {
		return nil, err
	}
	sni := opt.ServerName
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
	}
	base := func() *tls.Config {
		// Inventory only: verification is done separately below so that
		// self-signed or post-quantum chains are still recorded.
		return &tls.Config{ServerName: sni, InsecureSkipVerify: true} //nolint:gosec // probe records, then verifies separately
	}
	res := &TLSResult{Endpoint: target}

	// (a) What a modern client negotiates.
	st, err := opt.handshake(ctx, target, base())
	if err != nil {
		return nil, fmt.Errorf("tls handshake with %s: %w", target, err)
	}
	res.Negotiated = Negotiated{Version: tls.VersionName(st.Version), CipherSuite: tls.CipherSuiteName(st.CipherSuite), Group: groupName(st.CurveID)}
	for _, c := range st.PeerCertificates {
		res.Chain = append(res.Chain, CertSummary{Raw: c.Raw})
	}
	if sni != "" && len(st.PeerCertificates) > 0 {
		res.VerifyError = verify(st, sni)
	}

	// (b) Which groups the server accepts, one per handshake.
	for _, g := range probeGroups {
		if err := opt.pause(ctx); err != nil {
			return res, err
		}
		cfg := base()
		cfg.CurvePreferences = []tls.CurveID{g}
		if isHybrid(g) {
			cfg.MinVersion = tls.VersionTLS13
		}
		if _, err := opt.handshake(ctx, target, cfg); err == nil {
			res.Groups = append(res.Groups, groupName(g))
		} else if isTimeout(err) {
			res.HandshakeErrors = append(res.HandshakeErrors, fmt.Sprintf("group %s: %v", groupName(g), err))
		}
	}

	// (c) Which protocol versions it accepts.
	for _, v := range probeVersions {
		if err := opt.pause(ctx); err != nil {
			return res, err
		}
		cfg := base()
		cfg.MinVersion, cfg.MaxVersion = v, v
		if v < tls.VersionTLS13 {
			cfg.CipherSuites = allSuiteIDs()
		}
		if _, err := opt.handshake(ctx, target, cfg); err == nil {
			res.Versions = append(res.Versions, tls.VersionName(v))
		}
	}

	// (d) TLS 1.2 cipher suites Go can speak, one per handshake.
	if contains(res.Versions, "TLS 1.2") {
		for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			if !supportsTLS12(s) {
				continue
			}
			if err := opt.pause(ctx); err != nil {
				return res, err
			}
			cfg := base()
			cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
			cfg.CipherSuites = []uint16{s.ID}
			if _, err := opt.handshake(ctx, target, cfg); err == nil {
				res.CipherSuites = append(res.CipherSuites, s.Name)
			}
		}
	}
	sort.Strings(res.CipherSuites)
	return res, nil
}

func verify(st tls.ConnectionState, sni string) string {
	if len(st.PeerCertificates) == 0 {
		return "no certificate"
	}
	opts := x509VerifyOptions(st, sni)
	if _, err := st.PeerCertificates[0].Verify(opts); err != nil {
		return err.Error()
	}
	return ""
}

func isHybrid(g tls.CurveID) bool {
	return g == tls.X25519MLKEM768 || g == tls.SecP256r1MLKEM768 || g == tls.SecP384r1MLKEM1024
}

func supportsTLS12(s *tls.CipherSuite) bool {
	for _, v := range s.SupportedVersions {
		if v == tls.VersionTLS12 {
			return true
		}
	}
	return false
}

func allSuiteIDs() []uint16 {
	var ids []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		ids = append(ids, s.ID)
	}
	return ids
}

func groupName(id tls.CurveID) string {
	switch id {
	case 0:
		return ""
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "secp256r1"
	case tls.CurveP384:
		return "secp384r1"
	case tls.CurveP521:
		return "secp521r1"
	}
	return id.String()
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}
