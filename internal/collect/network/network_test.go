package network

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/skayyyone/pqgate/internal/model"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func tlsServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	cfg.Certificates = []tls.Certificate{testCert(t)}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

var fast = Options{Timeout: 3 * time.Second, Delay: time.Millisecond}

func TestProbeTLSHybrid(t *testing.T) {
	addr := tlsServer(t, &tls.Config{})
	r, err := ProbeTLS(context.Background(), addr, fast)
	if err != nil {
		t.Fatal(err)
	}
	if r.Negotiated.Version != "TLS 1.3" || r.Negotiated.Group != "X25519MLKEM768" {
		t.Errorf("negotiated %+v, want TLS 1.3 with X25519MLKEM768", r.Negotiated)
	}
	if !contains(r.Groups, "X25519MLKEM768") || !contains(r.Groups, "X25519") {
		t.Errorf("groups %v", r.Groups)
	}
	if contains(r.Versions, "TLS 1.0") {
		t.Errorf("versions %v: Go servers refuse TLS 1.0 by default", r.Versions)
	}
	if len(r.Chain) != 1 {
		t.Errorf("chain length %d", len(r.Chain))
	}
	as := TLSAssets(r)
	var kex *model.Asset
	for _, a := range as {
		if a.Evidence[0].RuleID == "network.tls.key-exchange" {
			kex = a
		}
	}
	if kex == nil || kex.Algorithm.Quantum != model.QuantumSafe {
		t.Errorf("hybrid key exchange should be quantum-safe: %+v", kex)
	}
}

func TestProbeTLSClassicalAndLegacy(t *testing.T) {
	addr := tlsServer(t, &tls.Config{
		MinVersion:       tls.VersionTLS10,
		MaxVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	})
	r, err := ProbeTLS(context.Background(), addr, fast)
	if err != nil {
		t.Fatal(err)
	}
	if r.Negotiated.Version != "TLS 1.2" || r.Negotiated.Group != "secp256r1" {
		t.Errorf("negotiated %+v", r.Negotiated)
	}
	if contains(r.Groups, "X25519MLKEM768") {
		t.Error("a TLS 1.2 server cannot accept a hybrid group")
	}
	if len(r.CipherSuites) == 0 {
		t.Error("no TLS 1.2 suites recorded")
	}
	var kexVulnerable, legacy, cert bool
	for _, a := range TLSAssets(r) {
		switch a.Evidence[0].RuleID {
		case "network.tls.key-exchange":
			kexVulnerable = a.Algorithm.Quantum == model.QuantumVulnerable && strings.Contains(a.Evidence[0].Message, "no post-quantum")
		case "network.tls.legacy-version":
			legacy = true
		case "network.tls.certificate":
			cert = a.Algorithm.Name == "ECDSA-P-256" && a.Evidence[0].Location.Endpoint == addr
		}
	}
	if !kexVulnerable || !cert {
		t.Errorf("assets: kexVulnerable=%v cert=%v", kexVulnerable, cert)
	}
	if contains(r.Versions, "TLS 1.0") != legacy {
		t.Errorf("legacy version asset mismatch: versions %v", r.Versions)
	}
}

func TestProbeTLSErrors(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	defer ln.Close()
	if _, err := ProbeTLS(context.Background(), addr, fast); err == nil {
		t.Error("plain TCP server should fail the TLS probe")
	}
	if _, err := ProbeTLS(context.Background(), "no-port", fast); err == nil {
		t.Error("target without port should fail")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ProbeTLS(ctx, addr, fast); err == nil {
		t.Error("cancelled context should fail")
	}
}

func sshServer(t *testing.T, banner string, ki KexInit) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.WriteString(c, "a pre-banner line\r\n"+banner+"\r\n")
				_, _ = c.Write(BuildPacket(BuildKexInit(ki)))
				_, _ = bufio.NewReader(c).ReadString('\n')
			}()
		}
	}()
	return ln.Addr().String()
}

func TestProbeSSH(t *testing.T) {
	ki := KexInit{
		Kex:         []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "diffie-hellman-group1-sha1", "ext-info-s"},
		HostKey:     []string{"ssh-ed25519", "rsa-sha2-512"},
		CiphersC2S:  []string{"aes256-gcm@openssh.com"},
		CiphersS2C:  []string{"aes256-gcm@openssh.com"},
		MACsC2S:     []string{"hmac-sha2-256"},
		MACsS2C:     []string{"hmac-sha2-256"},
		Compression: []string{"none"},
	}
	addr := sshServer(t, "SSH-2.0-OpenSSH_9.9", ki)
	r, err := ProbeSSH(context.Background(), addr, "pqgate_test", fast)
	if err != nil {
		t.Fatal(err)
	}
	if r.Banner != "SSH-2.0-OpenSSH_9.9" || r.KexInit.LikelyKex() != "mlkem768x25519-sha256" {
		t.Errorf("banner %q likely kex %q", r.Banner, r.KexInit.LikelyKex())
	}
	var weak, pq bool
	for _, a := range SSHAssets(r) {
		switch a.Evidence[0].RuleID {
		case "network.ssh.weak-kex":
			weak = true
		case "network.ssh.key-exchange":
			pq = a.Algorithm.Quantum == model.QuantumSafe
		}
	}
	if !weak || !pq {
		t.Errorf("weak=%v pq=%v", weak, pq)
	}
}

func TestKexInitRoundTrip(t *testing.T) {
	in := KexInit{Kex: []string{"a", "b"}, HostKey: []string{"c"}, CiphersC2S: []string{"d"}, CiphersS2C: []string{"e"},
		MACsC2S: []string{"f"}, MACsS2C: []string{"g"}, Compression: []string{"none"}}
	pkt := BuildPacket(BuildKexInit(in))
	payload, err := ReadPacket(bytes.NewReader(pkt))
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseKexInit(payload)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(out.Kex, ",") != "a,b" || strings.Join(out.HostKey, ",") != "c" || strings.Join(out.Compression, ",") != "none" {
		t.Errorf("round trip: %+v", out)
	}
	for _, bad := range [][]byte{nil, {0, 0, 0, 1}, {0xff, 0xff, 0xff, 0xff, 4}, {0, 0, 0, 8, 4, 20, 0, 0, 0, 0, 0, 0}} {
		if p, err := ReadPacket(bytes.NewReader(bad)); err == nil {
			if _, err := ParseKexInit(p); err == nil {
				t.Errorf("malformed packet %x accepted", bad)
			}
		}
	}
}

func FuzzParseKexInit(f *testing.F) {
	f.Add(BuildKexInit(KexInit{Kex: []string{"curve25519-sha256"}, HostKey: []string{"ssh-ed25519"}}))
	f.Add([]byte{20})
	f.Fuzz(func(t *testing.T, b []byte) {
		ki, err := ParseKexInit(b)
		if err == nil {
			_ = ki.LikelyKex()
		}
		_, _ = ReadPacket(bytes.NewReader(b))
		_, _ = ReadBanner(bufio.NewReader(bytes.NewReader(b)))
	})
}

func TestSplitTarget(t *testing.T) {
	for in, ok := range map[string]bool{"example.com:443": true, "[::1]:22": true, "10.0.0.1:8443": true,
		"example.com": false, ":443": false, "host:0": false, "host:99999": false, "host:abc": false} {
		if _, _, err := SplitTarget(in); (err == nil) != ok {
			t.Errorf("SplitTarget(%q) err=%v, want ok=%v", in, err, ok)
		}
	}
}
