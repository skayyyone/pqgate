package config

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/skayyyone/pqgate/internal/model"
)

func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func names(m Material) []string {
	var out []string
	for _, a := range m.Assets {
		out = append(out, string(a.Kind)+":"+a.Algorithm.Name)
	}
	return out
}

func noSecrets(t *testing.T, m Material, secrets ...[]byte) {
	t.Helper()
	js, err := json.Marshal(m.Assets)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secrets {
		for _, enc := range []string{base64.StdEncoding.EncodeToString(s), base64.RawURLEncoding.EncodeToString(s)} {
			if len(enc) > 16 && strings.Contains(string(js), enc[:16]) {
				t.Fatal("key material leaked into results")
			}
		}
	}
}

func TestCertificateAndKeys(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "api.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), DNSNames: []string{"api.example.test"}}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rk.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ek)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	edDER, _ := x509.MarshalPKIXPublicKey(edPub)
	rsaPKCS1 := x509.MarshalPKCS1PrivateKey(rk)

	var data []byte
	data = append(data, "# bundle\n"...)
	data = append(data, pemBlock("CERTIFICATE", certDER)...)
	data = append(data, pemBlock("PRIVATE KEY", ecDER)...)
	data = append(data, pemBlock("PUBLIC KEY", edDER)...)
	data = append(data, pemBlock("RSA PRIVATE KEY", rsaPKCS1)...)

	m := ScanMaterial("certs/bundle.pem", data, model.ContextProduction)
	got := strings.Join(names(m), ",")
	want := "certificate:RSA-2048,related-crypto-material:ECDSA-P-256,related-crypto-material:Ed25519,related-crypto-material:RSA-2048"
	if !strings.Contains(got, "certificate:") || len(m.Assets) != 4 {
		t.Fatalf("assets: %s (want %s)", got, want)
	}
	cert := m.Assets[0]
	if cert.Certificate == nil || cert.Certificate.Subject == "" || !strings.Contains(cert.Certificate.Subject, "api.example.test") {
		t.Errorf("certificate info: %+v", cert.Certificate)
	}
	if cert.Evidence[0].Location.Line != 2 {
		t.Errorf("certificate line = %d, want 2", cert.Evidence[0].Location.Line)
	}
	var priv int
	for _, a := range m.Assets {
		if a.Key != nil && a.Key.Type == "private-key" {
			priv++
			if !strings.Contains(a.Evidence[0].Message, "private key committed") {
				t.Errorf("private key message: %q", a.Evidence[0].Message)
			}
		}
	}
	if priv != 2 {
		t.Errorf("private keys = %d, want 2", priv)
	}
	noSecrets(t, m, ecDER, rsaPKCS1, rk.D.Bytes())
}

func TestPQPublicKeyByOID(t *testing.T) {
	type spki struct {
		Alg struct{ Algorithm asn1.ObjectIdentifier }
		Key asn1.BitString
	}
	var s spki
	s.Alg.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19} // ML-DSA-87
	raw := make([]byte, 2592)
	_, _ = rand.Read(raw)
	s.Key = asn1.BitString{Bytes: raw, BitLength: len(raw) * 8}
	der, err := asn1.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	m := ScanMaterial("keys/pq.pub.pem", pemBlock("PUBLIC KEY", der), model.ContextProduction)
	if len(m.Assets) != 1 || m.Assets[0].Algorithm.Name != "ML-DSA-87" || m.Assets[0].Algorithm.Quantum != model.QuantumSafe {
		t.Fatalf("ML-DSA-87 key: %v", names(m))
	}
}

func TestSSHAndJWKS(t *testing.T) {
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	blob := sshBlob("ssh-ed25519", edPub)
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " dev@laptop\n"
	m := ScanMaterial("deploy/authorized_keys", []byte("# keys\n"+line), model.ContextProduction)
	if len(m.Assets) != 1 || m.Assets[0].Algorithm.Name != "Ed25519" || m.Assets[0].Evidence[0].Location.Line != 2 {
		t.Fatalf("ssh key: %v", names(m))
	}

	n := make([]byte, 256)
	n[0] = 0xc1
	jwks := `{"keys":[
	  {"kty":"RSA","kid":"a","alg":"RS256","n":"` + base64.RawURLEncoding.EncodeToString(n) + `","e":"AQAB"},
	  {"kty":"EC","kid":"b","crv":"P-384","x":"AA","y":"AA"},
	  {"kty":"OKP","kid":"c","crv":"Ed25519","x":"AA"}
	]}`
	m = ScanMaterial("public/jwks.json", []byte(jwks), model.ContextProduction)
	got := strings.Join(names(m), ",")
	for _, w := range []string{"RSA-2048", "P-384", "Ed25519"} {
		if !strings.Contains(got, w) {
			t.Errorf("jwks: missing %s in %s", w, got)
		}
	}
}

func sshBlob(typ string, key []byte) []byte {
	var b []byte
	for _, part := range [][]byte{[]byte(typ), key} {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(part)))
		b = append(b, l[:]...)
		b = append(b, part...)
	}
	return b
}

func TestGarbageIsHarmless(t *testing.T) {
	for _, in := range []string{"", "-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n",
		"{\"keys\": 5}", "ssh-rsa !!!", "\x30\x82\xff\xff", "[1,2,3]"} {
		m := ScanMaterial("x.pem", []byte(in), model.ContextProduction)
		_ = m
	}
}

func TestServerConfig(t *testing.T) {
	nginx := "ssl_protocols TLSv1.2 TLSv1.3;\n# ssl_ecdh_curve secp384r1;\nssl_ecdh_curve X25519:prime256v1;\n"
	as := ScanServerConfig("etc/nginx/nginx.conf", []byte(nginx), model.ContextProduction)
	var got []string
	for _, a := range as {
		got = append(got, a.Algorithm.Name)
		if a.Evidence[0].Location.Line != 3 {
			t.Errorf("%s: line %d, want 3 (comments are ignored)", a.Algorithm.Name, a.Evidence[0].Location.Line)
		}
	}
	if strings.Join(got, ",") != "X25519,ECDH-P-256" {
		t.Errorf("nginx groups: %v", got)
	}

	sshd := "KexAlgorithms mlkem768x25519-sha256,-diffie-hellman-group1-sha1,curve25519-sha256\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n"
	as = ScanServerConfig("etc/ssh/sshd_config", []byte(sshd), model.ContextProduction)
	got = nil
	fallback := 0
	for _, a := range as {
		got = append(got, a.Algorithm.Name)
		if a.Evidence[0].Params[model.ParamFallback] != "" {
			fallback++
		}
	}
	joined := strings.Join(got, ",")
	if strings.Contains(joined, "group1") || strings.Contains(joined, "DH-1024") {
		t.Errorf("removed algorithm reported as enabled: %s", joined)
	}
	if len(as) != 4 || fallback != 1 {
		t.Errorf("sshd: %s (fallbacks %d, want 1)", joined, fallback)
	}

	apache := "SSLProtocol all -SSLv3 +TLSv1.1\n"
	as = ScanServerConfig("conf/ssl.conf", []byte(apache), model.ContextProduction)
	if len(as) != 1 || as[0].Algorithm.Name != "TLSv1.1" {
		var n []string
		for _, a := range as {
			n = append(n, a.Algorithm.Name)
		}
		t.Errorf("apache: %v", n)
	}
}
