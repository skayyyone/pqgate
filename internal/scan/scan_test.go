package scan

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skayyyone/pqgate/internal/gate"
	"github.com/skayyyone/pqgate/internal/model"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func selfSignedPEM(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pqgate.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

const appPy = `from cryptography.hazmat.primitives.asymmetric import rsa, ec
import hashlib

def handshake(priv, peer):
    return priv.exchange(ec.ECDH(), peer)

def sign_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)

def etag(body):
    return hashlib.md5(body).hexdigest()

def legacy():
    # pqgate:ignore py.cryptography.rsa.generate -- interop with vendor X until 2027
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)

def noreason():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)  # pqgate:ignore
`

func findingsAt(rep *model.Report, path string, line int) []*model.Finding {
	var out []*model.Finding
	for _, f := range rep.Findings {
		if f.Evidence.Location.Path == path && f.Evidence.Location.Line == line {
			out = append(out, f)
		}
	}
	return out
}

func one(t *testing.T, rep *model.Report, path string, line int) *model.Finding {
	t.Helper()
	fs := findingsAt(rep, path, line)
	if len(fs) != 1 {
		t.Fatalf("%s:%d: want 1 finding, got %d", path, line, len(fs))
	}
	return fs[0]
}

func TestPipeline(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/crypto.py":           appPy,
		"tests/test_crypto.py":    "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n",
		"deploy/nginx.conf":       "server {\n  ssl_protocols TLSv1 TLSv1.2;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n",
		"certs/server.pem":        selfSignedPEM(t),
		"web/package-lock.json":   `{"lockfileVersion":3,"packages":{"":{"name":"web"},"node_modules/node-forge":{"version":"1.3.1"}}}`,
		"node_modules/x/index.js": `require("crypto").createHash("md5")`,
	})
	rep, err := Run(context.Background(), testOptions(t, dir))
	if err != nil {
		t.Fatal(err)
	}

	ecdh := one(t, rep, "app/crypto.py", 5)
	if ecdh.Severity != model.SeverityHigh || !ecdh.Gating {
		t.Errorf("ECDH: severity %s gating %v, want high gating", ecdh.Severity, ecdh.Gating)
	}
	rsaSig := one(t, rep, "app/crypto.py", 8)
	if rsaSig.Algorithm.Name != "RSA-3072" || rsaSig.Severity != model.SeverityMedium || rsaSig.Gating {
		t.Errorf("RSA-3072: %s %s gating=%v", rsaSig.Algorithm.Name, rsaSig.Severity, rsaSig.Gating)
	}
	if rsaSig.Fix == nil || !strings.Contains(rsaSig.Fix.Example, "mldsa") {
		t.Errorf("RSA-3072: want a Python ML-DSA fix example, got %+v", rsaSig.Fix)
	}
	md5 := one(t, rep, "app/crypto.py", 11)
	if md5.Evidence.Context != model.ContextNonSecurity || md5.Severity != model.SeverityInfo {
		t.Errorf("etag md5: context %s severity %s", md5.Evidence.Context, md5.Severity)
	}
	sup := one(t, rep, "app/crypto.py", 15)
	if sup.Suppressed == nil || sup.Suppressed.Reason != "interop with vendor X until 2027" || sup.Gating {
		t.Errorf("suppression not applied: %+v", sup.Suppressed)
	}
	nr := one(t, rep, "app/crypto.py", 18)
	if nr.Suppressed != nil || !nr.Gating {
		t.Error("suppression without a reason must not be honoured")
	}
	var sawDiag bool
	for _, d := range rep.Diagnostics {
		sawDiag = sawDiag || strings.Contains(d.Message, "without a reason")
	}
	if !sawDiag {
		t.Error("missing diagnostic for reasonless suppression")
	}
	tst := one(t, rep, "tests/test_crypto.py", 2)
	if tst.Evidence.Context != model.ContextTest || tst.Gating || tst.Severity != model.SeverityHigh {
		t.Errorf("test finding: context %s gating %v severity %s", tst.Evidence.Context, tst.Gating, tst.Severity)
	}
	if len(findingsAt(rep, "node_modules/x/index.js", 1)) != 0 {
		t.Error("node_modules must be skipped")
	}
	if fs := findingsAt(rep, "deploy/nginx.conf", 2); len(fs) != 1 || fs[0].Algorithm.Family != "TLS-Legacy" {
		t.Errorf("nginx legacy protocol: %+v", fs)
	}
	var hybrid, x25519 bool
	for _, f := range findingsAt(rep, "deploy/nginx.conf", 3) {
		hybrid = hybrid || f.Algorithm.Name == "X25519MLKEM768"
		x25519 = x25519 || f.Algorithm.Name == "X25519"
	}
	if !x25519 {
		t.Error("nginx: X25519 group not reported")
	}
	for _, f := range findingsAt(rep, "deploy/nginx.conf", 3) {
		if f.Algorithm.Name == "X25519" && (f.Severity != model.SeverityLow || f.Gating) {
			t.Errorf("X25519 next to a hybrid group is a fallback: severity %s gating %v", f.Severity, f.Gating)
		}
	}
	if hybrid {
		for _, f := range findingsAt(rep, "deploy/nginx.conf", 3) {
			if f.Algorithm.Name == "X25519MLKEM768" && f.Severity > model.SeverityInfo {
				t.Errorf("hybrid PQ group should not be a problem, got %s", f.Severity)
			}
		}
	}
	var cert, forge bool
	for _, a := range rep.Assets {
		cert = cert || (a.Kind == model.AssetCertificate && a.Certificate != nil)
		forge = forge || (a.Kind == model.AssetLibrary && a.Library != nil && strings.Contains(a.ID, "node-forge@1.3.1"))
	}
	if !cert || !forge {
		t.Errorf("assets: certificate=%v node-forge library=%v", cert, forge)
	}
	if rep.Stats.Gating != 3 {
		t.Errorf("gating = %d, want 3 (ECDH, reasonless RSA-1024, TLSv1)", rep.Stats.Gating)
		for _, f := range rep.Findings {
			if f.Gating {
				t.Logf("  gating: %s %s %s", f.Evidence.Location, f.Algorithm.Name, f.Severity)
			}
		}
	}

	// A baseline accepts everything; inserting lines must not change fingerprints.
	b := gate.NewBaseline(rep, "accepted")
	opt := testOptions(t, dir)
	opt.Baseline = b
	shifted := "# a new header comment\n\n" + appPy
	if err := os.WriteFile(filepath.Join(dir, "app", "crypto.py"), []byte(shifted), 0o644); err != nil {
		t.Fatal(err)
	}
	rep2, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Stats.Gating != 0 {
		for _, f := range rep2.Findings {
			if f.Gating {
				t.Errorf("after line shift, still gating: %s %s fp=%s", f.Evidence.Location, f.Algorithm.Name, f.Fingerprint)
			}
		}
	}

	// A genuinely new finding still fails the gate.
	added := shifted + "\ndef more(priv, peer):\n    return priv.exchange(ec.ECDH(), peer)\n"
	if err := os.WriteFile(filepath.Join(dir, "app", "crypto.py"), []byte(added), 0o644); err != nil {
		t.Fatal(err)
	}
	rep3, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if rep3.Stats.Gating != 1 {
		t.Errorf("new ECDH call: gating = %d, want 1", rep3.Stats.Gating)
	}
}

func TestGateTestsAndFailOn(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"tests/test_crypto.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n",
		"src/sig.py":           "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
	})
	for _, tc := range []struct {
		name      string
		gateTests bool
		failOn    model.Severity
		want      int
	}{
		{"default", false, model.SeverityHigh, 0},
		{"gate-tests", true, model.SeverityHigh, 1},
		{"fail-on medium", false, model.SeverityMedium, 1},
		{"fail-on none", true, model.SeverityNone, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := testOptions(t, dir)
			opt.GateTests, opt.FailOn = tc.gateTests, tc.failOn
			rep, err := Run(context.Background(), opt)
			if err != nil {
				t.Fatal(err)
			}
			if rep.Stats.Gating != tc.want {
				t.Errorf("gating = %d, want %d", rep.Stats.Gating, tc.want)
			}
		})
	}
}

func TestDeterministic(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "rules")
	var prev []string
	for i := 0; i < 3; i++ {
		opt := testOptions(t, root)
		opt.Workers = 1 + i*3
		rep, err := Run(context.Background(), opt)
		if err != nil {
			t.Fatal(err)
		}
		var cur []string
		for _, f := range rep.Findings {
			cur = append(cur, f.Fingerprint+" "+f.Evidence.Location.String())
		}
		if prev != nil && strings.Join(prev, "\n") != strings.Join(cur, "\n") {
			t.Fatal("findings differ between runs with different worker counts")
		}
		prev = cur
	}
}

func TestHandBuiltHybrid(t *testing.T) {
	dir := writeTree(t, map[string]string{"kex.py": `from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

def hybrid():
    pq = mlkem.MLKEM768PrivateKey.generate()
    classical = x25519.X25519PrivateKey.generate()
    return pq, classical

def classical_only():
    return x25519.X25519PrivateKey.generate()
`})
	rep, err := Run(context.Background(), testOptions(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	if f := one(t, rep, "kex.py", 5); f.Severity != model.SeverityLow || f.Gating {
		t.Errorf("X25519 inside a hybrid: %s gating=%v", f.Severity, f.Gating)
	}
	if f := one(t, rep, "kex.py", 9); f.Severity != model.SeverityHigh || !f.Gating {
		t.Errorf("standalone X25519: %s gating=%v", f.Severity, f.Gating)
	}
}
