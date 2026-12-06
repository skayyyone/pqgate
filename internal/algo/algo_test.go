package algo

import (
	"testing"

	"github.com/skayyyone/pqgate/internal/model"
)

func TestResolveAndBuild(t *testing.T) {
	cases := []struct {
		in       string
		spec     Spec
		wantName string
		quantum  model.QuantumStatus
		bits     int
		level    int
	}{
		{"RS256", Spec{}, "RSA", model.QuantumVulnerable, 0, 0},
		{"RSA", Spec{KeySize: 2048}, "RSA-2048", model.QuantumVulnerable, 112, 0},
		{"rsa", Spec{KeySize: 1024}, "RSA-1024", model.ClassicallyBroken, 80, 0},
		{"RSA", Spec{KeySize: 3072}, "RSA-3072", model.QuantumVulnerable, 128, 0},
		{"ES256", Spec{}, "ECDSA-P-256", model.QuantumVulnerable, 128, 0},
		{"ecdh-sha2-nistp384", Spec{}, "ECDH-P-384", model.QuantumVulnerable, 192, 0},
		{"X25519", Spec{}, "X25519", model.QuantumVulnerable, 128, 0},
		{"Ed25519", Spec{}, "Ed25519", model.QuantumVulnerable, 128, 0},
		{"ssh-ed25519", Spec{}, "Ed25519", model.QuantumVulnerable, 128, 0},
		{"ML-KEM-768", Spec{}, "ML-KEM-768", model.QuantumSafe, 192, 3},
		{"MLKem1024", Spec{}, "ML-KEM-1024", model.QuantumSafe, 256, 5},
		{"ml_dsa_87", Spec{}, "ML-DSA-87", model.QuantumSafe, 256, 5},
		{"SlhDsaSha2_128s", Spec{}, "SLH-DSA-SHA2-128s", model.QuantumSafe, 128, 1},
		{"X25519MLKEM768", Spec{}, "X25519MLKEM768", model.QuantumSafe, 128, 3},
		{"mlkem768x25519-sha256", Spec{}, "mlkem768x25519-sha256", model.QuantumSafe, 128, 3},
		{"aes-128-ecb", Spec{}, "AES-128-ECB", model.ClassicallyBroken, 128, 0},
		{"aes-256-gcm", Spec{}, "AES-256-GCM", model.QuantumSafe, 256, 0},
		{"md5", Spec{}, "MD5", model.ClassicallyBroken, 1, 0},
		{"SHA1", Spec{}, "SHA-1", model.ClassicallyBroken, 1, 0},
		{"sha3_256", Spec{}, "SHA3-256", model.QuantumSafe, 128, 0},
		{"des-ede3-cbc", Spec{}, "3DES-CBC", model.ClassicallyBroken, 112, 0},
		{"diffie-hellman-group14-sha256", Spec{}, "DH-2048", model.QuantumVulnerable, 112, 0},
		{"ffdhe3072", Spec{}, "DH-3072", model.QuantumVulnerable, 128, 0},
		{"SHA256withECDSA", Spec{}, "ECDSA", model.QuantumVulnerable, 0, 0},
		{"2.16.840.1.101.3.4.3.18", Spec{}, "ML-DSA-65", model.QuantumSafe, 192, 3},
		{"1.2.840.113549.1.1.11", Spec{}, "RSA", model.QuantumVulnerable, 0, 0},
	}
	for _, c := range cases {
		s, ok := Resolve(c.in)
		if !ok {
			t.Errorf("Resolve(%q): not found", c.in)
			continue
		}
		if c.spec.KeySize != 0 {
			s.KeySize = c.spec.KeySize
		}
		a, err := Build(s)
		if err != nil {
			t.Errorf("Build(%q): %v", c.in, err)
			continue
		}
		if a.Name != c.wantName || a.Quantum != c.quantum || a.ClassicalBits != c.bits || a.QuantumLevel != c.level {
			t.Errorf("%q => name=%s quantum=%s bits=%d level=%d; want %s %s %d %d",
				c.in, a.Name, a.Quantum, a.ClassicalBits, a.QuantumLevel, c.wantName, c.quantum, c.bits, c.level)
		}
	}
}

func TestCurves(t *testing.T) {
	for in, want := range map[string]string{
		"prime256v1": "P-256", "secp256r1": "P-256", "nistP256": "P-256", "P-256": "P-256",
		"SECP384R1": "P-384", "secp521r1": "P-521", "1.2.840.10045.3.1.7": "P-256", "secp256k1": "secp256k1",
	} {
		c, ok := LookupCurve(in)
		if !ok || c.Name != want {
			t.Errorf("LookupCurve(%q) = %v,%v want %s", in, c.Name, ok, want)
		}
	}
	if _, ok := LookupCurve("not-a-curve"); ok {
		t.Error("unexpected curve")
	}
}

func TestUnknown(t *testing.T) {
	if _, ok := Resolve("totally-made-up"); ok {
		t.Error("made-up name resolved")
	}
	if _, err := Build(Spec{Family: "nope"}); err == nil {
		t.Error("expected error for unknown family")
	}
}

func TestIFCStrength(t *testing.T) {
	for bits, want := range map[int]int{0: 0, 512: 1, 1024: 80, 2048: 112, 3072: 128, 4096: 128, 7680: 192, 15360: 256} {
		if got := IFCStrength(bits); got != want {
			t.Errorf("IFCStrength(%d)=%d want %d", bits, got, want)
		}
	}
}

func TestTransformations(t *testing.T) {
	for in, want := range map[string]string{
		"AES/GCM/NoPadding":                     "AES-GCM",
		"AES/ECB/PKCS7Padding":                  "AES-ECB",
		"RSA/ECB/OAEPWithSHA-256AndMGF1Padding": "RSA",
		"DESede/CBC/PKCS5Padding":               "3DES-CBC",
	} {
		s, ok := Resolve(in)
		if !ok {
			t.Errorf("%s: not resolved", in)
			continue
		}
		a, err := Build(s)
		if err != nil || a.Name != want {
			t.Errorf("%s => %q, %v; want %q", in, a.Name, err, want)
		}
	}
	s, _ := Resolve("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
	if s.Padding != "OAEP" || s.Mode != "" {
		t.Errorf("RSA transformation: padding=%q mode=%q", s.Padding, s.Mode)
	}
	if _, ok := Resolve("Nope/GCM/NoPadding"); ok {
		t.Error("unknown transformation resolved")
	}
}

func TestCanonicalRoundTrip(t *testing.T) {
	for _, name := range []string{"RSA-2048", "RSA-1024", "DSA-3072", "DH-2048", "ECDSA-P-384", "ECDH-P-256",
		"EC-secp256k1", "AES-128-GCM", "AES-256", "AES-ECB", "3DES-CBC", "ML-KEM-768", "ML-DSA-87", "X25519", "Ed25519"} {
		s, ok := Resolve(name)
		if !ok {
			t.Errorf("%s: not resolved", name)
			continue
		}
		a, err := Build(s)
		if err != nil || a.Name != name {
			t.Errorf("%s: round-trips to %q (%v)", name, a.Name, err)
		}
	}
	for _, bad := range []string{"RSA-abc", "RSA-12", "AES-GCM-ECB", "ECDSA-P-999"} {
		if s, ok := Resolve(bad); ok {
			a, _ := Build(s)
			t.Errorf("%s: unexpectedly resolved to %s", bad, a.Name)
		}
	}
}
