package cbom

import (
	"testing"

	"github.com/skayyyone/pqgate/internal/model"
)

func TestRegistryMapping(t *testing.T) {
	for in, want := range map[string]string{"P-256": "nist/P-256", "secp256k1": "secg/secp256k1",
		"Curve25519": "other/Curve25519", "brainpoolP384r1": "brainpool/brainpoolP384r1", "nope": ""} {
		if got := cdxCurve(in); got != want {
			t.Errorf("cdxCurve(%q) = %q, want %q", in, got, want)
		}
	}
	for _, c := range []struct {
		a    model.Algorithm
		want string
	}{
		{model.Algorithm{Family: "RSA", Primitive: model.PrimitiveSignature}, "RSASSA-PKCS1"},
		{model.Algorithm{Family: "RSA", Primitive: model.PrimitiveSignature, Padding: "pss"}, "RSASSA-PSS"},
		{model.Algorithm{Family: "RSA", Primitive: model.PrimitivePKE, Padding: "oaep"}, "RSAES-OAEP"},
		{model.Algorithm{Family: "RSA", Primitive: model.PrimitiveUnknown}, ""},
		{model.Algorithm{Family: "SHA-256"}, "SHA-2"},
		{model.Algorithm{Family: "ML-KEM"}, "ML-KEM"},
		{model.Algorithm{Family: "DH"}, "FFDH"},
		{model.Algorithm{Family: "X25519MLKEM768"}, ""},
	} {
		if got := cdxFamily(c.a); got != c.want {
			t.Errorf("cdxFamily(%+v) = %q, want %q", c.a, got, c.want)
		}
	}
}
