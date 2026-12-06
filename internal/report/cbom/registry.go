package cbom

import (
	"strings"

	"github.com/skayyyone/pqgate/internal/model"
)

//go:generate go run ../../../scripts/gencdxregistry.go

var familyAliases = map[string]string{
	"SHA-224": "SHA-2", "SHA-256": "SHA-2", "SHA-384": "SHA-2", "SHA-512": "SHA-2", "SHA-512/224": "SHA-2", "SHA-512/256": "SHA-2",
	"SHA3-224": "SHA-3", "SHA3-256": "SHA-3", "SHA3-384": "SHA-3", "SHA3-512": "SHA-3", "SHAKE128": "SHA-3", "SHAKE256": "SHA-3",
	"DH": "FFDH", "Camellia": "CAMELLIA", "ChaCha20-Poly1305": "ChaCha20", "BLAKE2b": "BLAKE2", "BLAKE2s": "BLAKE2",
	"RIPEMD-160": "RIPEMD", "FN-DSA": "Falcon",
}

// cdxFamily maps a pqgate family to the CycloneDX 1.7 algorithmFamily
// registry, or "" when the registry has no matching entry.
func cdxFamily(a model.Algorithm) string {
	if a.Family == "RSA" {
		switch {
		case a.Primitive == model.PrimitiveSignature && strings.EqualFold(a.Padding, "pss"):
			return "RSASSA-PSS"
		case a.Primitive == model.PrimitiveSignature:
			return "RSASSA-PKCS1"
		case strings.EqualFold(a.Padding, "oaep"):
			return "RSAES-OAEP"
		case a.Primitive == model.PrimitivePKE:
			return "RSAES-PKCS1"
		}
		return ""
	}
	if cdxFamilies[a.Family] {
		return a.Family
	}
	if f, ok := familyAliases[a.Family]; ok && cdxFamilies[f] {
		return f
	}
	return ""
}

var curvePrefixPreference = []string{"nist/", "secg/", "brainpool/", "other/"}

// cdxCurve maps a curve name to the CycloneDX 1.7 ellipticCurve registry
// ("nist/P-256", "other/Curve25519"), or "" when it is not listed.
func cdxCurve(name string) string {
	var match []string
	for _, c := range cdxCurves {
		if i := strings.LastIndexByte(c, '/'); i >= 0 && strings.EqualFold(c[i+1:], name) {
			match = append(match, c)
		} else if strings.EqualFold(c, name) {
			return c
		}
	}
	for _, p := range curvePrefixPreference {
		for _, m := range match {
			if strings.HasPrefix(m, p) {
				return m
			}
		}
	}
	if len(match) > 0 {
		return match[0]
	}
	return ""
}
