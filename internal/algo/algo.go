// Package algo is pqgate's algorithm vocabulary: it maps every spelling
// that libraries, protocols and standards use for an algorithm onto one
// canonical description, and computes security strength and quantum status.
//
// The tables are Go code (not YAML) so that the compiler and unit tests
// check every entry.
package algo

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/skayyyone/pqgate/internal/model"
)

// Spec is what an alias tells us about an algorithm.
type Spec struct {
	Family    string
	Primitive model.Primitive
	Curve     string
	KeySize   int
	ParamSet  string
	Hash      string
	Padding   string
	Mode      string
	OID       string
}

// Curve describes a named elliptic curve.
type Curve struct {
	Name     string
	Bits     int
	Security int
	// Family hint for curves that pin one algorithm (Ed25519 = EdDSA).
	Family string
}

var curves = []struct {
	c       Curve
	aliases []string
}{
	{Curve{Name: "P-192", Bits: 192, Security: 96}, []string{"secp192r1", "prime192v1", "nistp192", "1.2.840.10045.3.1.1"}},
	{Curve{Name: "P-224", Bits: 224, Security: 112}, []string{"secp224r1", "nistp224", "1.3.132.0.33"}},
	{Curve{Name: "P-256", Bits: 256, Security: 128}, []string{"secp256r1", "prime256v1", "nistp256", "p256", "ecc_nist_p256", "1.2.840.10045.3.1.7"}},
	{Curve{Name: "P-384", Bits: 384, Security: 192}, []string{"secp384r1", "nistp384", "p384", "ecc_nist_p384", "1.3.132.0.34"}},
	{Curve{Name: "P-521", Bits: 521, Security: 256}, []string{"secp521r1", "nistp521", "p521", "ecc_nist_p521", "1.3.132.0.35"}},
	{Curve{Name: "secp256k1", Bits: 256, Security: 128}, []string{"secp256k1", "1.3.132.0.10"}},
	{Curve{Name: "brainpoolP256r1", Bits: 256, Security: 128}, []string{"brainpoolp256r1", "brainpoolp256t1"}},
	{Curve{Name: "brainpoolP384r1", Bits: 384, Security: 192}, []string{"brainpoolp384r1", "brainpoolp384t1"}},
	{Curve{Name: "brainpoolP512r1", Bits: 512, Security: 256}, []string{"brainpoolp512r1", "brainpoolp512t1"}},
	{Curve{Name: "Curve25519", Bits: 255, Security: 128}, []string{"curve25519", "x25519", "25519"}},
	{Curve{Name: "Curve448", Bits: 448, Security: 224}, []string{"curve448", "x448", "448"}},
	{Curve{Name: "Ed25519", Bits: 255, Security: 128, Family: "EdDSA"}, []string{"ed25519", "1.3.101.112"}},
	{Curve{Name: "Ed448", Bits: 448, Security: 224, Family: "EdDSA"}, []string{"ed448", "1.3.101.113"}},
}

var curveIndex = map[string]Curve{}

// Family describes an algorithm family.
type Family struct {
	Name      string
	Primitive model.Primitive
	Quantum   model.QuantumStatus
	// Strength computes classical security bits from a spec (0 = unknown).
	Strength func(s Spec) int
	// PQLevel is the NIST PQC security category (1-5), 0 if not PQC.
	PQLevel func(s Spec) int
	Hybrid  bool
}

func ifcStrength(s Spec) int { return IFCStrength(s.KeySize) }

// IFCStrength is the NIST SP 800-57 Part 1 strength for RSA / finite-field
// DH / DSA moduli.
func IFCStrength(bits int) int {
	switch {
	case bits <= 0:
		return 0
	case bits >= 15360:
		return 256
	case bits >= 7680:
		return 192
	case bits >= 3072:
		return 128
	case bits >= 2048:
		return 112
	case bits >= 1024:
		return 80
	default:
		return 1 // known but trivially weak
	}
}

func eccStrength(s Spec) int {
	if c, ok := LookupCurve(s.Curve); ok {
		return c.Security
	}
	if s.KeySize > 0 {
		return s.KeySize / 2
	}
	return 0
}

func fixed(n int) func(Spec) int { return func(Spec) int { return n } }

func keyBits(s Spec) int { return s.KeySize }

func paramLevel(levels map[string]int) func(Spec) int {
	return func(s Spec) int { return levels[strings.ToUpper(s.ParamSet)] }
}

var families = map[string]Family{}

func addFamily(f Family) { families[f.Name] = f }

func init() {
	for _, c := range curves {
		curveIndex[norm(c.c.Name)] = c.c
		for _, a := range c.aliases {
			curveIndex[norm(a)] = c.c
		}
	}
	qv := model.QuantumVulnerable
	qs := model.QuantumSafe
	cb := model.ClassicallyBroken
	// Quantum-vulnerable public-key algorithms (Shor).
	addFamily(Family{Name: "RSA", Primitive: model.PrimitiveSignature, Quantum: qv, Strength: ifcStrength})
	addFamily(Family{Name: "DSA", Primitive: model.PrimitiveSignature, Quantum: qv, Strength: ifcStrength})
	addFamily(Family{Name: "DH", Primitive: model.PrimitiveKeyAgree, Quantum: qv, Strength: ifcStrength})
	addFamily(Family{Name: "ECDSA", Primitive: model.PrimitiveSignature, Quantum: qv, Strength: eccStrength})
	addFamily(Family{Name: "ECDH", Primitive: model.PrimitiveKeyAgree, Quantum: qv, Strength: eccStrength})
	addFamily(Family{Name: "EdDSA", Primitive: model.PrimitiveSignature, Quantum: qv, Strength: eccStrength})
	addFamily(Family{Name: "ECIES", Primitive: model.PrimitivePKE, Quantum: qv, Strength: eccStrength})
	addFamily(Family{Name: "EC", Primitive: model.PrimitiveUnknown, Quantum: qv, Strength: eccStrength})
	addFamily(Family{Name: "ElGamal", Primitive: model.PrimitivePKE, Quantum: qv, Strength: ifcStrength})
	addFamily(Family{Name: "SM2", Primitive: model.PrimitiveSignature, Quantum: qv, Strength: fixed(128)})

	// NIST PQC standards.
	addFamily(Family{Name: "ML-KEM", Primitive: model.PrimitiveKEM, Quantum: qs,
		Strength: paramLevel(map[string]int{"512": 128, "768": 192, "1024": 256}),
		PQLevel:  paramLevel(map[string]int{"512": 1, "768": 3, "1024": 5})})
	addFamily(Family{Name: "ML-DSA", Primitive: model.PrimitiveSignature, Quantum: qs,
		Strength: paramLevel(map[string]int{"44": 128, "65": 192, "87": 256}),
		PQLevel:  paramLevel(map[string]int{"44": 2, "65": 3, "87": 5})})
	addFamily(Family{Name: "SLH-DSA", Primitive: model.PrimitiveSignature, Quantum: qs,
		Strength: func(s Spec) int { return slhLevel(s.ParamSet, true) },
		PQLevel:  func(s Spec) int { return slhLevel(s.ParamSet, false) }})
	addFamily(Family{Name: "FN-DSA", Primitive: model.PrimitiveSignature, Quantum: qs,
		Strength: paramLevel(map[string]int{"512": 128, "1024": 256}),
		PQLevel:  paramLevel(map[string]int{"512": 1, "1024": 5})})
	addFamily(Family{Name: "LMS", Primitive: model.PrimitiveSignature, Quantum: qs, Strength: fixed(128)})
	addFamily(Family{Name: "XMSS", Primitive: model.PrimitiveSignature, Quantum: qs, Strength: fixed(128)})
	addFamily(Family{Name: "HQC", Primitive: model.PrimitiveKEM, Quantum: qs})
	addFamily(Family{Name: "FrodoKEM", Primitive: model.PrimitiveKEM, Quantum: qs})
	addFamily(Family{Name: "Classic-McEliece", Primitive: model.PrimitiveKEM, Quantum: qs})
	addFamily(Family{Name: "NTRU-Prime", Primitive: model.PrimitiveKEM, Quantum: qs})

	// PQ/T hybrids (quantum-safe as long as one component is).
	addFamily(Family{Name: "X25519MLKEM768", Primitive: model.PrimitiveKEM, Quantum: qs, Hybrid: true, Strength: fixed(128), PQLevel: fixed(3)})
	addFamily(Family{Name: "SecP256r1MLKEM768", Primitive: model.PrimitiveKEM, Quantum: qs, Hybrid: true, Strength: fixed(128), PQLevel: fixed(3)})
	addFamily(Family{Name: "SecP384r1MLKEM1024", Primitive: model.PrimitiveKEM, Quantum: qs, Hybrid: true, Strength: fixed(192), PQLevel: fixed(5)})
	addFamily(Family{Name: "X25519Kyber768Draft00", Primitive: model.PrimitiveKEM, Quantum: qs, Hybrid: true, Strength: fixed(128), PQLevel: fixed(3)})
	addFamily(Family{Name: "mlkem768x25519-sha256", Primitive: model.PrimitiveKEM, Quantum: qs, Hybrid: true, Strength: fixed(128), PQLevel: fixed(3)})
	addFamily(Family{Name: "sntrup761x25519-sha512", Primitive: model.PrimitiveKEM, Quantum: qs, Hybrid: true, Strength: fixed(128), PQLevel: fixed(1)})

	// Symmetric ciphers.
	addFamily(Family{Name: "AES", Primitive: model.PrimitiveBlockCipher, Quantum: qs, Strength: keyBits})
	addFamily(Family{Name: "ChaCha20", Primitive: model.PrimitiveStreamCipher, Quantum: qs, Strength: fixed(256)})
	addFamily(Family{Name: "ChaCha20-Poly1305", Primitive: model.PrimitiveAE, Quantum: qs, Strength: fixed(256)})
	addFamily(Family{Name: "Camellia", Primitive: model.PrimitiveBlockCipher, Quantum: qs, Strength: keyBits})
	addFamily(Family{Name: "3DES", Primitive: model.PrimitiveBlockCipher, Quantum: cb, Strength: fixed(112)})
	addFamily(Family{Name: "DES", Primitive: model.PrimitiveBlockCipher, Quantum: cb, Strength: fixed(56)})
	addFamily(Family{Name: "RC4", Primitive: model.PrimitiveStreamCipher, Quantum: cb, Strength: fixed(1)})
	addFamily(Family{Name: "RC2", Primitive: model.PrimitiveBlockCipher, Quantum: cb, Strength: fixed(1)})
	addFamily(Family{Name: "Blowfish", Primitive: model.PrimitiveBlockCipher, Quantum: cb, Strength: fixed(64)})

	// Hashes (strength = collision resistance).
	addFamily(Family{Name: "MD4", Primitive: model.PrimitiveHash, Quantum: cb, Strength: fixed(1)})
	addFamily(Family{Name: "MD5", Primitive: model.PrimitiveHash, Quantum: cb, Strength: fixed(1)})
	addFamily(Family{Name: "SHA-1", Primitive: model.PrimitiveHash, Quantum: cb, Strength: fixed(1)})
	addFamily(Family{Name: "RIPEMD-160", Primitive: model.PrimitiveHash, Quantum: qs, Strength: fixed(80)})
	addFamily(Family{Name: "SHA-224", Primitive: model.PrimitiveHash, Quantum: qs, Strength: fixed(112)})
	addFamily(Family{Name: "SHA-256", Primitive: model.PrimitiveHash, Quantum: qs, Strength: fixed(128)})
	addFamily(Family{Name: "SHA-384", Primitive: model.PrimitiveHash, Quantum: qs, Strength: fixed(192)})
	addFamily(Family{Name: "SHA-512", Primitive: model.PrimitiveHash, Quantum: qs, Strength: fixed(256)})
	addFamily(Family{Name: "SHA-512/256", Primitive: model.PrimitiveHash, Quantum: qs, Strength: fixed(128)})
	addFamily(Family{Name: "SHA3-224", Primitive: model.PrimitiveHash, Quantum: qs, Strength: fixed(112)})
	addFamily(Family{Name: "SHA3-256", Primitive: model.PrimitiveHash, Quantum: qs, Strength: fixed(128)})
	addFamily(Family{Name: "SHA3-384", Primitive: model.PrimitiveHash, Quantum: qs, Strength: fixed(192)})
	addFamily(Family{Name: "SHA3-512", Primitive: model.PrimitiveHash, Quantum: qs, Strength: fixed(256)})
	addFamily(Family{Name: "SHAKE128", Primitive: model.PrimitiveXOF, Quantum: qs, Strength: fixed(128)})
	addFamily(Family{Name: "SHAKE256", Primitive: model.PrimitiveXOF, Quantum: qs, Strength: fixed(256)})
	addFamily(Family{Name: "BLAKE2b", Primitive: model.PrimitiveHash, Quantum: qs, Strength: fixed(256)})
	addFamily(Family{Name: "BLAKE2s", Primitive: model.PrimitiveHash, Quantum: qs, Strength: fixed(128)})

	// MACs and KDFs.
	addFamily(Family{Name: "HMAC", Primitive: model.PrimitiveMAC, Quantum: qs})
	addFamily(Family{Name: "CMAC", Primitive: model.PrimitiveMAC, Quantum: qs})
	addFamily(Family{Name: "Poly1305", Primitive: model.PrimitiveMAC, Quantum: qs})
	addFamily(Family{Name: "PBKDF2", Primitive: model.PrimitiveKDF, Quantum: qs})
	addFamily(Family{Name: "HKDF", Primitive: model.PrimitiveKDF, Quantum: qs})
	addFamily(Family{Name: "scrypt", Primitive: model.PrimitiveKDF, Quantum: qs})
	addFamily(Family{Name: "Argon2", Primitive: model.PrimitiveKDF, Quantum: qs})
	addFamily(Family{Name: "bcrypt", Primitive: model.PrimitiveKDF, Quantum: qs})

	buildAliases()
}

func slhLevel(ps string, bits bool) int {
	ps = strings.ToUpper(ps)
	var lvl, b int
	switch {
	case strings.Contains(ps, "128"):
		lvl, b = 1, 128
	case strings.Contains(ps, "192"):
		lvl, b = 3, 192
	case strings.Contains(ps, "256"):
		lvl, b = 5, 256
	}
	if bits {
		return b
	}
	return lvl
}

// norm folds case and separators so "SHA-256", "sha_256" and "Sha256" meet.
func norm(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '-', '_', ' ', '.':
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// LookupCurve resolves a curve alias ("prime256v1", "nistP256", OID...).
func LookupCurve(name string) (Curve, bool) {
	if name == "" {
		return Curve{}, false
	}
	if c, ok := curveIndex[norm(name)]; ok {
		return c, true
	}
	return Curve{}, false
}

// LookupFamily returns a family by canonical name.
func LookupFamily(name string) (Family, bool) {
	f, ok := families[name]
	return f, ok
}

// Families lists all canonical family names (for docs and validation).
func Families() []string {
	out := make([]string, 0, len(families))
	for k := range families {
		out = append(out, k)
	}
	return out
}

// Resolve turns an alias into a Spec. The boolean is false for names the
// vocabulary does not know.
func Resolve(name string) (Spec, bool) {
	n := norm(name)
	if n == "" {
		return Spec{}, false
	}
	if s, ok := aliasIndex[n]; ok {
		return s, true
	}
	// JCA/BouncyCastle transformations: "AES/GCM/NoPadding", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding".
	if parts := strings.Split(name, "/"); len(parts) > 1 {
		s, ok := Resolve(parts[0])
		if !ok {
			return Spec{}, false
		}
		if f, ok := families[s.Family]; ok && s.Mode == "" && (f.Primitive == model.PrimitiveBlockCipher || f.Primitive == model.PrimitiveAE) {
			if m := strings.ToUpper(strings.TrimSpace(parts[1])); m != "" && m != "NONE" {
				s.Mode = m
			}
		}
		if len(parts) > 2 && s.Padding == "" {
			p := strings.ToUpper(parts[2])
			switch {
			case strings.Contains(p, "OAEP"):
				s.Padding = "OAEP"
			case strings.Contains(p, "PKCS1"):
				s.Padding = "PKCS1v15"
			}
		}
		return s, true
	}
	if f, ok := families[name]; ok {
		return Spec{Family: f.Name, Primitive: f.Primitive}, true
	}
	// Curve names alone imply EC (the rule decides ECDSA vs ECDH).
	if c, ok := LookupCurve(name); ok {
		fam := c.Family
		if fam == "" {
			fam = "EC"
			if c.Name == "Curve25519" || c.Name == "Curve448" {
				fam = "ECDH"
			}
		}
		return Spec{Family: fam, Curve: c.Name}, true
	}
	return resolveCanonical(name)
}

var knownModes = map[string]bool{"ECB": true, "CBC": true, "CTR": true, "GCM": true, "CCM": true, "OFB": true,
	"CFB": true, "XTS": true, "OCB": true, "SIV": true, "KW": true, "GCM-SIV": true}

// resolveCanonical parses pqgate's own canonical names, such as
// "RSA-2048", "ECDSA-P-384" and "AES-128-GCM", so they round-trip.
func resolveCanonical(name string) (Spec, bool) {
	for i := strings.LastIndexByte(name, '-'); i > 0; i = strings.LastIndexByte(name[:i], '-') {
		s, ok := aliasOrFamily(name[:i])
		if !ok {
			continue
		}
		rest := name[i+1:]
		f := families[s.Family]
		switch {
		case f.Primitive == model.PrimitiveBlockCipher || f.Primitive == model.PrimitiveAE:
			parts := strings.SplitN(rest, "-", 2)
			if n, err := strconv.Atoi(parts[0]); err == nil && s.KeySize == 0 {
				s.KeySize, parts = n, parts[1:]
			}
			if len(parts) == 1 && knownModes[strings.ToUpper(parts[0])] && s.Mode == "" {
				s.Mode, parts = strings.ToUpper(parts[0]), nil
			}
			if len(parts) == 0 {
				return s, true
			}
		case s.Family == "RSA" || s.Family == "DSA" || s.Family == "DH" || s.Family == "ElGamal":
			if n, err := strconv.Atoi(rest); err == nil && s.KeySize == 0 && n >= 256 && n <= 65536 {
				s.KeySize = n
				return s, true
			}
		case s.Family == "ECDSA" || s.Family == "ECDH" || s.Family == "EC" || s.Family == "ECIES":
			if c, ok := LookupCurve(rest); ok && s.Curve == "" {
				s.Curve = c.Name
				return s, true
			}
		case s.Family == "ML-KEM" || s.Family == "ML-DSA" || s.Family == "SLH-DSA" || s.Family == "FN-DSA":
			if s.ParamSet == "" {
				if r, ok := Resolve(s.Family + "-" + rest); ok && r.ParamSet != "" {
					return r, true
				}
			}
		}
	}
	return Spec{}, false
}

func aliasOrFamily(name string) (Spec, bool) {
	if s, ok := aliasIndex[norm(name)]; ok {
		return s, true
	}
	if f, ok := families[name]; ok {
		return Spec{Family: f.Name, Primitive: f.Primitive}, true
	}
	return Spec{}, false
}

// Build produces a normalized Algorithm from a family and parameters.
// primitive overrides the family default when non-empty.
func Build(s Spec) (model.Algorithm, error) {
	f, ok := families[s.Family]
	if !ok {
		return model.Algorithm{}, fmt.Errorf("unknown algorithm family %q", s.Family)
	}
	a := model.Algorithm{
		Family:    f.Name,
		Primitive: f.Primitive,
		Quantum:   f.Quantum,
		Hybrid:    f.Hybrid,
		KeySize:   s.KeySize,
		Mode:      strings.ToUpper(s.Mode),
		Padding:   s.Padding,
		ParamSet:  s.ParamSet,
		OID:       s.OID,
	}
	if s.Primitive != "" {
		a.Primitive = s.Primitive
	}
	if s.Curve != "" {
		if c, ok := LookupCurve(s.Curve); ok {
			a.Curve = c.Name
			if a.KeySize == 0 {
				a.KeySize = c.Bits
			}
			if a.Family == "EC" && c.Family != "" {
				a.Family = c.Family
			}
		} else {
			a.Curve = s.Curve
		}
	}
	if f.Strength != nil {
		a.ClassicalBits = f.Strength(Spec{Family: a.Family, Curve: a.Curve, KeySize: a.KeySize, ParamSet: a.ParamSet})
	}
	if f.PQLevel != nil {
		a.QuantumLevel = f.PQLevel(Spec{ParamSet: a.ParamSet})
	}
	// Symmetric/hash weaknesses that the family alone does not capture.
	switch a.Family {
	case "AES", "Camellia", "ARIA", "SM4", "3DES", "Blowfish", "IDEA", "CAST5":
		if a.Mode == "ECB" {
			a.Quantum = model.ClassicallyBroken
		}
	case "RSA", "DSA", "DH", "ElGamal":
		if a.KeySize > 0 && a.KeySize < 2048 {
			a.Quantum = model.ClassicallyBroken
		}
	case "ECDSA", "ECDH", "EC", "ECIES":
		if a.ClassicalBits > 0 && a.ClassicalBits < 112 {
			a.Quantum = model.ClassicallyBroken
		}
	}
	a.Name = canonicalName(a)
	return a, nil
}

func canonicalName(a model.Algorithm) string {
	switch a.Family {
	case "RSA", "DSA", "DH", "ElGamal":
		if a.KeySize > 0 {
			return a.Family + "-" + strconv.Itoa(a.KeySize)
		}
	case "ECDSA", "ECDH", "EC", "ECIES":
		if a.Family == "ECDH" && a.Curve == "Curve25519" {
			return "X25519"
		}
		if a.Family == "ECDH" && a.Curve == "Curve448" {
			return "X448"
		}
		if a.Curve != "" {
			return a.Family + "-" + a.Curve
		}
	case "EdDSA":
		if a.Curve != "" {
			return a.Curve
		}
	case "ML-KEM", "ML-DSA", "FN-DSA", "SLH-DSA":
		if a.ParamSet != "" {
			return a.Family + "-" + a.ParamSet
		}
	case "AES", "Camellia", "ARIA", "SM4", "DES", "3DES", "Blowfish", "IDEA", "CAST5", "RC2":
		name := a.Family
		if a.KeySize > 0 {
			name += "-" + strconv.Itoa(a.KeySize)
		}
		if a.Mode != "" {
			name += "-" + a.Mode
		}
		return name
	}
	return a.Family
}
