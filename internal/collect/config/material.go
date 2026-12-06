// Package config inventories cryptographic material and crypto settings
// found in repository files: certificates, keys, JWKS documents, SSH keys
// and TLS/SSH server configuration. Key material itself is never copied
// into results, only algorithms, sizes and SHA-256 fingerprints.
package config

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/skayyyone/pqgate/internal/algo"
	"github.com/skayyyone/pqgate/internal/model"
)

// Material holds the assets found in one file.
type Material struct {
	Assets      []*model.Asset
	Diagnostics []model.Diagnostic
}

// ScanMaterial inspects PEM/DER certificates and keys, OpenSSH keys and
// JWKS documents.
func ScanMaterial(rel string, data []byte, ctx model.Context) Material {
	var m Material
	if bytes.Contains(data, []byte("-----BEGIN ")) {
		m.scanPEM(rel, data, ctx)
		return m
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		m.scanJWKS(rel, trimmed, ctx)
		return m
	}
	if isSSHPublicKeyFile(trimmed) {
		m.scanSSHPublicKeys(rel, data, ctx)
		return m
	}
	// Binary DER certificate?
	if len(data) > 0 && data[0] == 0x30 {
		if a := certAsset(rel, 0, data, ctx); a != nil {
			m.Assets = append(m.Assets, a)
		}
	}
	return m
}

func lineOf(data []byte, offset int) int {
	if offset < 0 || offset > len(data) {
		return 0
	}
	return bytes.Count(data[:offset], []byte("\n")) + 1
}

func (m *Material) scanPEM(rel string, data []byte, ctx model.Context) {
	rest := data
	for {
		start := bytes.Index(rest, []byte("-----BEGIN "))
		if start < 0 {
			return
		}
		offset := len(data) - len(rest) + start
		block, after := pem.Decode(rest[start:])
		if block == nil {
			// skip this marker and continue
			rest = rest[start+len("-----BEGIN "):]
			continue
		}
		rest = after
		line := lineOf(data, offset)
		var a *model.Asset
		switch block.Type {
		case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE":
			a = certAsset(rel, line, block.Bytes, ctx)
		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
			a = csrAsset(rel, line, block.Bytes, ctx)
		case "PUBLIC KEY":
			a = spkiAsset(rel, line, block.Bytes, ctx, "public-key", "PEM SPKI")
		case "RSA PUBLIC KEY":
			if pub, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
				a = keyAsset(rel, line, ctx, keyFacts{family: "RSA", size: pub.N.BitLen(), fp: fingerprint(block.Bytes)}, "public-key", "PEM PKCS#1")
			}
		case "RSA PRIVATE KEY":
			if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
				a = keyAsset(rel, line, ctx, pubFacts(&k.PublicKey), "private-key", "PEM PKCS#1")
			} else if _, enc := block.Headers["DEK-Info"]; enc {
				a = keyAsset(rel, line, ctx, keyFacts{family: "RSA"}, "private-key", "PEM PKCS#1 (encrypted)")
			}
		case "EC PRIVATE KEY":
			if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				a = keyAsset(rel, line, ctx, pubFacts(&k.PublicKey), "private-key", "PEM SEC1")
			} else {
				a = keyAsset(rel, line, ctx, keyFacts{family: "EC"}, "private-key", "PEM SEC1")
			}
		case "DSA PRIVATE KEY":
			a = keyAsset(rel, line, ctx, keyFacts{family: "DSA"}, "private-key", "PEM")
		case "PRIVATE KEY":
			a = pkcs8Asset(rel, line, block.Bytes, ctx)
		case "ENCRYPTED PRIVATE KEY":
			a = keyAsset(rel, line, ctx, keyFacts{family: "Unknown"}, "private-key", "PEM PKCS#8 (encrypted)")
		case "OPENSSH PRIVATE KEY":
			a = opensshAsset(rel, line, block.Bytes, ctx)
		}
		if a != nil {
			m.Assets = append(m.Assets, a)
		}
	}
}

type keyFacts struct {
	family   string
	paramSet string
	size     int
	curve    string
	oid      string
	fp       string
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func pubFacts(pub any) keyFacts {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	fp := ""
	if der != nil {
		fp = fingerprint(der)
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return keyFacts{family: "RSA", size: k.N.BitLen(), fp: fp}
	case *ecdsa.PublicKey:
		return keyFacts{family: "EC", curve: k.Curve.Params().Name, fp: fp}
	case ed25519.PublicKey:
		return keyFacts{family: "EdDSA", curve: "Ed25519", fp: fp}
	case *ecdh.PublicKey:
		return keyFacts{family: "ECDH", curve: fmt.Sprint(k.Curve()), fp: fp}
	}
	return keyFacts{family: "Unknown", fp: fp}
}

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type spki struct {
	Algorithm algorithmIdentifier
	PublicKey asn1.BitString
}

// spkiFacts identifies a key from raw SubjectPublicKeyInfo DER, so that
// algorithms Go cannot parse (ML-DSA, ML-KEM, SLH-DSA) are still named.
func spkiFacts(der []byte) (keyFacts, bool) {
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		f := pubFacts(pub)
		if f.family != "Unknown" {
			return f, true
		}
	}
	var s spki
	if rest, err := asn1.Unmarshal(der, &s); err != nil || len(rest) > 0 {
		return keyFacts{}, false
	}
	return oidFacts(s.Algorithm, s.PublicKey.Bytes, fingerprint(der)), true
}

func oidFacts(alg algorithmIdentifier, keyBytes []byte, fp string) keyFacts {
	oid := alg.Algorithm.String()
	f := keyFacts{oid: oid, fp: fp, family: "Unknown"}
	if spec, ok := algo.Resolve(oid); ok {
		f.family, f.paramSet, f.curve = spec.Family, spec.ParamSet, spec.Curve
	}
	switch oid {
	case "1.2.840.113549.1.1.1": // rsaEncryption
		var pk struct{ N, E *big.Int }
		if _, err := asn1.Unmarshal(keyBytes, &pk); err == nil && pk.N != nil {
			f.size = pk.N.BitLen()
		}
	case "1.2.840.10045.2.1": // id-ecPublicKey: curve OID in parameters
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &curve); err == nil {
			f.curve = curve.String()
		}
	}
	return f
}

func spkiAsset(rel string, line int, der []byte, ctx model.Context, kind, format string) *model.Asset {
	f, ok := spkiFacts(der)
	if !ok {
		return nil
	}
	return keyAsset(rel, line, ctx, f, kind, format)
}

func pkcs8Asset(rel string, line int, der []byte, ctx model.Context) *model.Asset {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if p, ok := k.(interface{ Public() crypto.PublicKey }); ok {
			if f := pubFacts(p.Public()); f.family != "Unknown" {
				return keyAsset(rel, line, ctx, f, "private-key", "PEM PKCS#8")
			}
		}
	}
	var pk struct {
		Version    int
		Algorithm  algorithmIdentifier
		PrivateKey []byte
	}
	if _, err := asn1.Unmarshal(der, &pk); err != nil {
		return keyAsset(rel, line, ctx, keyFacts{family: "Unknown"}, "private-key", "PEM PKCS#8")
	}
	f := oidFacts(pk.Algorithm, nil, "")
	return keyAsset(rel, line, ctx, f, "private-key", "PEM PKCS#8")
}

func opensshAsset(rel string, line int, der []byte, ctx model.Context) *model.Asset {
	// openssh-key-v1\0, string cipher, string kdf, string kdfopts, uint32 n, string pubkey
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(der, []byte(magic)) {
		return nil
	}
	b := der[len(magic):]
	var fields [][]byte
	for i := 0; i < 3; i++ {
		s, rest, ok := sshString(b)
		if !ok {
			return nil
		}
		fields = append(fields, s)
		b = rest
	}
	if len(b) < 4 {
		return nil
	}
	b = b[4:]
	pub, _, ok := sshString(b)
	if !ok {
		return nil
	}
	f := sshKeyFacts(pub)
	format := "OpenSSH"
	if string(fields[0]) != "none" {
		format += " (encrypted)"
	}
	return keyAsset(rel, line, ctx, f, "private-key", format)
}

func sshString(b []byte) ([]byte, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) { //nolint:gosec // len(b) >= 4 is checked above
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// sshKeyFacts reads an SSH wire-format public key blob.
func sshKeyFacts(blob []byte) keyFacts {
	typ, rest, ok := sshString(blob)
	if !ok {
		return keyFacts{family: "Unknown"}
	}
	f := keyFacts{family: "Unknown", fp: fingerprint(blob)}
	name := string(typ)
	if spec, ok := algo.Resolve(name); ok {
		f.family, f.paramSet, f.curve = spec.Family, spec.ParamSet, spec.Curve
	}
	if name == "ssh-rsa" {
		f.family = "RSA"
		if _, r2, ok := sshString(rest); ok { // e
			if n, _, ok := sshString(r2); ok {
				f.size = new(big.Int).SetBytes(n).BitLen()
			}
		}
	}
	return f
}

func isSSHPublicKeyFile(b []byte) bool {
	for _, line := range bytes.Split(b, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		return sshKeyToken(string(line)) >= 0
	}
	return false
}

func sshKeyToken(line string) int {
	fields := strings.Fields(line)
	for i, f := range fields {
		if (strings.HasPrefix(f, "ssh-") || strings.HasPrefix(f, "ecdsa-sha2-") || strings.HasPrefix(f, "sk-")) && i+1 < len(fields) {
			return i
		}
	}
	return -1
}

func (m *Material) scanSSHPublicKeys(rel string, data []byte, ctx model.Context) {
	for i, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		idx := sshKeyToken(line)
		if idx < 0 || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(fields[idx+1])
		if err != nil {
			continue
		}
		f := sshKeyFacts(blob)
		m.Assets = append(m.Assets, keyAsset(rel, i+1, ctx, f, "public-key", "OpenSSH public key"))
	}
}

func (m *Material) scanJWKS(rel string, data []byte, ctx model.Context) {
	type jwk struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		Alg string `json:"alg"`
		N   string `json:"n"`
		Kid string `json:"kid"`
		D   string `json:"d"`
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	var keys []jwk
	if err := json.Unmarshal(data, &set); err == nil && len(set.Keys) > 0 {
		keys = set.Keys
	} else {
		var single jwk
		if json.Unmarshal(data, &single) == nil && single.Kty != "" {
			keys = []jwk{single}
		}
	}
	for i, k := range keys {
		f := keyFacts{family: "Unknown"}
		switch k.Kty {
		case "RSA":
			f.family = "RSA"
			if n, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.N, "=")); err == nil {
				f.size = new(big.Int).SetBytes(n).BitLen()
			}
		case "EC":
			f.family, f.curve = "EC", k.Crv
		case "OKP":
			if spec, ok := algo.Resolve(k.Crv); ok {
				f.family, f.curve = spec.Family, spec.Curve
			}
		case "oct":
			continue // symmetric secret: not a public-key asset
		default:
			if spec, ok := algo.Resolve(k.Alg); ok {
				f.family, f.paramSet = spec.Family, spec.ParamSet
			}
		}
		if f.family == "EC" || f.family == "RSA" {
			if spec, ok := algo.Resolve(k.Alg); ok && spec.Family != "" && spec.Family != "HMAC" {
				if spec.Family == "ECDSA" || spec.Family == "ECDH" {
					f.family = spec.Family
				}
			}
		}
		kind := "public-key"
		if k.D != "" {
			kind = "private-key"
		}
		line := lineOfNth(data, `"kty"`, i)
		m.Assets = append(m.Assets, keyAsset(rel, line, ctx, f, kind, "JWK"))
	}
}

func lineOfNth(data []byte, needle string, n int) int {
	off := 0
	for i := 0; i <= n; i++ {
		j := bytes.Index(data[off:], []byte(needle))
		if j < 0 {
			return 0
		}
		if i == n {
			return lineOf(data, off+j)
		}
		off += j + len(needle)
	}
	return 0
}

func keyAsset(rel string, line int, ctx model.Context, f keyFacts, kind, format string) *model.Asset {
	spec := algo.Spec{Family: f.family, ParamSet: f.paramSet, KeySize: f.size, Curve: f.curve, OID: f.oid}
	a, err := algo.Build(spec)
	if err != nil {
		a = model.Algorithm{Name: "Unknown", Family: "Unknown", Primitive: model.PrimitiveUnknown, Quantum: model.QuantumUnknown, OID: f.oid}
	}
	if a.Family == "EC" {
		a.Primitive = model.PrimitiveUnknown
	}
	src := model.SourceKey
	msg := fmt.Sprintf("%s %s (%s)", a.Name, strings.ReplaceAll(kind, "-", " "), format)
	if kind == "private-key" && ctx == model.ContextProduction {
		msg += "; private key committed to the repository"
	}
	ev := model.Evidence{
		RuleID: "material." + kind, Source: src, Location: model.Location{Path: rel, Line: line},
		Algorithm: a.Name, Primitive: a.Primitive, Context: ctx, Confidence: 1, Message: msg,
	}
	id := "key/" + rel + "#" + fmt.Sprint(line)
	if f.fp != "" {
		id = "key/sha256:" + f.fp
	}
	return &model.Asset{
		ID: id, Kind: model.AssetKey, Algorithm: a,
		Key:      &model.KeyInfo{Type: kind, Format: format, FingerprintSHA256: f.fp},
		Evidence: []model.Evidence{ev},
	}
}

type tbsCertificate struct {
	Raw                asn1.RawContent
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       *big.Int
	SignatureAlgorithm algorithmIdentifier
	Issuer             asn1.RawValue
	Validity           struct{ NotBefore, NotAfter time.Time }
	Subject            asn1.RawValue
	PublicKey          asn1.RawValue
	UniqueID           asn1.BitString `asn1:"optional,tag:1"`
	SubjectUniqueID    asn1.BitString `asn1:"optional,tag:2"`
	Extensions         asn1.RawValue  `asn1:"optional,explicit,tag:3"`
}

type certificate struct {
	TBS                tbsCertificate
	SignatureAlgorithm algorithmIdentifier
	Signature          asn1.BitString
}

func rdnString(raw asn1.RawValue) string {
	var seq pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw.FullBytes, &seq); err != nil {
		return ""
	}
	var n pkix.Name
	n.FillFromRDNSequence(&seq)
	return n.String()
}

// CertFacts parses a DER certificate without requiring Go to support its
// algorithms, so post-quantum certificates are still inventoried.
func CertFacts(der []byte) (*model.CertInfo, keyFacts, string, error) {
	var c certificate
	rest, err := asn1.Unmarshal(der, &c)
	if err != nil {
		return nil, keyFacts{}, "", err
	}
	if len(rest) > 0 {
		return nil, keyFacts{}, "", fmt.Errorf("trailing data after certificate")
	}
	kf, ok := spkiFacts(c.TBS.PublicKey.FullBytes)
	if !ok {
		kf = keyFacts{family: "Unknown"}
	}
	sigOID := c.SignatureAlgorithm.Algorithm.String()
	sigName := sigOID
	if spec, ok := algo.Resolve(sigOID); ok {
		sigName = spec.Family
		if spec.ParamSet != "" {
			sigName += "-" + spec.ParamSet
		}
		if spec.Hash != "" {
			sigName += " with " + spec.Hash
		}
	}
	pkName := kf.family
	if kf.paramSet != "" {
		pkName += "-" + kf.paramSet
	}
	if kf.size > 0 {
		pkName = fmt.Sprintf("%s-%d", kf.family, kf.size)
	} else if kf.curve != "" {
		if cv, ok := algo.LookupCurve(kf.curve); ok {
			pkName = kf.family + " " + cv.Name
		}
	}
	serial := ""
	if c.TBS.SerialNumber != nil {
		serial = c.TBS.SerialNumber.Text(16)
	}
	info := &model.CertInfo{
		Subject: rdnString(c.TBS.Subject), Issuer: rdnString(c.TBS.Issuer), Serial: serial,
		NotBefore: c.TBS.Validity.NotBefore.UTC().Format(time.RFC3339), NotAfter: c.TBS.Validity.NotAfter.UTC().Format(time.RFC3339),
		SignatureAlgorithm: sigName, PublicKeyAlgorithm: pkName, FingerprintSHA256: fingerprint(der),
	}
	return info, kf, sigOID, nil
}

func certAsset(rel string, line int, der []byte, ctx model.Context) *model.Asset {
	info, kf, _, err := CertFacts(der)
	if err != nil {
		return nil
	}
	a := keyAsset(rel, line, ctx, signingKey(kf), "public-key", "X.509")
	markSignature(a)
	a.ID = "certificate/sha256:" + info.FingerprintSHA256
	a.Kind = model.AssetCertificate
	a.Certificate = info
	a.Key = nil
	a.Evidence[0].RuleID = "material.certificate"
	a.Evidence[0].Message = fmt.Sprintf("Certificate %q: %s key, signed with %s, expires %s",
		info.Subject, info.PublicKeyAlgorithm, info.SignatureAlgorithm, info.NotAfter[:10])
	return a
}

func csrAsset(rel string, line int, der []byte, ctx model.Context) *model.Asset {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil
	}
	a := spkiAsset(rel, line, csr.RawSubjectPublicKeyInfo, ctx, "public-key", "PKCS#10 CSR")
	if a != nil {
		a.Evidence[0].RuleID = "material.csr"
	}
	return a
}

// signingKey treats an EC certificate key as ECDSA: certificate keys
// authenticate (TLS 1.3 and code signing use them only for signatures).
func signingKey(kf keyFacts) keyFacts {
	if kf.family == "EC" {
		kf.family = "ECDSA"
	}
	return kf
}

func markSignature(a *model.Asset) {
	if a.Algorithm.Family == "RSA" || a.Algorithm.Family == "DSA" || a.Algorithm.Family == "ECDSA" {
		a.Algorithm.Primitive = model.PrimitiveSignature
		for i := range a.Evidence {
			a.Evidence[i].Primitive = model.PrimitiveSignature
		}
	}
}
