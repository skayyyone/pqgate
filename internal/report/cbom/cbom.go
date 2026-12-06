// Package cbom writes a CycloneDX Cryptography Bill of Materials.
package cbom

import (
	"crypto/rand"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/skayyyone/pqgate/internal/model"
	"github.com/skayyyone/pqgate/internal/normalize"
)

// Options control CBOM output.
type Options struct {
	SpecVersion cdx.SpecVersion // default 1.6
	// SerialNumber overrides the random urn:uuid (for reproducible output).
	SerialNumber string
	// Timestamp overrides the report time.
	Timestamp string
}

// ParseSpecVersion maps "1.6"/"1.7" to a spec version.
func ParseSpecVersion(v string) (cdx.SpecVersion, error) {
	switch strings.TrimSpace(v) {
	case "", "1.6":
		return cdx.SpecVersion1_6, nil
	case "1.7":
		return cdx.SpecVersion1_7, nil
	}
	return 0, fmt.Errorf("unsupported CycloneDX version %q (use 1.6 or 1.7)", v)
}

var modes = map[string]cdx.CryptoAlgorithmMode{
	"CBC": cdx.CryptoAlgorithmModeCBC, "ECB": cdx.CryptoAlgorithmModeECB, "CCM": cdx.CryptoAlgorithmModeCCM,
	"GCM": cdx.CryptoAlgorithmModeGCM, "CFB": cdx.CryptoAlgorithmModeCFB, "OFB": cdx.CryptoAlgorithmModeOFB,
	"CTR": cdx.CryptoAlgorithmModeCTR,
}

var paddings = map[string]cdx.CryptoPadding{
	"pkcs1v15": cdx.CryptoPaddingPKCS1v15, "oaep": cdx.CryptoPaddingOAEP, "pkcs5": cdx.CryptoPaddingPKCS5,
	"pkcs7": cdx.CryptoPaddingPKCS7, "raw": cdx.CryptoPaddingRaw,
}

var functions = map[string]cdx.CryptoFunction{
	"keygen": cdx.CryptoFunctionKeygen, "generate": cdx.CryptoFunctionGenerate, "encrypt": cdx.CryptoFunctionEncrypt,
	"decrypt": cdx.CryptoFunctionDecrypt, "digest": cdx.CryptoFunctionDigest, "tag": cdx.CryptoFunctionTag,
	"keyderive": cdx.CryptoFunctionKeyderive, "sign": cdx.CryptoFunctionSign, "verify": cdx.CryptoFunctionVerify,
	"encapsulate": cdx.CryptoFunctionEncapsulate, "decapsulate": cdx.CryptoFunctionDecapsulate, "other": cdx.CryptoFunctionOther,
}

var primitives = map[model.Primitive]cdx.CryptoPrimitive{
	model.PrimitiveSignature: cdx.CryptoPrimitiveSignature, model.PrimitivePKE: cdx.CryptoPrimitivePKE,
	model.PrimitiveKEM: cdx.CryptoPrimitiveKEM, model.PrimitiveKeyAgree: cdx.CryptoPrimitiveKeyAgree,
	model.PrimitiveHash: cdx.CryptoPrimitiveHash, model.PrimitiveMAC: cdx.CryptoPrimitiveMAC,
	model.PrimitiveBlockCipher: cdx.CryptoPrimitiveBlockCipher, model.PrimitiveStreamCipher: cdx.CryptoPrimitiveStreamCipher,
	model.PrimitiveAE: cdx.CryptoPrimitiveAE, model.PrimitiveKDF: cdx.CryptoPrimitiveKDF, model.PrimitiveXOF: cdx.CryptoPrimitiveXOF,
	model.PrimitiveDRBG: cdx.CryptoPrimitiveDRBG, model.PrimitiveCombiner: cdx.CryptoPrimitiveCombiner,
	model.PrimitiveOther: cdx.CryptoPrimitiveOther, model.PrimitiveUnknown: cdx.CryptoPrimitiveUnknown,
}

func ptr[T any](v T) *T { return &v }

func uuid() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func paramSet(a model.Algorithm) string {
	if a.ParamSet != "" {
		return a.ParamSet
	}
	if a.KeySize > 0 && a.Curve == "" {
		return strconv.Itoa(a.KeySize)
	}
	return ""
}

func algorithmProps(a model.Algorithm, fns []string, spec cdx.SpecVersion) *cdx.CryptoAlgorithmProperties {
	p := &cdx.CryptoAlgorithmProperties{
		Primitive:              primitives[a.Primitive],
		ParameterSetIdentifier: paramSet(a),
		AlgorithmFamily:        "",
	}
	if p.Primitive == "" {
		p.Primitive = cdx.CryptoPrimitiveUnknown
	}
	if a.Curve != "" {
		if spec >= cdx.SpecVersion1_7 {
			p.EllipticCurve = cdxCurve(a.Curve)
		} else {
			p.Curve = a.Curve
		}
	}
	if a.Mode != "" {
		if m, ok := modes[a.Mode]; ok {
			p.Mode = m
		} else {
			p.Mode = cdx.CryptoAlgorithmModeOther
		}
	}
	if a.Padding != "" {
		if pd, ok := paddings[a.Padding]; ok {
			p.Padding = pd
		} else {
			p.Padding = cdx.CryptoPaddingOther
		}
	}
	if spec >= cdx.SpecVersion1_7 {
		p.AlgorithmFamily = cdxFamily(a)
	}
	var cf []cdx.CryptoFunction
	seen := map[cdx.CryptoFunction]bool{}
	for _, f := range fns {
		if c, ok := functions[f]; ok && !seen[c] {
			seen[c] = true
			cf = append(cf, c)
		}
	}
	if len(cf) > 0 {
		sort.Slice(cf, func(i, j int) bool { return cf[i] < cf[j] })
		p.CryptoFunctions = &cf
	}
	if a.ClassicalBits > 0 {
		p.ClassicalSecurityLevel = ptr(a.ClassicalBits)
	}
	// nistQuantumSecurityLevel 0 means "not quantum-safe" in CBOM usage.
	switch {
	case a.QuantumLevel > 0:
		p.NistQuantumSecurityLevel = ptr(a.QuantumLevel)
	case a.Quantum == model.QuantumVulnerable || a.Quantum == model.ClassicallyBroken:
		p.NistQuantumSecurityLevel = ptr(0)
	}
	return p
}

func occurrences(evs []model.Evidence) *[]cdx.EvidenceOccurrence {
	var occ []cdx.EvidenceOccurrence
	for _, e := range evs {
		loc := e.Location.Path
		if e.Location.Endpoint != "" {
			loc = e.Location.Endpoint
		}
		o := cdx.EvidenceOccurrence{Location: loc, Symbol: e.Location.Function, AdditionalContext: e.RuleID}
		if e.Location.Line > 0 {
			o.Line = ptr(e.Location.Line)
		}
		occ = append(occ, o)
	}
	if len(occ) == 0 {
		return nil
	}
	return &occ
}

func props(kv ...string) *[]cdx.Property {
	var ps []cdx.Property
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			ps = append(ps, cdx.Property{Name: kv[i], Value: kv[i+1]})
		}
	}
	if len(ps) == 0 {
		return nil
	}
	return &ps
}

// verdictSummary renders the worst verdict per asset for properties.
func verdictSummary(r *model.Report, assetID string) (string, string) {
	var worst *model.Verdict
	for _, f := range r.Findings {
		if f.AssetID != assetID {
			continue
		}
		if w := f.Worst(); w != nil && (worst == nil || w.Severity > worst.Severity) {
			worst = w
		}
	}
	if worst == nil {
		return "", ""
	}
	return worst.Policy + ":" + worst.Status, worst.Severity.String()
}

// Build converts a report into a CycloneDX BOM.
func Build(r *model.Report, opt Options) *cdx.BOM {
	spec := opt.SpecVersion
	if spec == 0 {
		spec = cdx.SpecVersion1_6
	}
	bom := cdx.NewBOM()
	bom.SpecVersion = spec
	bom.JSONSchema = "http://cyclonedx.org/schema/bom-" + spec.String() + ".schema.json"
	bom.SerialNumber = opt.SerialNumber
	if bom.SerialNumber == "" {
		bom.SerialNumber = uuid()
	}
	ts := opt.Timestamp
	if ts == "" {
		ts = r.GeneratedAt
	}
	target := r.Target
	if target == "" {
		target = "network-targets"
	}
	bom.Metadata = &cdx.Metadata{
		Timestamp: ts,
		Tools: &cdx.ToolsChoice{Components: &[]cdx.Component{{
			Type: cdx.ComponentTypeApplication, Name: "pqgate", Version: r.Version,
			ExternalReferences: &[]cdx.ExternalReference{{Type: cdx.ERTypeVCS, URL: "https://github.com/skayyyone/pqgate"}},
		}}},
		Component:  &cdx.Component{BOMRef: "target", Type: cdx.ComponentTypeApplication, Name: target},
		Properties: props("pqgate:policies", strings.Join(r.Policies, ","), "pqgate:score", strconv.Itoa(r.Score.Value)),
	}
	var comps []cdx.Component
	have := map[string]bool{}
	add := func(c cdx.Component) {
		if have[c.BOMRef] {
			return
		}
		have[c.BOMRef] = true
		comps = append(comps, c)
	}
	var depRefs []string
	for _, a := range r.Assets {
		status, sev := verdictSummary(r, a.ID)
		var fns []string
		for _, e := range a.Evidence {
			fns = append(fns, e.Function)
		}
		common := props("pqgate:quantumStatus", string(a.Algorithm.Quantum), "pqgate:verdict", status, "pqgate:severity", sev)
		switch a.Kind {
		case model.AssetAlgorithm:
			add(cdx.Component{
				BOMRef: a.ID, Type: cdx.ComponentTypeCryptographicAsset, Name: a.Algorithm.Name,
				CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: algorithmProps(a.Algorithm, fns, spec), OID: a.Algorithm.OID},
				Evidence: &cdx.Evidence{Occurrences: occurrences(a.Evidence)}, Properties: common,
			})
		case model.AssetCertificate:
			algRef := normalize.AssetID(a.Algorithm)
			add(cdx.Component{BOMRef: algRef, Type: cdx.ComponentTypeCryptographicAsset, Name: a.Algorithm.Name,
				CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm, AlgorithmProperties: algorithmProps(a.Algorithm, []string{"sign"}, spec), OID: a.Algorithm.OID},
				Properties:       props("pqgate:quantumStatus", string(a.Algorithm.Quantum))})
			c := a.Certificate
			cp := &cdx.CertificateProperties{SubjectName: c.Subject, IssuerName: c.Issuer,
				NotValidBefore: c.NotBefore, NotValidAfter: c.NotAfter, CertificateFormat: "X.509"}
			if spec >= cdx.SpecVersion1_7 {
				cp.Fingerprint = &cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: c.FingerprintSHA256}
				cp.RelatedCryptographicAssets = &[]cdx.RelatedCryptographicAsset{{Type: "publicKey", Ref: algRef}}
			} else {
				cp.SubjectPublicKeyRef = cdx.BOMReference(algRef)
			}
			add(cdx.Component{BOMRef: a.ID, Type: cdx.ComponentTypeCryptographicAsset, Name: c.Subject,
				CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeCertificate, CertificateProperties: cp},
				Evidence:         &cdx.Evidence{Occurrences: occurrences(a.Evidence)},
				Properties: props("pqgate:signatureAlgorithm", c.SignatureAlgorithm, "pqgate:publicKeyAlgorithm", c.PublicKeyAlgorithm,
					"pqgate:fingerprintSha256", c.FingerprintSHA256, "pqgate:verdict", status, "pqgate:severity", sev)})
		case model.AssetKey:
			algRef := normalize.AssetID(a.Algorithm)
			add(cdx.Component{BOMRef: algRef, Type: cdx.ComponentTypeCryptographicAsset, Name: a.Algorithm.Name,
				CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm, AlgorithmProperties: algorithmProps(a.Algorithm, nil, spec), OID: a.Algorithm.OID},
				Properties:       props("pqgate:quantumStatus", string(a.Algorithm.Quantum))})
			rp := &cdx.RelatedCryptoMaterialProperties{Type: cdx.RelatedCryptoMaterialType(a.Key.Type), Format: a.Key.Format}
			if a.Algorithm.KeySize > 0 {
				rp.Size = ptr(a.Algorithm.KeySize)
			}
			if spec >= cdx.SpecVersion1_7 {
				if a.Key.FingerprintSHA256 != "" {
					rp.Fingerprint = &cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: a.Key.FingerprintSHA256}
				}
				rp.RelatedCryptographicAssets = &[]cdx.RelatedCryptographicAsset{{Type: "algorithm", Ref: algRef}}
			} else {
				rp.AlgorithmRef = cdx.BOMReference(algRef)
			}
			add(cdx.Component{BOMRef: a.ID, Type: cdx.ComponentTypeCryptographicAsset, Name: a.Algorithm.Name + " " + a.Key.Type,
				CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial, RelatedCryptoMaterialProperties: rp},
				Evidence:         &cdx.Evidence{Occurrences: occurrences(a.Evidence)},
				Properties:       props("pqgate:fingerprintSha256", a.Key.FingerprintSHA256, "pqgate:verdict", status, "pqgate:severity", sev)})
		case model.AssetProtocol:
			pr := a.Protocol
			pp := &cdx.CryptoProtocolProperties{Type: cdx.CryptoProtocolType(pr.Type)}
			if len(pr.Versions) == 1 {
				pp.Version = pr.Versions[0]
			}
			if len(pr.CipherSuites) > 0 {
				var cs []cdx.CipherSuite
				for _, s := range pr.CipherSuites {
					cs = append(cs, cdx.CipherSuite{Name: s})
				}
				pp.CipherSuites = &cs
			}
			name := strings.ToUpper(pr.Type)
			if ep := endpointOf(a); ep != "" {
				name += " " + ep
			} else if len(pr.Versions) > 0 {
				name = pr.Versions[0]
			}
			add(cdx.Component{BOMRef: a.ID, Type: cdx.ComponentTypeCryptographicAsset, Name: name,
				CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeProtocol, ProtocolProperties: pp},
				Evidence:         &cdx.Evidence{Occurrences: occurrences(a.Evidence)},
				Properties: props("pqgate:versions", strings.Join(pr.Versions, ","), "pqgate:groups", strings.Join(pr.Groups, ","),
					"pqgate:hostKeys", strings.Join(pr.HostKeys, ","), "pqgate:negotiated", pr.Negotiated, "pqgate:software", pr.Software,
					"pqgate:verdict", status, "pqgate:severity", sev)})
		case model.AssetLibrary:
			l := a.Library
			add(cdx.Component{BOMRef: a.ID, Type: cdx.ComponentTypeLibrary, Name: l.Name, Version: l.Version, PackageURL: l.PURL,
				Evidence: &cdx.Evidence{Occurrences: occurrences(a.Evidence)},
				Properties: props("pqgate:implements", strings.Join(l.Implements, ","), "pqgate:ecosystem", l.Ecosystem,
					"pqgate:direct", strconv.FormatBool(l.Direct), "pqgate:quantumStatus", string(a.Algorithm.Quantum))})
		}
		depRefs = append(depRefs, a.ID)
	}
	bom.Components = &comps
	if len(depRefs) > 0 {
		sort.Strings(depRefs)
		bom.Dependencies = &[]cdx.Dependency{{Ref: "target", Dependencies: &depRefs}}
	}
	return bom
}

func endpointOf(a *model.Asset) string {
	for _, e := range a.Evidence {
		if e.Location.Endpoint != "" {
			return e.Location.Endpoint
		}
	}
	return ""
}

// Write encodes the BOM as JSON.
func Write(w io.Writer, r *model.Report, opt Options) error {
	bom := Build(r, opt)
	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	enc.SetEscapeHTML(false)
	// Encode, not EncodeVersion: the BOM is already built for its spec
	// version, and cyclonedx-go's down-conversion rewrites
	// "cryptographic-asset" components to "application".
	return enc.Encode(bom)
}
