// Package model defines the data types shared by every pqgate stage:
// Evidence (what a collector saw), Algorithm and Asset (what crypto it is),
// Finding (asset + location + verdicts) and Report (everything + score).
package model

import (
	"fmt"
	"sort"
	"strings"
)

// Source says which collector produced a piece of evidence.
type Source string

// Evidence sources.
const (
	SourceCode        Source = "source"
	SourceDependency  Source = "dependency"
	SourceCertificate Source = "certificate"
	SourceKey         Source = "key"
	SourceConfig      Source = "config"
	SourceNetwork     Source = "network"
)

// Context classifies how a crypto use matters for risk.
type Context string

// Usage contexts. Only ContextProduction findings gate a build by default.
const (
	ContextProduction  Context = "production"
	ContextTest        Context = "test"
	ContextNonSecurity Context = "non-security"
	ContextExample     Context = "example"
)

// Primitive mirrors the CycloneDX 1.6 cryptoProperties primitive enum.
type Primitive string

// Primitives.
const (
	PrimitiveSignature    Primitive = "signature"
	PrimitivePKE          Primitive = "pke"
	PrimitiveKEM          Primitive = "kem"
	PrimitiveKeyAgree     Primitive = "key-agree"
	PrimitiveHash         Primitive = "hash"
	PrimitiveMAC          Primitive = "mac"
	PrimitiveBlockCipher  Primitive = "block-cipher"
	PrimitiveStreamCipher Primitive = "stream-cipher"
	PrimitiveAE           Primitive = "ae"
	PrimitiveKDF          Primitive = "kdf"
	PrimitiveXOF          Primitive = "xof"
	PrimitiveDRBG         Primitive = "drbg"
	PrimitiveCombiner     Primitive = "combiner"
	PrimitiveOther        Primitive = "other"
	PrimitiveUnknown      Primitive = "unknown"
)

// QuantumStatus summarizes an algorithm's exposure.
type QuantumStatus string

// Quantum statuses.
const (
	// QuantumVulnerable: broken by a cryptographically relevant quantum
	// computer (Shor): RSA, ECC, finite-field DH, DSA.
	QuantumVulnerable QuantumStatus = "vulnerable"
	// QuantumSafe: a NIST PQC standard, a PQ/T hybrid, or symmetric/hash
	// at a strength that remains adequate.
	QuantumSafe QuantumStatus = "safe"
	// ClassicallyBroken: already unsafe today, quantum or not (MD5, DES, RC4).
	ClassicallyBroken QuantumStatus = "classically-broken"
	// QuantumUnknown: not enough information to tell.
	QuantumUnknown QuantumStatus = "unknown"
)

// Severity orders how urgent a finding is.
type Severity int

// Severities, lowest first.
const (
	SeverityNone Severity = iota
	SeverityInfo
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = []string{"none", "info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return "unknown"
	}
	return severityNames[s]
}

// ParseSeverity parses a severity name (case-insensitive).
func ParseSeverity(v string) (Severity, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	for i, n := range severityNames {
		if n == v {
			return Severity(i), nil
		}
	}
	return SeverityNone, fmt.Errorf("unknown severity %q (want one of %s)", v, strings.Join(severityNames, ", "))
}

// MarshalText implements encoding.TextMarshaler.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Location pins evidence to a file position or a network endpoint.
type Location struct {
	Path     string `json:"path,omitempty"`
	Line     int    `json:"line,omitempty"`
	Column   int    `json:"column,omitempty"`
	EndLine  int    `json:"endLine,omitempty"`
	Function string `json:"function,omitempty"`
	Snippet  string `json:"snippet,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
}

// String renders path:line or the endpoint.
func (l Location) String() string {
	if l.Endpoint != "" {
		return l.Endpoint
	}
	if l.Line > 0 {
		return fmt.Sprintf("%s:%d", l.Path, l.Line)
	}
	return l.Path
}

// ParamFallback marks evidence for a classical algorithm that is configured
// only as a fallback next to the named post-quantum one.
const ParamFallback = "pqFallback"

// ParamHybridWith marks a classical key agreement that is combined with the
// named post-quantum KEM in the same function (a hand-built hybrid).
const ParamHybridWith = "hybridWith"

// Evidence is one raw observation of cryptography.
type Evidence struct {
	RuleID     string            `json:"ruleId"`
	Source     Source            `json:"source"`
	Language   string            `json:"language,omitempty"`
	Location   Location          `json:"location"`
	Library    string            `json:"library,omitempty"`
	Algorithm  string            `json:"algorithm"`
	Primitive  Primitive         `json:"primitive,omitempty"`
	Function   string            `json:"function,omitempty"`
	Params     map[string]string `json:"params,omitempty"`
	Unresolved []string          `json:"unresolved,omitempty"`
	Context    Context           `json:"context"`
	Confidence float64           `json:"confidence"`
	Message    string            `json:"message,omitempty"`
}

// Algorithm is the normalized description of a crypto asset.
type Algorithm struct {
	Name          string        `json:"name"`
	Family        string        `json:"family"`
	Primitive     Primitive     `json:"primitive"`
	ParamSet      string        `json:"parameterSet,omitempty"`
	KeySize       int           `json:"keySize,omitempty"`
	Curve         string        `json:"curve,omitempty"`
	Mode          string        `json:"mode,omitempty"`
	Padding       string        `json:"padding,omitempty"`
	OID           string        `json:"oid,omitempty"`
	ClassicalBits int           `json:"classicalSecurityBits,omitempty"`
	QuantumLevel  int           `json:"nistQuantumLevel,omitempty"`
	Quantum       QuantumStatus `json:"quantumStatus"`
	Hybrid        bool          `json:"hybrid,omitempty"`
}

// AssetKind is the CycloneDX crypto asset type.
type AssetKind string

// Asset kinds.
const (
	AssetAlgorithm   AssetKind = "algorithm"
	AssetCertificate AssetKind = "certificate"
	AssetKey         AssetKind = "related-crypto-material"
	AssetProtocol    AssetKind = "protocol"
	AssetLibrary     AssetKind = "library"
)

// CertInfo carries certificate metadata (never key material).
type CertInfo struct {
	Subject            string `json:"subject"`
	Issuer             string `json:"issuer"`
	Serial             string `json:"serial"`
	NotBefore          string `json:"notBefore"`
	NotAfter           string `json:"notAfter"`
	SignatureAlgorithm string `json:"signatureAlgorithm"`
	PublicKeyAlgorithm string `json:"publicKeyAlgorithm"`
	FingerprintSHA256  string `json:"fingerprintSha256"`
}

// KeyInfo describes key material without exposing it.
type KeyInfo struct {
	Type              string `json:"type"` // private-key, public-key
	Format            string `json:"format"`
	FingerprintSHA256 string `json:"fingerprintSha256,omitempty"`
}

// ProtocolInfo describes an observed protocol configuration.
type ProtocolInfo struct {
	Type         string   `json:"type"` // tls, ssh
	Versions     []string `json:"versions,omitempty"`
	Groups       []string `json:"groups,omitempty"`
	CipherSuites []string `json:"cipherSuites,omitempty"`
	HostKeys     []string `json:"hostKeys,omitempty"`
	Negotiated   string   `json:"negotiated,omitempty"`
	Software     string   `json:"software,omitempty"`
}

// LibraryInfo describes a crypto-bearing third-party package.
type LibraryInfo struct {
	Ecosystem  string   `json:"ecosystem"`
	Name       string   `json:"name"`
	Version    string   `json:"version,omitempty"`
	PURL       string   `json:"purl,omitempty"`
	Implements []string `json:"implements,omitempty"`
	Direct     bool     `json:"direct"`
}

// Asset is one crypto thing, with every piece of evidence that refers to it.
type Asset struct {
	ID          string        `json:"id"`
	Kind        AssetKind     `json:"kind"`
	Algorithm   Algorithm     `json:"algorithm"`
	Certificate *CertInfo     `json:"certificate,omitempty"`
	Key         *KeyInfo      `json:"key,omitempty"`
	Protocol    *ProtocolInfo `json:"protocol,omitempty"`
	Library     *LibraryInfo  `json:"library,omitempty"`
	Evidence    []Evidence    `json:"evidence"`
}

// Citation points at the normative source behind a verdict.
type Citation struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

// Verdict is one policy's judgement of an asset.
type Verdict struct {
	Policy   string   `json:"policy"`
	RuleID   string   `json:"ruleId"`
	Title    string   `json:"title"`
	Status   string   `json:"status"` // disallowed, deprecated, non-compliant, acceptable
	Severity Severity `json:"severity"`
	Deadline string   `json:"deadline,omitempty"`
	Message  string   `json:"message"`
	Citation Citation `json:"citation"`
	FixID    string   `json:"fixId,omitempty"`
}

// Suppression records an inline ignore comment.
type Suppression struct {
	Kind   string `json:"kind"` // inline, baseline
	Reason string `json:"reason"`
}

// Fix is a migration suggestion.
type Fix struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Summary string `json:"summary"`
	Example string `json:"example,omitempty"`
	URL     string `json:"url,omitempty"`
}

// Finding is one located occurrence of an asset with its verdicts.
type Finding struct {
	ID          string       `json:"id"`
	Fingerprint string       `json:"fingerprint"`
	RuleID      string       `json:"ruleId"`
	AssetID     string       `json:"assetId"`
	Algorithm   Algorithm    `json:"algorithm"`
	Evidence    Evidence     `json:"evidence"`
	Verdicts    []Verdict    `json:"verdicts"`
	Severity    Severity     `json:"severity"`
	Fix         *Fix         `json:"fix,omitempty"`
	Suppressed  *Suppression `json:"suppressed,omitempty"`
	Existing    bool         `json:"existing"`
	Gating      bool         `json:"gating"`
}

// Worst returns the strictest verdict, or nil if none.
func (f *Finding) Worst() *Verdict {
	var w *Verdict
	for i := range f.Verdicts {
		if w == nil || f.Verdicts[i].Severity > w.Severity {
			w = &f.Verdicts[i]
		}
	}
	return w
}

// Diagnostic is a non-fatal problem met while scanning.
type Diagnostic struct {
	Path    string `json:"path,omitempty"`
	Message string `json:"message"`
}

// Deduction is one line of the score explanation.
type Deduction struct {
	FindingID string  `json:"findingId"`
	Reason    string  `json:"reason"`
	Points    float64 `json:"points"`
}

// Score is the explainable readiness score.
type Score struct {
	Value      int         `json:"value"`
	Grade      string      `json:"grade"`
	Deductions []Deduction `json:"deductions"`
}

// Stats summarizes a run.
type Stats struct {
	FilesScanned int            `json:"filesScanned"`
	ByLanguage   map[string]int `json:"byLanguage"`
	BySeverity   map[string]int `json:"bySeverity"`
	New          int            `json:"new"`
	Gating       int            `json:"gating"`
	Suppressed   int            `json:"suppressed"`
	DurationMS   int64          `json:"durationMs"`
}

// Report is the full result of a run.
type Report struct {
	Tool        string       `json:"tool"`
	Version     string       `json:"version"`
	Target      string       `json:"target"`
	GeneratedAt string       `json:"generatedAt"`
	Policies    []string     `json:"policies"`
	FailOn      Severity     `json:"failOn"`
	Assets      []*Asset     `json:"assets"`
	Findings    []*Finding   `json:"findings"`
	Score       Score        `json:"score"`
	Stats       Stats        `json:"stats"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
}

// SortFindings orders findings by severity (desc), then location.
func SortFindings(fs []*Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		la, lb := a.Evidence.Location, b.Evidence.Location
		if la.Endpoint != lb.Endpoint {
			return la.Endpoint < lb.Endpoint
		}
		if la.Path != lb.Path {
			return la.Path < lb.Path
		}
		if la.Line != lb.Line {
			return la.Line < lb.Line
		}
		if la.Column != lb.Column {
			return la.Column < lb.Column
		}
		return a.RuleID < b.RuleID
	})
}
