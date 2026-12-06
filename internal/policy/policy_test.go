package policy_test

import (
	"strings"
	"testing"

	"github.com/skayyyone/pqgate/internal/algo"
	"github.com/skayyyone/pqgate/internal/fixes"
	"github.com/skayyyone/pqgate/internal/model"
	"github.com/skayyyone/pqgate/internal/policy"
	"github.com/skayyyone/pqgate/policies"
)

func asset(t *testing.T, name string, prim model.Primitive) *model.Asset {
	t.Helper()
	s, ok := algo.Resolve(name)
	if !ok {
		t.Fatalf("resolve %q", name)
	}
	if prim != "" {
		s.Primitive = prim
	}
	a, err := algo.Build(s)
	if err != nil {
		t.Fatal(err)
	}
	return &model.Asset{Kind: model.AssetAlgorithm, Algorithm: a}
}

func TestBuiltinPacks(t *testing.T) {
	packs, err := policy.LoadDir(policies.FS)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"nist-ir-8547", "cnsa-2.0"} {
		p, ok := packs[id]
		if !ok {
			t.Fatalf("missing pack %s", id)
		}
		if p.Citation.URL == "" || !strings.HasPrefix(p.Citation.URL, "https://") {
			t.Errorf("%s: pack needs an https citation", id)
		}
		known := map[string]bool{}
		for _, f := range fixes.IDs() {
			known[f] = true
		}
		seen := map[string]bool{}
		for _, r := range p.Rules {
			if seen[r.ID] {
				t.Errorf("%s: duplicate rule %s", id, r.ID)
			}
			seen[r.ID] = true
			if r.Fix != "" && !known[r.Fix] {
				t.Errorf("%s/%s: unknown fix %q", id, r.ID, r.Fix)
			}
		}
	}
}

func TestVerdicts(t *testing.T) {
	packs, err := policy.LoadDir(policies.FS)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		pack, alg string
		prim      model.Primitive
		rule      string
		sev       model.Severity
	}{
		{"nist-ir-8547", "RSA-2048", model.PrimitiveSignature, "nist8547.qv-signature", model.SeverityMedium},
		{"nist-ir-8547", "RSA-2048", model.PrimitivePKE, "nist8547.qv-key-establishment", model.SeverityHigh},
		{"nist-ir-8547", "RSA-1024", model.PrimitiveSignature, "nist8547.classically-broken", model.SeverityHigh},
		{"nist-ir-8547", "X25519", "", "nist8547.qv-key-establishment", model.SeverityHigh},
		{"nist-ir-8547", "Ed25519", "", "nist8547.qv-signature", model.SeverityMedium},
		{"nist-ir-8547", "ECDSA-P-384", "", "nist8547.qv-signature", model.SeverityMedium},
		{"nist-ir-8547", "MD5", "", "nist8547.collision-broken-hash", model.SeverityMedium},
		{"nist-ir-8547", "SHA-1", "", "nist8547.collision-broken-hash", model.SeverityMedium},
		{"nist-ir-8547", "DES", "", "nist8547.classically-broken", model.SeverityHigh},
		{"nist-ir-8547", "ML-KEM-768", "", "nist8547.pq-ready", model.SeverityNone},
		{"nist-ir-8547", "X25519MLKEM768", "", "nist8547.pq-ready", model.SeverityNone},
		{"nist-ir-8547", "ML-DSA-65", "", "nist8547.pq-ready", model.SeverityNone},
		{"cnsa-2.0", "ML-KEM-768", "", "cnsa2.mlkem-parameter", model.SeverityMedium},
		{"cnsa-2.0", "ML-KEM-1024", "", "cnsa2.approved", model.SeverityNone},
		{"cnsa-2.0", "ML-DSA-65", "", "cnsa2.mldsa-parameter", model.SeverityMedium},
		{"cnsa-2.0", "ML-DSA-87", "", "cnsa2.approved", model.SeverityNone},
		{"cnsa-2.0", "X25519MLKEM768", "", "cnsa2.hybrid-parameter", model.SeverityMedium},
		{"cnsa-2.0", "SecP384r1MLKEM1024", "", "cnsa2.approved", model.SeverityNone},
		{"cnsa-2.0", "AES-128-GCM", "", "cnsa2.aes-key-size", model.SeverityMedium},
		{"cnsa-2.0", "AES-256-GCM", "", "cnsa2.approved", model.SeverityNone},
		{"cnsa-2.0", "SHA-256", "", "cnsa2.hash", model.SeverityLow},
		{"cnsa-2.0", "SHA-384", "", "cnsa2.approved", model.SeverityNone},
		{"cnsa-2.0", "RSA-3072", "", "cnsa2.quantum-vulnerable", model.SeverityHigh},
		{"cnsa-2.0", "MD5", "", "cnsa2.classically-broken", model.SeverityHigh},
	}
	for _, c := range cases {
		a := asset(t, c.alg, c.prim)
		v, err := packs[c.pack].Evaluate(a, &model.Evidence{Source: model.SourceCode})
		if err != nil {
			t.Fatal(err)
		}
		if v == nil {
			t.Errorf("%s %s(%s): no verdict, want %s", c.pack, c.alg, c.prim, c.rule)
			continue
		}
		if v.RuleID != c.rule || v.Severity != c.sev {
			t.Errorf("%s %s(%s): got %s/%s, want %s/%s", c.pack, c.alg, c.prim, v.RuleID, v.Severity, c.rule, c.sev)
		}
		if v.Message == "" || strings.Contains(v.Message, "<no value>") {
			t.Errorf("%s %s: bad message %q", c.pack, c.alg, v.Message)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"unknown field":   "id: x\nname: X\nrules:\n  - id: a\n    title: A\n    message: m\n    bogus: 1\n",
		"missing message": "id: x\nname: X\nrules:\n  - id: a\n    title: A\n",
		"bad template":    "id: x\nname: X\nrules:\n  - id: a\n    title: A\n    message: \"{{.Nope\"\n",
		"bad severity":    "id: x\nname: X\nrules:\n  - id: a\n    title: A\n    message: m\n    severity: urgent\n",
	} {
		if _, err := policy.Parse([]byte(doc)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestResolve(t *testing.T) {
	packs, _ := policy.LoadDir(policies.FS)
	if _, err := policy.Resolve(packs, []string{"nist-ir-8547", "cnsa-2.0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Resolve(packs, []string{"does-not-exist"}); err == nil {
		t.Error("unknown pack should fail")
	}
}
