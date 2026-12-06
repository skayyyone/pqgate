package score

import (
	"testing"

	"github.com/skayyyone/pqgate/internal/model"
)

func f(id, asset string, q model.QuantumStatus, prim model.Primitive, src model.Source, sev model.Severity) *model.Finding {
	return &model.Finding{ID: id, Fingerprint: id, AssetID: asset, Severity: sev,
		Algorithm: model.Algorithm{Name: asset, Quantum: q, Primitive: prim},
		Evidence:  model.Evidence{Source: src, Context: model.ContextProduction, Confidence: 1}}
}

func TestCompute(t *testing.T) {
	if s := Compute(nil); s.Value != 100 || s.Grade != "A" {
		t.Fatalf("empty: %+v", s)
	}
	kem := f("a", "x", model.QuantumVulnerable, model.PrimitiveKeyAgree, model.SourceCode, model.SeverityHigh)
	s := Compute([]*model.Finding{kem})
	if s.Value != 90 || len(s.Deductions) != 1 {
		t.Fatalf("one key agreement: %+v", s)
	}
	// Repeats of the same asset cost 20%.
	rep := f("b", "x", model.QuantumVulnerable, model.PrimitiveKeyAgree, model.SourceCode, model.SeverityHigh)
	if s := Compute([]*model.Finding{kem, rep}); s.Value != 88 {
		t.Errorf("repeat: got %d, want 88", s.Value)
	}
	// Network exposure weighs more than code, dependencies much less.
	net := f("c", "y", model.QuantumVulnerable, model.PrimitiveKeyAgree, model.SourceNetwork, model.SeverityHigh)
	dep := f("d", "z", model.QuantumVulnerable, model.PrimitiveKeyAgree, model.SourceDependency, model.SeverityHigh)
	if Compute([]*model.Finding{net}).Value >= Compute([]*model.Finding{kem}).Value {
		t.Error("network exposure should cost more than code")
	}
	if Compute([]*model.Finding{dep}).Value <= Compute([]*model.Finding{kem}).Value {
		t.Error("dependency should cost less than code")
	}
	// Suppressed, test-only, info and quantum-safe findings cost nothing.
	sup := f("e", "x", model.QuantumVulnerable, model.PrimitiveKeyAgree, model.SourceCode, model.SeverityHigh)
	sup.Suppressed = &model.Suppression{Reason: "r"}
	tst := f("g", "x", model.QuantumVulnerable, model.PrimitiveKeyAgree, model.SourceCode, model.SeverityHigh)
	tst.Evidence.Context = model.ContextTest
	info := f("h", "x", model.QuantumVulnerable, model.PrimitiveKeyAgree, model.SourceCode, model.SeverityInfo)
	safe := f("i", "m", model.QuantumSafe, model.PrimitiveKEM, model.SourceCode, model.SeverityHigh)
	if s := Compute([]*model.Finding{sup, tst, info, safe}); s.Value != 100 {
		t.Errorf("non-scoring findings: %+v", s)
	}
	// Never below zero, and order-independent.
	var many []*model.Finding
	for i := 0; i < 50; i++ {
		id := string(rune('A' + i))
		many = append(many, f(id, id, model.QuantumVulnerable, model.PrimitiveKeyAgree, model.SourceNetwork, model.SeverityHigh))
	}
	if s := Compute(many); s.Value != 0 || s.Grade != "F" {
		t.Errorf("floor: %+v", s.Value)
	}
	a := Compute([]*model.Finding{kem, rep, net})
	b := Compute([]*model.Finding{net, rep, kem})
	if a.Value != b.Value {
		t.Error("score depends on order")
	}
}

func TestGrades(t *testing.T) {
	for v, g := range map[int]string{100: "A", 90: "A", 89: "B", 75: "B", 74: "C", 50: "C", 49: "D", 25: "D", 24: "F", 0: "F"} {
		if grade(v) != g {
			t.Errorf("grade(%d) = %s, want %s", v, grade(v), g)
		}
	}
}
