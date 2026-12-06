// Package score computes pqgate's explainable 0-100 readiness score.
//
// The score starts at 100. Each unsuppressed production finding with a
// quantum-vulnerable or already-broken algorithm subtracts
//
//	weight(kind) x exposure(source) x confidence
//
// The first occurrence of an asset costs full weight; each further
// occurrence of the same asset costs 20% of that. The result is floored
// at 0. Every deduction is listed so the number can be audited.
package score

import (
	"fmt"
	"math"
	"sort"

	"github.com/skayyyone/pqgate/internal/model"
)

// Weight returns the base weight for an algorithm.
func Weight(a model.Algorithm) float64 {
	switch a.Quantum {
	case model.QuantumVulnerable:
		switch a.Primitive {
		case model.PrimitiveKeyAgree, model.PrimitivePKE, model.PrimitiveKEM:
			return 10 // harvest-now-decrypt-later exposure
		case model.PrimitiveSignature:
			return 6
		default:
			return 8
		}
	case model.ClassicallyBroken:
		if a.Family == "TLS-Legacy" {
			return 6
		}
		return 4
	}
	return 0
}

// Exposure scales a finding by where it was seen.
func Exposure(s model.Source) float64 {
	switch s {
	case model.SourceNetwork:
		return 1.5
	case model.SourceConfig:
		return 1.2
	case model.SourceDependency:
		return 0.3
	}
	return 1.0
}

const repeatFactor = 0.2

// Compute scores a report's findings.
func Compute(findings []*model.Finding) model.Score {
	sorted := append([]*model.Finding(nil), findings...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Fingerprint < sorted[j].Fingerprint })
	seen := map[string]bool{}
	total := 0.0
	var ded []model.Deduction
	for _, f := range sorted {
		if f.Suppressed != nil || f.Evidence.Context != model.ContextProduction || f.Severity <= model.SeverityInfo {
			continue
		}
		w := Weight(f.Algorithm)
		if w == 0 {
			continue
		}
		pts := w * Exposure(f.Evidence.Source) * f.Evidence.Confidence
		reason := fmt.Sprintf("%s (%s) at %s: weight %.0f x exposure %.1f x confidence %.2f",
			f.Algorithm.Name, f.Algorithm.Quantum, f.Evidence.Location, w, Exposure(f.Evidence.Source), f.Evidence.Confidence)
		if seen[f.AssetID] {
			pts *= repeatFactor
			reason += " x 0.2 (repeat of same asset)"
		}
		seen[f.AssetID] = true
		pts = math.Round(pts*100) / 100
		total += pts
		ded = append(ded, model.Deduction{FindingID: f.ID, Reason: reason, Points: pts})
	}
	v := int(math.Round(100 - total))
	if v < 0 {
		v = 0
	}
	return model.Score{Value: v, Grade: grade(v), Deductions: ded}
}

func grade(v int) string {
	switch {
	case v >= 90:
		return "A"
	case v >= 75:
		return "B"
	case v >= 50:
		return "C"
	case v >= 25:
		return "D"
	}
	return "F"
}
