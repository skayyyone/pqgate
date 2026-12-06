// Package normalize maps raw evidence onto the algorithm vocabulary and
// groups evidence that refers to the same crypto asset.
package normalize

import (
	"sort"
	"strconv"
	"strings"

	"github.com/skayyyone/pqgate/internal/algo"
	"github.com/skayyyone/pqgate/internal/model"
)

// Unresolved is the algorithm name used when a value is computed at runtime.
const Unresolved = "unresolved"

// Algorithm normalizes one piece of evidence.
func Algorithm(ev model.Evidence) model.Algorithm {
	raw := strings.TrimSpace(ev.Algorithm)
	if raw == "" || raw == Unresolved {
		return unknown(Unresolved, ev.Primitive)
	}
	spec, ok := algo.Resolve(raw)
	if !ok {
		return unknown(raw, ev.Primitive)
	}
	if v := ev.Params["key_size"]; v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			spec.KeySize = n
		}
	}
	if v := ev.Params["curve"]; v != "" {
		if c, ok := algo.LookupCurve(v); ok {
			spec.Curve = c.Name
			if c.Family != "" && (spec.Family == "EC" || spec.Family == "EdDSA") {
				spec.Family = c.Family
			}
		} else if spec.Curve == "" {
			spec.Curve = v
		}
	}
	if v := ev.Params["param_set"]; v != "" && spec.ParamSet == "" {
		spec.ParamSet = v
	}
	if v := ev.Params["mode"]; v != "" && spec.Mode == "" {
		spec.Mode = v
	}
	if v := ev.Params["padding"]; v != "" && spec.Padding == "" {
		spec.Padding = normPadding(v)
	}
	if spec.Primitive == "" && ev.Primitive != "" {
		fam, _ := algo.LookupFamily(spec.Family)
		// Only let a rule override the primitive within the family's
		// plausible uses (a hash rule must not turn RSA into a hash).
		if compatible(fam.Primitive, ev.Primitive) {
			spec.Primitive = ev.Primitive
		}
	}
	if spec.Family == "EC" {
		switch spec.Primitive {
		case model.PrimitiveSignature:
			spec.Family = "ECDSA"
		case model.PrimitiveKeyAgree:
			spec.Family = "ECDH"
		}
	}
	a, err := algo.Build(spec)
	if err != nil {
		return unknown(raw, ev.Primitive)
	}
	return a
}

func compatible(familyDefault, p model.Primitive) bool {
	switch familyDefault {
	case model.PrimitiveSignature, model.PrimitivePKE, model.PrimitiveKeyAgree, model.PrimitiveUnknown, model.PrimitiveKEM:
		switch p {
		case model.PrimitiveSignature, model.PrimitivePKE, model.PrimitiveKeyAgree, model.PrimitiveKEM:
			return true
		}
		return false
	}
	return familyDefault == p
}

func normPadding(p string) string {
	switch strings.ToLower(strings.ReplaceAll(p, "_", "")) {
	case "pkcs1", "pkcs1v15", "pkcs1v1.5":
		return "pkcs1v15"
	case "pss":
		return "pss"
	case "oaep", "oaepsha1", "oaepsha256", "oaepsha384", "oaepsha512":
		return "oaep"
	}
	return strings.ToLower(p)
}

func unknown(name string, p model.Primitive) model.Algorithm {
	if p == "" {
		p = model.PrimitiveUnknown
	}
	return model.Algorithm{Name: name, Family: "Unknown", Primitive: p, Quantum: model.QuantumUnknown}
}

// AssetID builds a stable identifier for an algorithm asset.
func AssetID(a model.Algorithm) string {
	parts := []string{"algorithm", slug(a.Name), string(a.Primitive)}
	if a.Padding != "" {
		parts = append(parts, a.Padding)
	}
	return strings.Join(parts, "/")
}

func slug(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	return b.String()
}

// Group merges evidence-bearing assets that share an ID, keeping evidence
// order deterministic. Assets are returned sorted by ID.
func Group(assets []*model.Asset) []*model.Asset {
	byID := map[string]*model.Asset{}
	var order []string
	for _, a := range assets {
		if prev, ok := byID[a.ID]; ok {
			prev.Evidence = append(prev.Evidence, a.Evidence...)
			if prev.Library == nil {
				prev.Library = a.Library
			}
			continue
		}
		cp := *a
		byID[a.ID] = &cp
		order = append(order, a.ID)
	}
	sort.Strings(order)
	out := make([]*model.Asset, 0, len(order))
	for _, id := range order {
		a := byID[id]
		sort.SliceStable(a.Evidence, func(i, j int) bool {
			li, lj := a.Evidence[i].Location, a.Evidence[j].Location
			if li.Endpoint != lj.Endpoint {
				return li.Endpoint < lj.Endpoint
			}
			if li.Path != lj.Path {
				return li.Path < lj.Path
			}
			if li.Line != lj.Line {
				return li.Line < lj.Line
			}
			return a.Evidence[i].RuleID < a.Evidence[j].RuleID
		})
		out = append(out, a)
	}
	return out
}
