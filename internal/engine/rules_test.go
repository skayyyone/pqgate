package engine

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/skayyyone/pqgate/internal/algo"
	"github.com/skayyyone/pqgate/rules"
)

func TestBuiltinRules(t *testing.T) {
	s, err := Load(rules.FS)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Rules) < 100 {
		t.Errorf("only %d rules loaded", len(s.Rules))
	}
	for _, r := range s.Rules {
		prefix := map[string]string{"python": "py.", "javascript": "js.", "csharp": "cs."}[r.Language]
		if !strings.HasPrefix(r.ID, prefix) {
			t.Errorf("%s: id should start with %q", r.ID, prefix)
		}
		if r.Message == "" || r.Library == "" {
			t.Errorf("%s: message and library are required", r.ID)
		}
		// Literal algorithms named by rules must exist in the vocabulary.
		if a := r.Emit.Algorithm; a != "" && !strings.Contains(a, "$") {
			if _, ok := algo.Resolve(a); !ok {
				t.Errorf("%s: emits unknown algorithm %q", r.ID, a)
			}
		}
		for name, p := range r.Params {
			for k, v := range p.Map {
				if v == "~" || strings.Contains(r.Emit.KeySize+r.Emit.ParamSet+r.Emit.Mode, "$"+name) {
					continue
				}
				if strings.Contains(r.Emit.Curve, "$"+name) {
					if _, ok := algo.LookupCurve(v); !ok {
						t.Errorf("%s: param %s maps %q to unknown curve %q", r.ID, name, k, v)
					}
					continue
				}
				if strings.Contains(r.Emit.Algorithm, "$"+name) {
					if _, ok := algo.Resolve(v); !ok {
						t.Errorf("%s: param %s maps %q to unknown algorithm %q", r.ID, name, k, v)
					}
				}
			}
		}
	}
}

func TestLoadRejects(t *testing.T) {
	cases := map[string]string{
		"unknown field": "rules:\n  - id: py.x\n    language: python\n    library: l\n    message: m\n    calls: [a.b]\n    emit: { algorithm: RSA }\n    confidence: 0.9\n    bogus: 1\n",
		"no target":     "rules:\n  - id: py.x\n    language: python\n    library: l\n    message: m\n    emit: { algorithm: RSA }\n    confidence: 0.9\n",
		"bad language":  "rules:\n  - id: py.x\n    language: cobol\n    library: l\n    message: m\n    calls: [a.b]\n    emit: { algorithm: RSA }\n    confidence: 0.9\n",
		"undefined var": "rules:\n  - id: py.x\n    language: python\n    library: l\n    message: m\n    calls: [a.b]\n    emit: { algorithm: $nope }\n    confidence: 0.9\n",
		"duplicate id":  "rules:\n  - {id: py.x, language: python, library: l, message: m, calls: [a.b], emit: {algorithm: RSA}, confidence: 0.9}\n  - {id: py.x, language: python, library: l, message: m, calls: [a.c], emit: {algorithm: RSA}, confidence: 0.9}\n",
		"bad yaml":      "rules: [",
	}
	for name, doc := range cases {
		if _, err := Load(fstest.MapFS{"r.yaml": {Data: []byte(doc)}}); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	ok := "rules:\n  - {id: py.x, language: python, library: l, message: m, calls: [a.b], emit: {algorithm: RSA}, confidence: 0.9}\n"
	if _, err := Load(fstest.MapFS{"r.yaml": {Data: []byte(ok)}, "README.md": {Data: []byte("ignored")}}); err != nil {
		t.Errorf("valid rule file: %v", err)
	}
}
