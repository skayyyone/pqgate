// Package engine loads YAML detection rules and matches them against
// source facts, producing Evidence.
package engine

import (
	"bytes"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/skayyyone/pqgate/internal/model"
)

// ParamSpec says where a rule finds a parameter in a call.
type ParamSpec struct {
	// Pos is the 0-based positional index.
	Pos *int `yaml:"pos"`
	// Kw is the keyword/named argument name (Python, C#).
	Kw string `yaml:"kw"`
	// Path is a dot path into an object/dict argument (JS options bags).
	Path string `yaml:"path"`
	// Map translates raw values (case-insensitive) into vocabulary names.
	Map map[string]string `yaml:"map"`
	// Default is used when the parameter is absent from the call.
	Default string `yaml:"default"`
	// Callee takes the value from the called name: 1 is the last dotted
	// segment (hashes.SHA256() -> "SHA256"), 2 the one before it
	// (AES.new() -> "AES").
	Callee int `yaml:"callee"`
	// Split splits a string value on this separator and keeps the first
	// part ("RSA/ECB/OAEPPadding" -> "RSA").
	Split string `yaml:"split"`
}

// Emit is the template for the evidence a rule produces. Values starting
// with "$" are replaced by the parameter of that name.
type Emit struct {
	Algorithm string `yaml:"algorithm"`
	Primitive string `yaml:"primitive"`
	KeySize   string `yaml:"key_size"`
	Curve     string `yaml:"curve"`
	ParamSet  string `yaml:"param_set"`
	Mode      string `yaml:"mode"`
	Padding   string `yaml:"padding"`
	Function  string `yaml:"function"`
}

// Rule is one detection rule.
type Rule struct {
	ID         string               `yaml:"id"`
	Language   string               `yaml:"language"`
	Library    string               `yaml:"library"`
	Message    string               `yaml:"message"`
	Calls      []string             `yaml:"calls"`
	Refs       []string             `yaml:"refs"`
	Params     map[string]ParamSpec `yaml:"params"`
	Require    []string             `yaml:"require"`
	Emit       Emit                 `yaml:"emit"`
	Confidence float64              `yaml:"confidence"`
	// NonSecurityIf marks the use as non-security when a parameter has
	// the given value (e.g. hashlib usedforsecurity=False).
	NonSecurityIf map[string]string `yaml:"non_security_if"`
	// Skip suppresses the rule when a parameter has one of these values
	// (e.g. a symmetric algorithm name passed to a generic factory).
	Skip map[string][]string `yaml:"skip_if"`

	calls map[string]bool
	refs  map[string]bool
}

type ruleFile struct {
	Rules []Rule `yaml:"rules"`
}

// Set is a loaded, validated set of rules indexed for matching.
type Set struct {
	Rules  []*Rule
	byLang map[string][]*Rule
}

var validPrimitives = map[string]bool{}

func init() {
	for _, p := range []model.Primitive{model.PrimitiveSignature, model.PrimitivePKE, model.PrimitiveKEM,
		model.PrimitiveKeyAgree, model.PrimitiveHash, model.PrimitiveMAC, model.PrimitiveBlockCipher,
		model.PrimitiveStreamCipher, model.PrimitiveAE, model.PrimitiveKDF, model.PrimitiveXOF,
		model.PrimitiveDRBG, model.PrimitiveOther, model.PrimitiveUnknown} {
		validPrimitives[string(p)] = true
	}
}

// Load reads every *.yaml file under fsys and validates the rules.
func Load(fsys fs.FS) (*Set, error) {
	s := &Set{byLang: map[string][]*Rule{}}
	seen := map[string]string{}
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || (path.Ext(p) != ".yaml" && path.Ext(p) != ".yml") {
			return nil
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		var rf ruleFile
		dec := yaml.NewDecoder(bytes.NewReader(data), yaml.DisallowUnknownField())
		if err := dec.Decode(&rf); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		for i := range rf.Rules {
			r := rf.Rules[i]
			if err := r.validate(); err != nil {
				return fmt.Errorf("%s: rule %q: %w", p, r.ID, err)
			}
			if prev, dup := seen[r.ID]; dup {
				return fmt.Errorf("%s: duplicate rule id %q (also in %s)", p, r.ID, prev)
			}
			seen[r.ID] = p
			rp := &r
			s.Rules = append(s.Rules, rp)
			s.byLang[r.Language] = append(s.byLang[r.Language], rp)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(s.Rules, func(i, j int) bool { return s.Rules[i].ID < s.Rules[j].ID })
	return s, nil
}

func (r *Rule) validate() error {
	if r.ID == "" {
		return fmt.Errorf("missing id")
	}
	switch r.Language {
	case "python", "javascript", "csharp":
	default:
		return fmt.Errorf("language must be python, javascript or csharp, got %q", r.Language)
	}
	if len(r.Calls) == 0 && len(r.Refs) == 0 {
		return fmt.Errorf("needs calls or refs")
	}
	if r.Emit.Algorithm == "" {
		return fmt.Errorf("emit.algorithm is required")
	}
	if r.Confidence <= 0 || r.Confidence > 1 {
		return fmt.Errorf("confidence must be in (0,1], got %v", r.Confidence)
	}
	if r.Emit.Primitive != "" && !strings.HasPrefix(r.Emit.Primitive, "$") && !validPrimitives[r.Emit.Primitive] {
		return fmt.Errorf("unknown primitive %q", r.Emit.Primitive)
	}
	for _, field := range []string{r.Emit.Algorithm, r.Emit.Primitive, r.Emit.KeySize, r.Emit.Curve,
		r.Emit.ParamSet, r.Emit.Mode, r.Emit.Padding} {
		if !strings.HasPrefix(field, "$") {
			continue
		}
		for _, alt := range strings.Split(field, "|") {
			name := strings.TrimPrefix(alt, "$")
			if name == "ref" && len(r.Refs) > 0 {
				continue
			}
			if !strings.HasPrefix(alt, "$") {
				return fmt.Errorf("template alternative %q must start with $", alt)
			}
			if _, ok := r.Params[name]; !ok {
				return fmt.Errorf("emit references undefined param %s", alt)
			}
		}
	}
	if len(r.Refs) > 0 && len(r.Params) > 0 {
		return fmt.Errorf("ref rules cannot take params (only $ref)")
	}
	for _, req := range r.Require {
		if _, ok := r.Params[req]; !ok {
			return fmt.Errorf("require references undefined param %s", req)
		}
	}
	for k := range r.NonSecurityIf {
		if _, ok := r.Params[k]; !ok {
			return fmt.Errorf("non_security_if references undefined param %s", k)
		}
	}
	for k := range r.Skip {
		if _, ok := r.Params[k]; !ok {
			return fmt.Errorf("skip_if references undefined param %s", k)
		}
	}
	for name, p := range r.Params {
		if p.Pos == nil && p.Kw == "" && p.Path == "" && p.Callee == 0 {
			return fmt.Errorf("param %s needs pos, kw, path or callee", name)
		}
		if p.Map != nil {
			lower := map[string]string{}
			for k, v := range p.Map {
				lower[strings.ToLower(k)] = v
			}
			p.Map = lower
			r.Params[name] = p
		}
	}
	r.calls = map[string]bool{}
	for _, c := range r.Calls {
		r.calls[c] = true
	}
	r.refs = map[string]bool{}
	for _, c := range r.Refs {
		r.refs[c] = true
	}
	return nil
}

// ForLanguage returns the rules for a rule language.
func (s *Set) ForLanguage(lang string) []*Rule { return s.byLang[lang] }
