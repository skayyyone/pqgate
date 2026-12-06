// Package policy loads policy packs (YAML) and judges assets against them.
package policy

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"text/template"

	"github.com/goccy/go-yaml"

	"github.com/skayyyone/pqgate/internal/model"
)

// When is the condition part of a policy rule. Every set field must match.
type When struct {
	Kind         []string `yaml:"kind"`
	Family       []string `yaml:"family"`
	NotFamily    []string `yaml:"not_family"`
	Quantum      []string `yaml:"quantum"`
	Primitive    []string `yaml:"primitive"`
	ParamSetNot  []string `yaml:"param_set_not"`
	KeySizeBelow int      `yaml:"key_size_below"`
	Mode         []string `yaml:"mode"`
	Hybrid       *bool    `yaml:"hybrid"`
	Source       []string `yaml:"source"`
}

// Rule is one policy rule; the first matching rule of a pack wins.
type Rule struct {
	ID       string          `yaml:"id"`
	Title    string          `yaml:"title"`
	When     When            `yaml:"when"`
	Status   string          `yaml:"status"`
	Severity model.Severity  `yaml:"severity"`
	Deadline string          `yaml:"deadline"`
	Message  string          `yaml:"message"`
	Fix      string          `yaml:"fix"`
	Citation *model.Citation `yaml:"citation"`

	tmpl *template.Template
}

// Pack is a named set of policy rules.
type Pack struct {
	ID          string         `yaml:"id"`
	Name        string         `yaml:"name"`
	Description string         `yaml:"description"`
	Citation    model.Citation `yaml:"citation"`
	Rules       []*Rule        `yaml:"rules"`
}

var validStatus = map[string]bool{"disallowed": true, "deprecated": true, "non-compliant": true, "acceptable": true, "unknown": true, "info": true}

// Parse decodes and validates one pack.
func Parse(data []byte) (*Pack, error) {
	var p Pack
	dec := yaml.NewDecoder(bytes.NewReader(data), yaml.DisallowUnknownField())
	if err := dec.Decode(&p); err != nil {
		return nil, err
	}
	if p.ID == "" || p.Name == "" {
		return nil, fmt.Errorf("pack needs id and name")
	}
	if p.Citation.URL == "" {
		return nil, fmt.Errorf("pack %s needs a citation url", p.ID)
	}
	seen := map[string]bool{}
	for _, r := range p.Rules {
		if r.ID == "" || seen[r.ID] {
			return nil, fmt.Errorf("pack %s: missing or duplicate rule id %q", p.ID, r.ID)
		}
		seen[r.ID] = true
		if !validStatus[r.Status] {
			return nil, fmt.Errorf("rule %s: invalid status %q", r.ID, r.Status)
		}
		if r.Message == "" || r.Title == "" {
			return nil, fmt.Errorf("rule %s: title and message are required", r.ID)
		}
		t, err := template.New(r.ID).Option("missingkey=error").Parse(r.Message)
		if err != nil {
			return nil, fmt.Errorf("rule %s: message template: %w", r.ID, err)
		}
		r.tmpl = t
	}
	return &p, nil
}

// LoadDir loads every pack in fsys.
func LoadDir(fsys fs.FS) (map[string]*Pack, error) {
	out := map[string]*Pack{}
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".yaml" {
			continue
		}
		data, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return nil, err
		}
		p, err := Parse(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		out[p.ID] = p
	}
	return out, nil
}

// Resolve picks packs by id, or loads a pack from a file path.
func Resolve(builtin map[string]*Pack, names []string) ([]*Pack, error) {
	var out []*Pack
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if p, ok := builtin[n]; ok {
			out = append(out, p)
			continue
		}
		if strings.HasSuffix(n, ".yaml") || strings.HasSuffix(n, ".yml") {
			data, err := os.ReadFile(n)
			if err != nil {
				return nil, err
			}
			p, err := Parse(data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", n, err)
			}
			out = append(out, p)
			continue
		}
		var ids []string
		for id := range builtin {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		return nil, fmt.Errorf("unknown policy %q (built-in: %s; or pass a .yaml file)", n, strings.Join(ids, ", "))
	}
	return out, nil
}

func in(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func (w When) match(a *model.Asset, ev *model.Evidence) bool {
	alg := a.Algorithm
	if len(w.Kind) > 0 && !in(w.Kind, string(a.Kind)) {
		return false
	}
	if len(w.Family) > 0 && !in(w.Family, alg.Family) {
		return false
	}
	if len(w.NotFamily) > 0 && in(w.NotFamily, alg.Family) {
		return false
	}
	if len(w.Quantum) > 0 && !in(w.Quantum, string(alg.Quantum)) {
		return false
	}
	if len(w.Primitive) > 0 && !in(w.Primitive, string(alg.Primitive)) {
		return false
	}
	if len(w.ParamSetNot) > 0 && in(w.ParamSetNot, alg.ParamSet) {
		return false
	}
	if w.KeySizeBelow > 0 && (alg.KeySize == 0 || alg.KeySize >= w.KeySizeBelow) {
		return false
	}
	if len(w.Mode) > 0 && !in(w.Mode, alg.Mode) {
		return false
	}
	if w.Hybrid != nil && alg.Hybrid != *w.Hybrid {
		return false
	}
	if len(w.Source) > 0 && (ev == nil || !in(w.Source, string(ev.Source))) {
		return false
	}
	return true
}

// Evaluate returns this pack's verdict for an asset occurrence, if any.
func (p *Pack) Evaluate(a *model.Asset, ev *model.Evidence) (*model.Verdict, error) {
	for _, r := range p.Rules {
		if !r.When.match(a, ev) {
			continue
		}
		var b strings.Builder
		data := map[string]any{"Name": a.Algorithm.Name, "Family": a.Algorithm.Family,
			"KeySize": a.Algorithm.KeySize, "Primitive": string(a.Algorithm.Primitive), "Bits": a.Algorithm.ClassicalBits}
		if err := r.tmpl.Execute(&b, data); err != nil {
			return nil, fmt.Errorf("policy %s rule %s: %w", p.ID, r.ID, err)
		}
		cit := p.Citation
		if r.Citation != nil {
			cit = *r.Citation
		}
		return &model.Verdict{Policy: p.ID, RuleID: r.ID, Title: r.Title, Status: r.Status, Severity: r.Severity,
			Deadline: r.Deadline, Message: b.String(), Citation: cit, FixID: r.Fix}, nil
	}
	return nil, nil
}
