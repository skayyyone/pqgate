package engine

import (
	"strings"

	"github.com/skayyyone/pqgate/internal/model"
	"github.com/skayyyone/pqgate/internal/source"
)

type paramVal struct {
	raw      string
	value    string
	present  bool
	resolved bool
}

// MatchFile runs every rule for the file's language over its facts.
// ctx is the path-derived context (production, test, example).
func (s *Set) MatchFile(path string, facts *source.Facts, ctx model.Context) []model.Evidence {
	lang := source.RuleLanguage(facts.Language)
	rules := s.byLang[lang]
	if len(rules) == 0 {
		return nil
	}
	var out []model.Evidence
	for i := range facts.Calls {
		c := &facts.Calls[i]
		if len(c.Names) == 0 {
			continue
		}
		for _, r := range rules {
			if !r.matchesCall(c.Names) {
				continue
			}
			if ev, ok := r.evalCall(c); ok {
				ev.Language = facts.Language
				ev.Location = model.Location{Path: path, Line: c.Line, Column: c.Column, EndLine: c.EndLine, Function: c.Function, Snippet: c.Snippet}
				ev.Context = classify(ctx, ev, c.Snippet)
				out = append(out, ev)
			}
		}
	}
	for i := range facts.Refs {
		ref := &facts.Refs[i]
		for _, r := range rules {
			if !r.matchesRef(ref.Names) {
				continue
			}
			refName := ""
			if len(ref.Names) > 0 {
				refName = ref.Names[0]
				if i := strings.LastIndexByte(refName, '.'); i >= 0 {
					refName = refName[i+1:]
				}
			}
			ev := r.baseEvidence(map[string]paramVal{"ref": {raw: refName, value: refName, present: true, resolved: true}})
			ev.Language = facts.Language
			ev.Location = model.Location{Path: path, Line: ref.Line, Column: ref.Column, EndLine: ref.Line, Function: ref.Function, Snippet: ref.Snippet}
			ev.Context = classify(ctx, ev, ref.Snippet)
			out = append(out, ev)
		}
	}
	return out
}

func (r *Rule) matchesCall(names []string) bool {
	for _, n := range names {
		if r.calls[n] {
			return true
		}
	}
	return false
}

func (r *Rule) matchesRef(names []string) bool {
	for _, n := range names {
		if r.refs[n] {
			return true
		}
	}
	return false
}

func locate(c *source.Call, spec ParamSpec) (source.Value, bool) {
	if spec.Callee > 0 {
		segs := strings.Split(c.Names[0], ".")
		if spec.Callee > len(segs) {
			return source.Value{}, false
		}
		return source.Value{Kind: source.VString, Str: segs[len(segs)-spec.Callee]}, true
	}
	var v source.Value
	found := false
	if spec.Kw != "" {
		if kv, ok := c.Kw[spec.Kw]; ok {
			v, found = kv, true
		}
	}
	if !found && spec.Pos != nil && *spec.Pos < len(c.Args) {
		v, found = c.Args[*spec.Pos], true
	}
	if !found {
		return source.Value{}, false
	}
	if spec.Path == "" {
		return v, true
	}
	for _, alt := range strings.Split(spec.Path, "|") {
		if got, ok := walkPath(v, alt); ok {
			return got, true
		}
	}
	return source.Value{}, false
}

func walkPath(v source.Value, path string) (source.Value, bool) {
	for _, seg := range strings.Split(path, ".") {
		switch v.Kind {
		case source.VObject:
			next, ok := v.Fields[seg]
			if !ok {
				return source.Value{}, false
			}
			v = next
		case source.VString:
			// WebCrypto accepts a bare string for {name: ...}
			if seg == "name" {
				return v, true
			}
			return source.Value{}, false
		case source.VUnknown:
			return source.Value{Text: v.Text}, true // present but opaque
		default:
			return source.Value{}, false
		}
	}
	return v, true
}

func (r *Rule) params(c *source.Call) map[string]paramVal {
	out := make(map[string]paramVal, len(r.Params))
	for name, spec := range r.Params {
		v, present := locate(c, spec)
		if present && v.Kind == source.VNull {
			present = false // None / null / undefined means "use the default"
		}
		pv := paramVal{present: present}
		if !present {
			if spec.Default != "" {
				pv = paramVal{raw: spec.Default, value: spec.Default, present: true, resolved: true}
				if m, ok := spec.Map[strings.ToLower(spec.Default)]; ok && m != "~" {
					pv.value = m
				}
			}
			out[name] = pv
			continue
		}
		if s, ok := v.Scalar(); ok {
			if spec.Split != "" {
				s = strings.TrimSpace(strings.SplitN(s, spec.Split, 2)[0])
			}
			pv.raw, pv.value, pv.resolved = s, s, true
			if spec.Map != nil {
				if m, ok := spec.Map[strings.ToLower(s)]; ok {
					pv.value = m
					if m == "~" { // explicitly not statically knowable
						pv.value, pv.resolved = "", false
					}
				}
			}
		}
		out[name] = pv
	}
	return out
}

func (r *Rule) evalCall(c *source.Call) (model.Evidence, bool) {
	ps := r.params(c)
	for _, req := range r.Require {
		if !ps[req].present {
			return model.Evidence{}, false
		}
	}
	for name, vals := range r.Skip {
		p := ps[name]
		if !p.resolved {
			continue
		}
		for _, v := range vals {
			if strings.EqualFold(p.raw, v) || strings.EqualFold(p.value, v) {
				return model.Evidence{}, false
			}
		}
	}
	ev := r.baseEvidence(ps)
	for name, want := range r.NonSecurityIf {
		if p := ps[name]; p.resolved && strings.EqualFold(p.raw, want) {
			ev.Context = model.ContextNonSecurity
		}
	}
	return ev, true
}

func (r *Rule) baseEvidence(ps map[string]paramVal) model.Evidence {
	ev := model.Evidence{
		RuleID:     r.ID,
		Source:     model.SourceCode,
		Library:    r.Library,
		Confidence: r.Confidence,
		Message:    r.Message,
		Params:     map[string]string{},
	}
	var unresolved []string
	sub := func(tmpl string) string {
		if !strings.HasPrefix(tmpl, "$") {
			return tmpl
		}
		// "$a|$b": the first parameter that is present wins.
		var missing []string
		for _, alt := range strings.Split(tmpl, "|") {
			name := strings.TrimPrefix(alt, "$")
			p := ps[name]
			if !p.present {
				continue
			}
			if !p.resolved {
				missing = append(missing, name)
				continue
			}
			return p.value
		}
		unresolved = append(unresolved, missing...)
		return ""
	}
	ev.Algorithm = sub(r.Emit.Algorithm)
	ev.Primitive = model.Primitive(sub(r.Emit.Primitive))
	ev.Function = r.Emit.Function
	for k, tmpl := range map[string]string{"key_size": r.Emit.KeySize, "curve": r.Emit.Curve,
		"param_set": r.Emit.ParamSet, "mode": r.Emit.Mode, "padding": r.Emit.Padding} {
		if tmpl == "" {
			continue
		}
		if v := sub(tmpl); v != "" {
			ev.Params[k] = v
		}
	}
	if len(unresolved) > 0 {
		// sort for stable output
		for i := 1; i < len(unresolved); i++ {
			for j := i; j > 0 && unresolved[j] < unresolved[j-1]; j-- {
				unresolved[j], unresolved[j-1] = unresolved[j-1], unresolved[j]
			}
		}
		ev.Unresolved = dedupe(unresolved)
		ev.Confidence *= 0.7
	}
	if ev.Algorithm == "" {
		ev.Algorithm = "unresolved"
	}
	if len(ev.Params) == 0 {
		ev.Params = nil
	}
	return ev
}

func dedupe(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

var nonSecurityHints = []string{"etag", "cache_key", "cachekey", "cache-key", "checksum", "cache_id", "dedup",
	"digest_size", "block_size", "fingerprint"}

// classify refines the path context with call-site hints.
func classify(pathCtx model.Context, ev model.Evidence, snippet string) model.Context {
	if ev.Context == model.ContextNonSecurity {
		return model.ContextNonSecurity
	}
	if pathCtx != "" && pathCtx != model.ContextProduction {
		return pathCtx
	}
	if ev.Primitive == model.PrimitiveHash || ev.Function == "digest" {
		low := strings.ToLower(snippet + " " + ev.Location.Function)
		for _, h := range nonSecurityHints {
			if strings.Contains(low, h) {
				return model.ContextNonSecurity
			}
		}
	}
	return model.ContextProduction
}
