package source

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

var jsFuncKinds = map[string]string{
	"function_declaration":           "name",
	"generator_function_declaration": "name",
	"method_definition":              "name",
	"class_declaration":              "name",
	"arrow_function":                 "@declarator",
	"function_expression":            "@declarator",
	"function":                       "@declarator",
}

type jsExtractor struct {
	t *tree
	b *bindings
}

func extractJS(t *tree, lang string) *Facts {
	x := &jsExtractor{t: t, b: newBindings()}
	root := t.root()
	x.collectBindings(root)
	f := &Facts{Language: lang, HasErrors: root.HasError()}
	walk(root, func(n *gts.Node) bool {
		switch t.typ(n) {
		case "call_expression":
			fn := t.field(n, "function")
			if t.typ(fn) == "import" { // dynamic import()
				return true
			}
			f.Calls = append(f.Calls, x.call(n, fn, false))
		case "new_expression":
			f.Calls = append(f.Calls, x.call(n, t.field(n, "constructor"), true))
		case "member_expression":
			if x.isStandaloneRef(n) {
				if names := x.names(n); len(names) > 0 {
					f.Refs = append(f.Refs, Ref{Names: names, Text: t.text(n), Line: line(n), Column: column(n),
						Function: enclosing(t, n, jsFuncKinds), Snippet: t.snippet(n)})
				}
			}
		}
		return true
	})
	return f
}

func normModule(m string) string {
	return strings.TrimPrefix(m, "node:")
}

// requireTarget returns the module of a require('m') call, or "".
func (x *jsExtractor) requireTarget(n *gts.Node) string {
	t := x.t
	n = x.unwrap(n)
	if n == nil || t.typ(n) != "call_expression" {
		return ""
	}
	fn := t.field(n, "function")
	if t.typ(fn) != "identifier" || t.text(fn) != "require" {
		return ""
	}
	args := t.named(t.field(n, "arguments"))
	if len(args) != 1 {
		return ""
	}
	v := x.literal(args[0])
	if v.Kind != VString {
		return ""
	}
	return normModule(v.Str)
}

func (x *jsExtractor) unwrap(n *gts.Node) *gts.Node {
	t := x.t
	for n != nil {
		switch t.typ(n) {
		case "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression", "await_expression", "type_assertion":
			ch := t.named(n)
			if len(ch) == 0 {
				return n
			}
			n = ch[0]
			continue
		}
		return n
	}
	return n
}

func (x *jsExtractor) collectBindings(root *gts.Node) {
	t := x.t
	var decls []*gts.Node
	walk(root, func(n *gts.Node) bool {
		switch t.typ(n) {
		case "import_statement":
			src := t.field(n, "source")
			mod := ""
			if v := x.literal(src); v.Kind == VString {
				mod = normModule(v.Str)
			}
			for _, ch := range t.named(n) {
				switch t.typ(ch) {
				case "import_clause":
					x.importClause(ch, mod)
				case "import_require_clause":
					id := t.named(ch)
					if len(id) > 0 && t.typ(id[0]) == "identifier" {
						if v := x.literal(t.field(ch, "source")); v.Kind == VString {
							x.b.bind(t.text(id[0]), normModule(v.Str))
						}
					}
				}
			}
			return false
		case "variable_declarator":
			decls = append(decls, n)
		}
		return true
	})
	// Two passes: require() and literals first, then member aliases.
	for pass := 0; pass < 2; pass++ {
		for _, d := range decls {
			name := t.field(d, "name")
			val := x.unwrap(t.field(d, "value"))
			if name == nil || val == nil {
				continue
			}
			// const x = require('m').a.b
			if mod, rest := x.requireChain(val); mod != "" {
				if pass == 0 {
					x.bindPattern(name, joinName(mod, rest))
				}
				continue
			}
			switch t.typ(val) {
			case "identifier", "member_expression":
				if pass == 1 {
					if ns := x.names(val); len(ns) == 1 {
						x.bindPattern(name, ns[0])
					}
				}
			default:
				if pass == 0 && t.typ(name) == "identifier" {
					x.b.setConst(t.text(name), x.literal(val))
				}
			}
		}
	}
}

func joinName(a, b string) string {
	if b == "" {
		return a
	}
	return a + "." + b
}

// requireChain matches require('m') optionally followed by .a.b.
func (x *jsExtractor) requireChain(n *gts.Node) (string, string) {
	t := x.t
	var parts []string
	cur := n
	for cur != nil && t.typ(cur) == "member_expression" {
		parts = append([]string{t.text(t.field(cur, "property"))}, parts...)
		cur = x.unwrap(t.field(cur, "object"))
	}
	if m := x.requireTarget(cur); m != "" {
		return m, strings.Join(parts, ".")
	}
	return "", ""
}

// bindPattern binds an identifier or a destructuring pattern to qname.
func (x *jsExtractor) bindPattern(p *gts.Node, qname string) {
	t := x.t
	switch t.typ(p) {
	case "identifier":
		x.b.bind(t.text(p), qname)
	case "object_pattern":
		for _, ch := range t.named(p) {
			switch t.typ(ch) {
			case "shorthand_property_identifier_pattern":
				x.b.bind(t.text(ch), qname+"."+t.text(ch))
			case "pair_pattern":
				key := t.text(t.field(ch, "key"))
				if v := t.field(ch, "value"); v != nil && t.typ(v) == "identifier" {
					x.b.bind(t.text(v), qname+"."+key)
				}
			}
		}
	}
}

func (x *jsExtractor) importClause(n *gts.Node, mod string) {
	t := x.t
	if mod == "" {
		return
	}
	for _, ch := range t.named(n) {
		switch t.typ(ch) {
		case "identifier": // default import
			x.b.bind(t.text(ch), mod)
		case "namespace_import":
			for _, id := range t.named(ch) {
				if t.typ(id) == "identifier" {
					x.b.bind(t.text(id), mod)
				}
			}
		case "named_imports":
			for _, sp := range t.named(ch) {
				if t.typ(sp) != "import_specifier" {
					continue
				}
				name := t.text(t.field(sp, "name"))
				local := name
				if a := t.field(sp, "alias"); a != nil {
					local = t.text(a)
				}
				if name == "default" {
					x.b.bind(local, mod)
				} else {
					x.b.bind(local, mod+"."+strings.Trim(name, `"'`))
				}
			}
		}
	}
}

var jsGlobalCryptoHolders = map[string]bool{"window": true, "globalThis": true, "self": true, "global": true}

// names resolves an identifier/member chain to a qualified name.
func (x *jsExtractor) names(n *gts.Node) []string {
	t := x.t
	var parts []string
	cur := x.unwrap(n)
	for cur != nil {
		switch t.typ(cur) {
		case "member_expression":
			prop := t.field(cur, "property")
			if prop == nil || t.typ(prop) == "private_property_identifier" {
				return nil
			}
			parts = append([]string{t.text(prop)}, parts...)
			cur = x.unwrap(t.field(cur, "object"))
			continue
		case "identifier":
			id := t.text(cur)
			q, ok := x.b.lookupName(id)
			if !ok {
				switch {
				case id == "crypto":
					q = "webcrypto" // the WebCrypto global
				case jsGlobalCryptoHolders[id] && len(parts) > 0 && parts[0] == "crypto":
					q, parts = "webcrypto", parts[1:]
				default:
					return nil
				}
			}
			return []string{canonJS(joinName(q, strings.Join(parts, ".")))}
		case "call_expression", "new_expression":
			if m, rest := x.requireChain(cur); m != "" {
				return []string{canonJS(joinName(joinName(m, rest), strings.Join(parts, ".")))}
			}
			// Builder chains: new jose.SignJWT(p).setProtectedHeader(...)
			// resolve to "jose.SignJWT().setProtectedHeader".
			if len(parts) == 0 {
				return nil
			}
			fn := t.field(cur, "function")
			if fn == nil {
				fn = t.field(cur, "constructor")
			}
			inner := x.names(fn)
			if len(inner) != 1 {
				return nil
			}
			return []string{inner[0] + "()." + strings.Join(parts, ".")}
		}
		return nil
	}
	return nil
}

// canonJS folds the different paths to WebCrypto onto one name.
func canonJS(q string) string {
	switch {
	case q == "crypto.webcrypto" || strings.HasPrefix(q, "crypto.webcrypto."):
		return "webcrypto" + strings.TrimPrefix(q, "crypto.webcrypto")
	case q == "crypto.subtle" || strings.HasPrefix(q, "crypto.subtle."):
		return "webcrypto" + strings.TrimPrefix(q, "crypto")
	}
	return q
}

func (x *jsExtractor) isStandaloneRef(n *gts.Node) bool {
	t := x.t
	p := n.Parent()
	if p == nil {
		return true
	}
	switch t.typ(p) {
	case "member_expression":
		return false
	case "call_expression", "new_expression":
		f := t.field(p, "function")
		if f == nil {
			f = t.field(p, "constructor")
		}
		if f != nil && f.StartByte() == n.StartByte() && f.EndByte() == n.EndByte() {
			return false
		}
	}
	return true
}

func (x *jsExtractor) call(n, fn *gts.Node, isNew bool) Call {
	t := x.t
	c := Call{
		Names:    x.names(fn),
		Callee:   t.text(fn),
		New:      isNew,
		Kw:       map[string]Value{},
		Line:     line(n),
		Column:   column(n),
		EndLine:  int(n.EndPoint().Row) + 1,
		Function: enclosing(t, n, jsFuncKinds),
		Snippet:  t.snippet(n),
	}
	for _, a := range t.named(t.field(n, "arguments")) {
		if t.typ(a) == "comment" {
			continue
		}
		c.Args = append(c.Args, x.value(a))
	}
	return c
}

func (x *jsExtractor) value(n *gts.Node) Value {
	t := x.t
	n = x.unwrap(n)
	if n == nil {
		return Value{}
	}
	switch t.typ(n) {
	case "identifier":
		if v, ok := x.b.lookupConst(t.text(n)); ok {
			return v
		}
		if ns := x.names(n); ns != nil {
			return Value{Kind: VName, Names: ns, Text: t.text(n)}
		}
		return Value{Text: t.text(n)}
	case "member_expression":
		if ns := x.names(n); ns != nil {
			return Value{Kind: VName, Names: ns, Text: t.text(n)}
		}
		return Value{Text: t.text(n)}
	case "call_expression", "new_expression":
		fn := t.field(n, "function")
		if fn == nil {
			fn = t.field(n, "constructor")
		}
		if ns := x.names(fn); ns != nil {
			return Value{Kind: VCall, Names: ns, Text: t.text(n)}
		}
		return Value{Text: t.text(n)}
	case "object":
		obj := Value{Kind: VObject, Fields: map[string]Value{}, Text: t.text(n)}
		for _, p := range t.named(n) {
			switch t.typ(p) {
			case "pair":
				k := t.field(p, "key")
				key := t.text(k)
				if lv := x.literal(k); lv.Kind == VString {
					key = lv.Str
				}
				obj.Fields[key] = x.value(t.field(p, "value"))
			case "shorthand_property_identifier":
				id := t.text(p)
				if v, ok := x.b.lookupConst(id); ok {
					obj.Fields[id] = v
				} else {
					obj.Fields[id] = Value{Text: id}
				}
			case "spread_element":
				// unknown keys may be added; keep what we know
			}
		}
		return obj
	}
	return x.literal(n)
}

func (x *jsExtractor) literal(n *gts.Node) Value {
	t := x.t
	n = x.unwrap(n)
	if n == nil {
		return Value{}
	}
	text := t.text(n)
	switch t.typ(n) {
	case "number":
		if v, ok := parseIntLiteral(text); ok {
			return Value{Kind: VInt, Int: v, Text: text}
		}
	case "true":
		return Value{Kind: VBool, Bool: true, Text: text}
	case "false":
		return Value{Kind: VBool, Bool: false, Text: text}
	case "null", "undefined":
		return Value{Kind: VNull, Text: text}
	case "string":
		var b strings.Builder
		for _, ch := range t.named(n) {
			switch t.typ(ch) {
			case "string_fragment", "escape_sequence":
				b.WriteString(t.text(ch))
			}
		}
		return Value{Kind: VString, Str: b.String(), Text: text}
	case "template_string":
		var b strings.Builder
		for _, ch := range t.named(n) {
			switch t.typ(ch) {
			case "string_fragment", "escape_sequence":
				b.WriteString(t.text(ch))
			case "template_substitution":
				return Value{Text: text}
			}
		}
		return Value{Kind: VString, Str: b.String(), Text: text}
	case "binary_expression":
		l, r := x.value(t.field(n, "left")), x.value(t.field(n, "right"))
		if t.text(t.field(n, "operator")) == "+" && l.Kind == VString && r.Kind == VString {
			return Value{Kind: VString, Str: l.Str + r.Str, Text: text}
		}
	case "identifier":
		if v, ok := x.b.lookupConst(text); ok {
			return v
		}
	}
	return Value{Text: text}
}
