package source

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

var csFuncKinds = map[string]string{
	"method_declaration":       "name",
	"constructor_declaration":  "name",
	"local_function_statement": "name",
	"property_declaration":     "name",
	"class_declaration":        "name",
	"struct_declaration":       "name",
	"record_declaration":       "name",
	"interface_declaration":    "name",
}

// CSharpProject holds project-wide facts: `global using` directives apply
// to every file in a project.
type CSharpProject struct {
	GlobalNamespaces []string
	GlobalAliases    map[string]string
}

type csExtractor struct {
	t          *tree
	b          *bindings
	namespaces []string
	aliases    map[string]string
	localTypes map[string]bool
}

// CSharpGlobals extracts `global using` directives from one file.
func CSharpGlobals(src []byte) (namespaces []string, aliases map[string]string, err error) {
	t, err := parse(CSharp, src)
	if err != nil {
		return nil, nil, err
	}
	defer t.release()
	aliases = map[string]string{}
	for _, n := range t.named(t.root()) {
		if t.typ(n) != "using_directive" || !t.hasToken(n, "global") || t.hasToken(n, "static") {
			continue
		}
		alias, target := usingParts(t, n)
		if alias != "" {
			aliases[alias] = target
		} else if target != "" {
			namespaces = append(namespaces, target)
		}
	}
	return namespaces, aliases, nil
}

func usingParts(t *tree, n *gts.Node) (alias, target string) {
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		if ch == nil || !ch.IsNamed() {
			continue
		}
		if n.FieldNameForChild(i, t.lang) == "name" && alias == "" && t.typ(ch) == "identifier" && hasEquals(t, n) {
			alias = t.text(ch)
			continue
		}
		switch t.typ(ch) {
		case "qualified_name", "identifier", "alias_qualified_name", "generic_name":
			target = csTypeName(t, ch)
		}
	}
	return alias, target
}

func hasEquals(t *tree, n *gts.Node) bool { return t.hasToken(n, "=") }

// csTypeName renders a (possibly qualified/generic) name without type
// arguments or a global:: prefix.
func csTypeName(t *tree, n *gts.Node) string {
	switch t.typ(n) {
	case "identifier":
		return t.text(n)
	case "generic_name":
		for _, ch := range t.named(n) {
			if t.typ(ch) == "identifier" {
				return t.text(ch)
			}
		}
	case "qualified_name":
		q, nm := t.field(n, "qualifier"), t.field(n, "name")
		if q != nil && nm != nil {
			left := csTypeName(t, q)
			right := csTypeName(t, nm)
			if left == "" || right == "" {
				return ""
			}
			return left + "." + right
		}
	case "alias_qualified_name":
		// global::System.X -> System.X
		nm := t.field(n, "name")
		if nm != nil {
			return csTypeName(t, nm)
		}
	case "member_access_expression":
		e, nm := t.field(n, "expression"), t.field(n, "name")
		if e != nil && nm != nil {
			left := csTypeName(t, e)
			right := csTypeName(t, nm)
			if left == "" || right == "" {
				return ""
			}
			return left + "." + right
		}
	case "predefined_type":
		return t.text(n)
	}
	return ""
}

func extractCSharp(t *tree, proj *CSharpProject) *Facts {
	x := &csExtractor{t: t, b: newBindings(), aliases: map[string]string{}, localTypes: map[string]bool{}}
	if proj != nil {
		x.namespaces = append(x.namespaces, proj.GlobalNamespaces...)
		for k, v := range proj.GlobalAliases {
			x.aliases[k] = v
		}
	}
	root := t.root()
	x.collect(root)
	f := &Facts{Language: CSharp, HasErrors: root.HasError()}
	walk(root, func(n *gts.Node) bool {
		switch t.typ(n) {
		case "invocation_expression":
			f.Calls = append(f.Calls, x.call(n, t.field(n, "function"), false))
		case "object_creation_expression":
			f.Calls = append(f.Calls, x.call(n, t.field(n, "type"), true))
		case "member_access_expression":
			if x.isStandaloneRef(n) {
				if names := x.names(n); len(names) > 0 {
					f.Refs = append(f.Refs, Ref{Names: names, Text: t.text(n), Line: line(n), Column: column(n),
						Function: enclosing(t, n, csFuncKinds), Snippet: t.snippet(n)})
				}
			}
		}
		return true
	})
	return f
}

func (x *csExtractor) collect(root *gts.Node) {
	t := x.t
	walk(root, func(n *gts.Node) bool {
		switch t.typ(n) {
		case "using_directive":
			if t.hasToken(n, "static") {
				return false
			}
			alias, target := usingParts(t, n)
			if alias != "" {
				x.aliases[alias] = target
			} else if target != "" {
				x.namespaces = append(x.namespaces, target)
			}
			return false
		case "namespace_declaration", "file_scoped_namespace_declaration":
			if nm := t.field(n, "name"); nm != nil {
				ns := csTypeName(t, nm)
				// Code inside namespace A.B sees A.B and A.
				parts := strings.Split(ns, ".")
				for i := len(parts); i > 0; i-- {
					x.namespaces = append(x.namespaces, strings.Join(parts[:i], "."))
				}
			}
		case "class_declaration", "struct_declaration", "record_declaration", "interface_declaration", "enum_declaration":
			if nm := t.field(n, "name"); nm != nil {
				x.localTypes[t.text(nm)] = true
			}
		case "variable_declarator":
			name := t.field(n, "name")
			if name == nil {
				return true
			}
			if val := declaratorValue(t, n); val != nil {
				x.b.setConst(t.text(name), x.literal(val))
			}
		case "assignment_expression":
			// a later assignment makes a "constant" unreliable
			if l := t.field(n, "left"); l != nil && t.typ(l) == "identifier" {
				x.b.setConst(t.text(l), Value{})
			}
		}
		return true
	})
}

func declaratorValue(t *tree, n *gts.Node) *gts.Node {
	var val *gts.Node
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		if ch == nil || !ch.IsNamed() {
			continue
		}
		if n.FieldNameForChild(i, t.lang) == "name" {
			continue
		}
		if t.typ(ch) == "equals_value_clause" {
			if inner := t.named(ch); len(inner) > 0 {
				return inner[0]
			}
		}
		if t.typ(ch) == "bracketed_argument_list" {
			continue
		}
		val = ch
	}
	return val
}

// names returns candidate fully qualified names for a dotted expression.
func (x *csExtractor) names(n *gts.Node) []string {
	t := x.t
	text := csTypeName(t, n)
	if text == "" {
		return nil
	}
	parts := strings.SplitN(text, ".", 2)
	head, rest := parts[0], ""
	if len(parts) == 2 {
		rest = parts[1]
	}
	if target, ok := x.aliases[head]; ok {
		return []string{joinName(target, rest)}
	}
	if x.localTypes[head] {
		return nil // the project's own type shadows any imported one
	}
	out := []string{text}
	seen := map[string]bool{text: true}
	for _, ns := range x.namespaces {
		c := ns + "." + text
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

func (x *csExtractor) isStandaloneRef(n *gts.Node) bool {
	t := x.t
	p := n.Parent()
	if p == nil {
		return true
	}
	switch t.typ(p) {
	case "member_access_expression":
		return false
	case "invocation_expression":
		if f := t.field(p, "function"); f != nil && f.StartByte() == n.StartByte() && f.EndByte() == n.EndByte() {
			return false
		}
	}
	return true
}

func (x *csExtractor) call(n, fn *gts.Node, isNew bool) Call {
	t := x.t
	c := Call{
		Callee:   t.text(fn),
		New:      isNew,
		Kw:       map[string]Value{},
		Line:     line(n),
		Column:   column(n),
		EndLine:  int(n.EndPoint().Row) + 1,
		Function: enclosing(t, n, csFuncKinds),
		Snippet:  t.snippet(n),
	}
	if fn != nil {
		c.Names = x.names(fn)
	}
	var args *gts.Node
	if a := t.field(n, "arguments"); a != nil {
		args = a
	}
	for _, a := range t.named(args) {
		if t.typ(a) != "argument" {
			continue
		}
		var name string
		var val *gts.Node
		for i := 0; i < a.ChildCount(); i++ {
			ch := a.Child(i)
			if ch == nil || !ch.IsNamed() {
				continue
			}
			if a.FieldNameForChild(i, t.lang) == "name" {
				name = t.text(ch)
				continue
			}
			val = ch
		}
		v := x.value(val)
		if name != "" {
			c.Kw[name] = v
		} else {
			c.Args = append(c.Args, v)
		}
	}
	return c
}

func (x *csExtractor) value(n *gts.Node) Value {
	t := x.t
	if n == nil {
		return Value{}
	}
	switch t.typ(n) {
	case "identifier":
		if v, ok := x.b.lookupConst(t.text(n)); ok {
			return v
		}
		return Value{Text: t.text(n)}
	case "member_access_expression", "qualified_name":
		if ns := x.names(n); ns != nil {
			return Value{Kind: VName, Names: ns, Text: t.text(n)}
		}
		return Value{Text: t.text(n)}
	case "invocation_expression":
		if ns := x.names(t.field(n, "function")); ns != nil {
			return Value{Kind: VCall, Names: ns, Text: t.text(n)}
		}
		return Value{Text: t.text(n)}
	case "object_creation_expression":
		if ns := x.names(t.field(n, "type")); ns != nil {
			return Value{Kind: VCall, Names: ns, Text: t.text(n)}
		}
		return Value{Text: t.text(n)}
	}
	return x.literal(n)
}

func (x *csExtractor) literal(n *gts.Node) Value {
	t := x.t
	if n == nil {
		return Value{}
	}
	text := t.text(n)
	switch t.typ(n) {
	case "integer_literal":
		if v, ok := parseIntLiteral(text); ok {
			return Value{Kind: VInt, Int: v, Text: text}
		}
	case "boolean_literal":
		return Value{Kind: VBool, Bool: text == "true", Text: text}
	case "null_literal":
		return Value{Kind: VNull, Text: text}
	case "string_literal":
		var b strings.Builder
		for _, ch := range t.named(n) {
			switch t.typ(ch) {
			case "string_literal_content", "escape_sequence":
				b.WriteString(t.text(ch))
			}
		}
		return Value{Kind: VString, Str: b.String(), Text: text}
	case "verbatim_string_literal":
		s := strings.TrimPrefix(text, "@")
		s = strings.TrimSuffix(strings.TrimPrefix(s, `"`), `"`)
		return Value{Kind: VString, Str: strings.ReplaceAll(s, `""`, `"`), Text: text}
	case "raw_string_literal":
		s := strings.Trim(text, `"`)
		return Value{Kind: VString, Str: s, Text: text}
	case "parenthesized_expression":
		if ch := t.named(n); len(ch) == 1 {
			return x.value(ch[0])
		}
	case "binary_expression":
		l, r := x.value(t.field(n, "left")), x.value(t.field(n, "right"))
		if t.hasToken(n, "+") && l.Kind == VString && r.Kind == VString {
			return Value{Kind: VString, Str: l.Str + r.Str, Text: text}
		}
		if l.Kind == VInt && r.Kind == VInt {
			switch {
			case t.hasToken(n, "*"):
				return Value{Kind: VInt, Int: l.Int * r.Int, Text: text}
			case t.hasToken(n, "+"):
				return Value{Kind: VInt, Int: l.Int + r.Int, Text: text}
			}
		}
	case "identifier":
		if v, ok := x.b.lookupConst(text); ok {
			return v
		}
	}
	return Value{Text: text}
}
