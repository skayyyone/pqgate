package source

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

var pyFuncKinds = map[string]string{
	"function_definition": "name",
	"class_definition":    "name",
}

type pyExtractor struct {
	t *tree
	b *bindings
}

func extractPython(t *tree) *Facts {
	x := &pyExtractor{t: t, b: newBindings()}
	root := t.root()
	x.collectImports(root)
	x.collectAssignments(root)
	f := &Facts{Language: Python, HasErrors: root.HasError()}
	walk(root, func(n *gts.Node) bool {
		switch t.typ(n) {
		case "call":
			f.Calls = append(f.Calls, x.call(n))
		case "attribute":
			if x.isStandaloneRef(n) {
				if names := x.names(n); len(names) > 0 {
					f.Refs = append(f.Refs, Ref{Names: names, Text: t.text(n), Line: line(n), Column: column(n),
						Function: enclosing(t, n, pyFuncKinds), Snippet: t.snippet(n)})
				}
			}
		}
		return true
	})
	return f
}

func (x *pyExtractor) collectImports(root *gts.Node) {
	t := x.t
	walk(root, func(n *gts.Node) bool {
		switch t.typ(n) {
		case "import_statement":
			for i := 0; i < n.ChildCount(); i++ {
				ch := n.Child(i)
				if n.FieldNameForChild(i, t.lang) != "name" {
					continue
				}
				switch t.typ(ch) {
				case "dotted_name":
					// import a.b.c binds "a"
					full := t.text(ch)
					head := strings.SplitN(full, ".", 2)[0]
					x.b.bind(head, head)
				case "aliased_import":
					x.b.bind(t.text(t.field(ch, "alias")), dotted(t.text(t.field(ch, "name"))))
				}
			}
			return false
		case "import_from_statement":
			mod := t.field(n, "module_name")
			if mod == nil || t.typ(mod) == "relative_import" {
				return false // local package import
			}
			modName := dotted(t.text(mod))
			for i := 0; i < n.ChildCount(); i++ {
				ch := n.Child(i)
				if n.FieldNameForChild(i, t.lang) != "name" {
					continue
				}
				switch t.typ(ch) {
				case "dotted_name":
					name := dotted(t.text(ch))
					x.b.bind(name, modName+"."+name)
				case "aliased_import":
					name := dotted(t.text(t.field(ch, "name")))
					x.b.bind(t.text(t.field(ch, "alias")), modName+"."+name)
				}
			}
			return false
		}
		return true
	})
}

// collectAssignments records NAME = <literal> constants and
// NAME = <module.attr> aliases. Two passes let aliases build on aliases.
func (x *pyExtractor) collectAssignments(root *gts.Node) {
	t := x.t
	var assigns [][2]*gts.Node
	walk(root, func(n *gts.Node) bool {
		if t.typ(n) == "assignment" {
			l, r := t.field(n, "left"), t.field(n, "right")
			if l != nil && r != nil && t.typ(l) == "identifier" {
				assigns = append(assigns, [2]*gts.Node{l, r})
			}
		}
		return true
	})
	for pass := 0; pass < 2; pass++ {
		for _, a := range assigns {
			name := t.text(a[0])
			switch t.typ(a[1]) {
			case "identifier", "attribute":
				if pass == 1 {
					if ns := x.names(a[1]); len(ns) == 1 {
						x.b.bind(name, ns[0])
					}
				}
			default:
				if pass == 0 {
					x.b.setConst(name, x.literal(a[1]))
				}
			}
		}
	}
}

func dotted(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, " ", "")), "")
}

// names resolves an identifier/attribute chain to a qualified name.
func (x *pyExtractor) names(n *gts.Node) []string {
	t := x.t
	var parts []string
	cur := n
	for {
		switch t.typ(cur) {
		case "attribute":
			parts = append([]string{t.text(t.field(cur, "attribute"))}, parts...)
			cur = t.field(cur, "object")
			continue
		case "identifier":
			q, ok := x.b.lookupName(t.text(cur))
			if !ok {
				return nil
			}
			return []string{strings.Join(append([]string{q}, parts...), ".")}
		}
		return nil
	}
}

func (x *pyExtractor) isStandaloneRef(n *gts.Node) bool {
	p := n.Parent()
	if p == nil {
		return true
	}
	switch x.t.typ(p) {
	case "attribute":
		return false // part of a longer chain
	case "call":
		if f := x.t.field(p, "function"); f != nil && f.StartByte() == n.StartByte() && f.EndByte() == n.EndByte() {
			return false
		}
	}
	return true
}

func (x *pyExtractor) call(n *gts.Node) Call {
	t := x.t
	fn := t.field(n, "function")
	c := Call{
		Names:    x.names(fn),
		Callee:   t.text(fn),
		Kw:       map[string]Value{},
		Line:     line(n),
		Column:   column(n),
		EndLine:  int(n.EndPoint().Row) + 1,
		Function: enclosing(t, n, pyFuncKinds),
		Snippet:  t.snippet(n),
	}
	args := t.field(n, "arguments")
	for _, a := range t.named(args) {
		switch t.typ(a) {
		case "keyword_argument":
			c.Kw[t.text(t.field(a, "name"))] = x.value(t.field(a, "value"))
		case "list_splat", "dictionary_splat", "comment":
			// unknown shape: stop positional tracking for splats
			if t.typ(a) == "list_splat" {
				c.Args = append(c.Args, Value{Kind: VUnknown, Text: t.text(a)})
			}
		default:
			c.Args = append(c.Args, x.value(a))
		}
	}
	return c
}

func (x *pyExtractor) value(n *gts.Node) Value {
	t := x.t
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
	case "attribute":
		if ns := x.names(n); ns != nil {
			return Value{Kind: VName, Names: ns, Text: t.text(n)}
		}
		return Value{Text: t.text(n)}
	case "call":
		fn := t.field(n, "function")
		if ns := x.names(fn); ns != nil {
			return Value{Kind: VCall, Names: ns, Text: t.text(n)}
		}
		return Value{Text: t.text(n)}
	case "dictionary":
		obj := Value{Kind: VObject, Fields: map[string]Value{}, Text: t.text(n)}
		for _, p := range t.named(n) {
			if t.typ(p) != "pair" {
				continue
			}
			k := x.literal(t.field(p, "key"))
			if k.Kind == VString {
				obj.Fields[k.Str] = x.value(t.field(p, "value"))
			}
		}
		return obj
	}
	return x.literal(n)
}

// literal evaluates literal expressions only (no name lookups for
// identifiers other than constants).
func (x *pyExtractor) literal(n *gts.Node) Value {
	t := x.t
	if n == nil {
		return Value{}
	}
	text := t.text(n)
	switch t.typ(n) {
	case "integer":
		if v, ok := parseIntLiteral(text); ok {
			return Value{Kind: VInt, Int: v, Text: text}
		}
	case "true":
		return Value{Kind: VBool, Bool: true, Text: text}
	case "false":
		return Value{Kind: VBool, Bool: false, Text: text}
	case "none":
		return Value{Kind: VNull, Text: text}
	case "string":
		var b strings.Builder
		for _, ch := range t.named(n) {
			switch t.typ(ch) {
			case "string_content":
				b.WriteString(t.text(ch))
			case "interpolation":
				return Value{Text: text}
			case "escape_sequence":
				b.WriteString(t.text(ch))
			}
		}
		return Value{Kind: VString, Str: b.String(), Text: text}
	case "concatenated_string":
		var b strings.Builder
		for _, ch := range t.named(n) {
			v := x.literal(ch)
			if v.Kind != VString {
				return Value{Text: text}
			}
			b.WriteString(v.Str)
		}
		return Value{Kind: VString, Str: b.String(), Text: text}
	case "parenthesized_expression":
		if ch := t.named(n); len(ch) == 1 {
			return x.value(ch[0])
		}
	case "identifier":
		if v, ok := x.b.lookupConst(text); ok {
			return v
		}
	}
	return Value{Text: text}
}
