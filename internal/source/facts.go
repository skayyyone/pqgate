package source

import (
	"strconv"
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

// ValueKind says what an argument value is known to be.
type ValueKind int

// Value kinds.
const (
	VUnknown ValueKind = iota
	VString
	VInt
	VBool
	VNull
	VName   // a reference to a qualified name (e.g. ec.SECP256R1)
	VCall   // the result of calling a qualified name
	VObject // an object/dict literal with known keys
)

// Value is a statically known (or explicitly unknown) expression value.
type Value struct {
	Kind   ValueKind
	Str    string
	Int    int64
	Bool   bool
	Names  []string // candidate qualified names for VName / VCall
	Fields map[string]Value
	Text   string // source text, for messages
}

// Known reports whether the value was resolved statically.
func (v Value) Known() bool { return v.Kind != VUnknown }

// Scalar renders a resolved value as a string. For names it returns the
// last path segment ("cryptography...ec.SECP256R1" -> "SECP256R1").
func (v Value) Scalar() (string, bool) {
	switch v.Kind {
	case VString:
		return v.Str, true
	case VInt:
		return strconv.FormatInt(v.Int, 10), true
	case VBool:
		return strconv.FormatBool(v.Bool), true
	case VNull:
		return "null", true
	case VName, VCall:
		if len(v.Names) > 0 {
			n := v.Names[0]
			if i := strings.LastIndexByte(n, '.'); i >= 0 {
				return n[i+1:], true
			}
			return n, true
		}
	}
	return "", false
}

// Call is one call or object construction site.
type Call struct {
	Names    []string // candidate qualified names of the callee
	Callee   string   // callee as written
	New      bool
	Args     []Value
	Kw       map[string]Value
	Line     int
	Column   int
	EndLine  int
	Function string
	Snippet  string
}

// Ref is a qualified-name reference that is not itself called
// (e.g. SecurityAlgorithms.RsaSha256).
type Ref struct {
	Names    []string
	Text     string
	Line     int
	Column   int
	Function string
	Snippet  string
}

// Facts is everything rules can match in one file.
type Facts struct {
	Language  string
	Calls     []Call
	Refs      []Ref
	HasErrors bool
}

// bindings maps local names to qualified names and constants.
type bindings struct {
	names  map[string]string
	consts map[string]Value
	// ambiguous names were assigned more than one distinct value.
	ambiguous map[string]bool
}

func newBindings() *bindings {
	return &bindings{names: map[string]string{}, consts: map[string]Value{}, ambiguous: map[string]bool{}}
}

func (b *bindings) bind(local, qname string) {
	if local == "" || qname == "" {
		return
	}
	if prev, ok := b.names[local]; ok && prev != qname {
		b.ambiguous[local] = true
		return
	}
	b.names[local] = qname
}

func (b *bindings) setConst(name string, v Value) {
	if name == "" {
		return
	}
	if !v.Known() {
		// Assigned something we cannot evaluate: the name is not a constant.
		b.ambiguous[name] = true
		return
	}
	if prev, ok := b.consts[name]; ok {
		if prev.Kind != v.Kind || prev.Str != v.Str || prev.Int != v.Int || prev.Bool != v.Bool {
			b.ambiguous[name] = true
		}
		return
	}
	b.consts[name] = v
}

func (b *bindings) lookupName(local string) (string, bool) {
	if b.ambiguous[local] {
		return "", false
	}
	q, ok := b.names[local]
	return q, ok
}

func (b *bindings) lookupConst(local string) (Value, bool) {
	if b.ambiguous[local] {
		return Value{}, false
	}
	v, ok := b.consts[local]
	return v, ok
}

// enclosing returns a readable name for the function around n.
func enclosing(t *tree, n *gts.Node, kinds map[string]string) string {
	var parts []string
	for p := n.Parent(); p != nil; p = p.Parent() {
		field, ok := kinds[t.typ(p)]
		if !ok {
			continue
		}
		var name string
		if field == "@declarator" {
			// arrow function / function expression assigned to a variable
			if par := p.Parent(); par != nil && t.typ(par) == "variable_declarator" {
				name = t.text(t.field(par, "name"))
			}
		} else {
			name = t.text(t.field(p, field))
		}
		if name != "" {
			parts = append([]string{name}, parts...)
		}
	}
	return strings.Join(parts, ".")
}

func parseIntLiteral(s string) (int64, bool) {
	s = strings.ReplaceAll(strings.TrimSpace(s), "_", "")
	s = strings.TrimRight(s, "uUlLnN")
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 0, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
