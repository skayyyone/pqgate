// Package source turns source files into "facts" (imports, calls,
// references, constant values) that detection rules match against.
//
// Parsing is done by a pure-Go tree-sitter runtime (gotreesitter), so the
// binary needs no C toolchain. All tree-sitter use is hidden behind this
// package so the runtime can be swapped without touching rules.
package source

import (
	"fmt"
	"strings"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars/c_sharp"
	"github.com/odvcencio/gotreesitter/grammars/javascript"
	"github.com/odvcencio/gotreesitter/grammars/python"
	"github.com/odvcencio/gotreesitter/grammars/tsx"
	"github.com/odvcencio/gotreesitter/grammars/typescript"
)

// Language identifiers used across pqgate.
const (
	Python     = "python"
	JavaScript = "javascript"
	TypeScript = "typescript"
	TSX        = "tsx"
	CSharp     = "csharp"
)

// RuleLanguage maps a parser language onto the rule pack it uses:
// JS, TS and TSX share one pack.
func RuleLanguage(lang string) string {
	switch lang {
	case JavaScript, TypeScript, TSX:
		return JavaScript
	}
	return lang
}

func language(lang string) (*gts.Language, error) {
	switch lang {
	case Python:
		return python.Language(), nil
	case JavaScript:
		return javascript.Language(), nil
	case TypeScript:
		return typescript.Language(), nil
	case TSX:
		return tsx.Language(), nil
	case CSharp:
		return c_sharp.Language(), nil
	}
	return nil, fmt.Errorf("unsupported language %q", lang)
}

// tree is a parsed file plus helpers bound to its language.
type tree struct {
	lang *gts.Language
	src  []byte
	t    *gts.Tree
}

func parse(lang string, src []byte) (*tree, error) {
	l, err := language(lang)
	if err != nil {
		return nil, err
	}
	p := gts.NewParser(l)
	t, err := p.Parse(src)
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	if t == nil || t.RootNode() == nil {
		return nil, fmt.Errorf("parse: empty tree")
	}
	return &tree{lang: l, src: src, t: t}, nil
}

func (t *tree) root() *gts.Node { return t.t.RootNode() }

func (t *tree) release() { t.t.Release() }

func (t *tree) typ(n *gts.Node) string {
	if n == nil {
		return ""
	}
	return n.Type(t.lang)
}

func (t *tree) text(n *gts.Node) string {
	if n == nil {
		return ""
	}
	return n.Text(t.src)
}

func (t *tree) field(n *gts.Node, name string) *gts.Node {
	if n == nil {
		return nil
	}
	return n.ChildByFieldName(name, t.lang)
}

// named returns the named children of n.
func (t *tree) named(n *gts.Node) []*gts.Node {
	if n == nil {
		return nil
	}
	c := n.NamedChildCount()
	out := make([]*gts.Node, 0, c)
	for i := 0; i < c; i++ {
		if ch := n.NamedChild(i); ch != nil {
			out = append(out, ch)
		}
	}
	return out
}

// hasToken reports whether n has an anonymous child token with this text.
func (t *tree) hasToken(n *gts.Node, tok string) bool {
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		if ch != nil && !ch.IsNamed() && t.text(ch) == tok {
			return true
		}
	}
	return false
}

// walk visits every node depth-first; returning false skips children.
func walk(n *gts.Node, fn func(*gts.Node) bool) {
	if n == nil {
		return
	}
	stack := []*gts.Node{n}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !fn(cur) {
			continue
		}
		for i := cur.ChildCount() - 1; i >= 0; i-- {
			if ch := cur.Child(i); ch != nil {
				stack = append(stack, ch)
			}
		}
	}
}

// line returns the 1-based line of n.
func line(n *gts.Node) int { return int(n.StartPoint().Row) + 1 }

func column(n *gts.Node) int { return int(n.StartPoint().Column) + 1 }

// snippet returns the trimmed source line containing n (capped).
func (t *tree) snippet(n *gts.Node) string {
	start := int(n.StartByte())
	if start > len(t.src) {
		return ""
	}
	ls := strings.LastIndexByte(string(t.src[:start]), '\n') + 1
	le := len(t.src)
	if i := strings.IndexByte(string(t.src[start:]), '\n'); i >= 0 {
		le = start + i
	}
	s := strings.TrimSpace(string(t.src[ls:le]))
	const max = 200
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

// Dump renders a tree with field names, for debugging rules.
func Dump(lang string, src []byte) (string, error) {
	tr, err := parse(lang, src)
	if err != nil {
		return "", err
	}
	defer tr.release()
	var b strings.Builder
	var rec func(n *gts.Node, field string, depth int)
	rec = func(n *gts.Node, field string, depth int) {
		if !n.IsNamed() {
			return
		}
		b.WriteString(strings.Repeat("  ", depth))
		if field != "" {
			b.WriteString(field + ": ")
		}
		b.WriteString(tr.typ(n))
		if n.ChildCount() == 0 {
			b.WriteString(" " + fmt.Sprintf("%q", tr.text(n)))
		}
		b.WriteString("\n")
		for i := 0; i < n.ChildCount(); i++ {
			if ch := n.Child(i); ch != nil {
				rec(ch, n.FieldNameForChild(i, tr.lang), depth+1)
			}
		}
	}
	rec(tr.root(), "", 0)
	return b.String(), nil
}
