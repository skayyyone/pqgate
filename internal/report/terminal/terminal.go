// Package terminal renders a human-readable report for consoles and CI logs.
package terminal

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/skayyyone/pqgate/internal/model"
)

// Options control terminal output.
type Options struct {
	Color   bool
	ShowAll bool // include info findings and findings in tests
	Explain bool // print every score deduction
	Max     int  // max findings to list (0 = 50)
}

type palette struct{ red, yellow, blue, gray, green, bold, reset string }

func colors(on bool) palette {
	if !on {
		return palette{}
	}
	return palette{"\x1b[31m", "\x1b[33m", "\x1b[36m", "\x1b[90m", "\x1b[32m", "\x1b[1m", "\x1b[0m"}
}

func (p palette) sev(s model.Severity) string {
	label := fmt.Sprintf("%-8s", strings.ToUpper(s.String()))
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return p.red + p.bold + label + p.reset
	case model.SeverityMedium:
		return p.yellow + label + p.reset
	case model.SeverityLow:
		return p.blue + label + p.reset
	}
	return p.gray + label + p.reset
}

// Write renders the report.
func Write(w io.Writer, r *model.Report, opt Options) error {
	c := colors(opt.Color)
	max := opt.Max
	if max <= 0 {
		max = 50
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%spqgate %s%s  %s\n", c.bold, r.Version, c.reset, summaryLine(r))
	fmt.Fprintf(&b, "%sPolicies: %s%s\n\n", c.gray, strings.Join(r.Policies, ", "), c.reset)

	var shown, hiddenInfo, hiddenTests int
	for _, f := range r.Findings {
		if f.Suppressed != nil || f.Severity == model.SeverityNone {
			continue
		}
		if !opt.ShowAll {
			if f.Evidence.Context == model.ContextTest || f.Evidence.Context == model.ContextExample {
				hiddenTests++
				continue
			}
			if f.Severity <= model.SeverityInfo {
				hiddenInfo++
				continue
			}
		}
		if shown >= max {
			continue
		}
		shown++
		w0 := f.Worst()
		marker := " "
		if f.Gating {
			marker = c.red + "✗" + c.reset
		} else if f.Existing {
			marker = c.gray + "=" + c.reset
		}
		fmt.Fprintf(&b, "%s %s %s%s%s  %s\n", marker, c.sev(f.Severity), c.bold, f.Algorithm.Name, c.reset, f.Evidence.Location)
		if f.Evidence.Message != "" {
			fmt.Fprintf(&b, "             %s", f.Evidence.Message)
			if len(f.Evidence.Unresolved) > 0 {
				fmt.Fprintf(&b, " %s(unresolved: %s)%s", c.gray, strings.Join(f.Evidence.Unresolved, ", "), c.reset)
			}
			if f.Evidence.Context != model.ContextProduction {
				fmt.Fprintf(&b, " %s[%s]%s", c.gray, f.Evidence.Context, c.reset)
			}
			b.WriteString("\n")
		}
		if w0 != nil {
			fmt.Fprintf(&b, "             %s%s%s\n", c.gray, w0.Message, c.reset)
			fmt.Fprintf(&b, "             %s%s · %s · %s%s\n", c.gray, f.ID, w0.RuleID, f.RuleID, c.reset)
		}
	}
	if shown == 0 {
		fmt.Fprintf(&b, "%sNo findings at low severity or above.%s\n", c.green, c.reset)
	}
	var notes []string
	if n := countAbove(r, max); n > 0 {
		notes = append(notes, fmt.Sprintf("%d more not shown", n))
	}
	if hiddenInfo > 0 {
		notes = append(notes, fmt.Sprintf("%d info", hiddenInfo))
	}
	if hiddenTests > 0 {
		notes = append(notes, fmt.Sprintf("%d in tests/examples (not gating)", hiddenTests))
	}
	if r.Stats.Suppressed > 0 {
		notes = append(notes, fmt.Sprintf("%d suppressed", r.Stats.Suppressed))
	}
	if len(notes) > 0 {
		fmt.Fprintf(&b, "\n%sHidden: %s. Use --show-all to list everything.%s\n", c.gray, strings.Join(notes, ", "), c.reset)
	}

	if fixes := topFixes(r, 5); len(fixes) > 0 {
		fmt.Fprintf(&b, "\n%sTop fixes%s\n", c.bold, c.reset)
		for _, fx := range fixes {
			fmt.Fprintf(&b, "  • %s (%s): %s\n", fx.title, plural(fx.count, "finding"), fx.summary)
		}
	}

	gc := c.green
	switch r.Score.Grade {
	case "C":
		gc = c.yellow
	case "D", "F":
		gc = c.red
	}
	fmt.Fprintf(&b, "\n%sPQC readiness score: %s%d/100 (%s)%s\n", c.bold, gc, r.Score.Value, r.Score.Grade, c.reset)
	if opt.Explain {
		for _, d := range r.Score.Deductions {
			fmt.Fprintf(&b, "  -%5.2f  %s  %s\n", d.Points, d.FindingID, d.Reason)
		}
	} else if len(r.Score.Deductions) > 0 {
		fmt.Fprintf(&b, "%s(--explain-score lists all %d deductions)%s\n", c.gray, len(r.Score.Deductions), c.reset)
	}
	if r.FailOn > model.SeverityNone {
		if r.Stats.Gating > 0 {
			fmt.Fprintf(&b, "%s%sGate: FAIL%s - %d new finding(s) at or above %s\n", c.red, c.bold, c.reset, r.Stats.Gating, r.FailOn)
		} else {
			fmt.Fprintf(&b, "%s%sGate: PASS%s - no new findings at or above %s\n", c.green, c.bold, c.reset, r.FailOn)
		}
	}
	if len(r.Diagnostics) > 0 {
		fmt.Fprintf(&b, "%s%d diagnostic(s); see --format json for details%s\n", c.gray, len(r.Diagnostics), c.reset)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func countAbove(r *model.Report, max int) int {
	n := 0
	for _, f := range r.Findings {
		if f.Suppressed == nil && f.Severity > model.SeverityInfo && f.Evidence.Context == model.ContextProduction {
			n++
		}
	}
	if n > max {
		return n - max
	}
	return 0
}

func summaryLine(r *model.Report) string {
	var langs []string
	for l, n := range r.Stats.ByLanguage {
		langs = append(langs, fmt.Sprintf("%s %d", l, n))
	}
	sort.Strings(langs)
	s := fmt.Sprintf("scanned %d files", r.Stats.FilesScanned)
	if len(langs) > 0 {
		s += " (" + strings.Join(langs, ", ") + ")"
	}
	return s + fmt.Sprintf(" in %.1fs", float64(r.Stats.DurationMS)/1000)
}

type fixCount struct {
	id, title, summary string
	count              int
}

func topFixes(r *model.Report, n int) []fixCount {
	m := map[string]*fixCount{}
	for _, f := range r.Findings {
		if f.Fix == nil || f.Suppressed != nil || f.Severity <= model.SeverityInfo || f.Evidence.Context != model.ContextProduction {
			continue
		}
		fc, ok := m[f.Fix.ID]
		if !ok {
			fc = &fixCount{id: f.Fix.ID, title: f.Fix.Title, summary: f.Fix.Summary}
			m[f.Fix.ID] = fc
		}
		fc.count++
	}
	var out []fixCount
	for _, v := range m {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].count != out[j].count {
			return out[i].count > out[j].count
		}
		return out[i].id < out[j].id
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
