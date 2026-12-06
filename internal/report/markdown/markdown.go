// Package markdown renders the pull-request comment body.
package markdown

import (
	"fmt"
	"io"
	"strings"

	"github.com/skayyyone/pqgate/internal/model"
)

// Marker identifies pqgate's comment so the Action can update it in place.
const Marker = "<!-- pqgate-report -->"

func esc(s string) string {
	r := strings.NewReplacer("|", "\\|", "\n", " ", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

// Write renders a concise PR comment.
func Write(w io.Writer, r *model.Report) error {
	var b strings.Builder
	b.WriteString(Marker + "\n")
	status := "✅ **pqgate: passed**"
	if r.Stats.Gating > 0 {
		status = fmt.Sprintf("❌ **pqgate: %d new finding(s) at or above %s**", r.Stats.Gating, r.FailOn)
	}
	fmt.Fprintf(&b, "%s · PQC readiness score **%d/100 (%s)** · policies: %s\n\n", status, r.Score.Value, r.Score.Grade, strings.Join(r.Policies, ", "))

	var rows []*model.Finding
	for _, f := range r.Findings {
		if f.Suppressed == nil && !f.Existing && f.Severity > model.SeverityInfo && f.Evidence.Context == model.ContextProduction {
			rows = append(rows, f)
		}
	}
	if len(rows) == 0 {
		b.WriteString("No new quantum-vulnerable or broken cryptography in this change.\n")
	} else {
		b.WriteString("| Severity | Algorithm | Location | Why |\n|---|---|---|---|\n")
		limit := 25
		for i, f := range rows {
			if i == limit {
				fmt.Fprintf(&b, "\n…and %d more. See the SARIF results in the Security tab.\n", len(rows)-limit)
				break
			}
			why := ""
			if wv := f.Worst(); wv != nil {
				why = wv.Title
			}
			fmt.Fprintf(&b, "| %s | `%s` | `%s` | %s |\n", strings.ToUpper(f.Severity.String()), esc(f.Algorithm.Name), esc(f.Evidence.Location.String()), esc(why))
		}
	}
	var existing int
	for _, f := range r.Findings {
		if f.Existing && f.Suppressed == nil && f.Severity > model.SeverityInfo {
			existing++
		}
	}
	if existing > 0 {
		fmt.Fprintf(&b, "\n<sub>%d existing finding(s) from the baseline/base branch are not counted.</sub>\n", existing)
	}
	b.WriteString("\n<sub>Readiness evidence for NIST IR 8547 / CNSA 2.0, not a compliance certification. Suppress a finding with `pqgate:ignore <rule-id> -- <reason>`.</sub>\n")
	_, err := io.WriteString(w, b.String())
	return err
}
