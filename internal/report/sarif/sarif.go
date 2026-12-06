// Package sarif writes SARIF 2.1.0 for GitHub code scanning and other
// SARIF consumers. Only file-located findings with a verdict above "none"
// are emitted; network findings live in the CBOM, JSON and terminal output.
package sarif

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/skayyyone/pqgate/internal/model"
)

// Log is the SARIF root object (the subset pqgate emits).
type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run is one tool run.
type Run struct {
	Tool               Tool                   `json:"tool"`
	Results            []Result               `json:"results"`
	OriginalURIBaseIDs map[string]ArtifactLoc `json:"originalUriBaseIds,omitempty"`
	AutomationDetails  *AutomationDetails     `json:"automationDetails,omitempty"`
}

// AutomationDetails identifies the analysis category.
type AutomationDetails struct {
	ID string `json:"id"`
}

// Tool describes pqgate.
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver is the tool component.
type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri"`
	Rules          []Rule `json:"rules"`
}

// Rule is a reporting descriptor.
type Rule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription Message        `json:"shortDescription"`
	FullDescription  Message        `json:"fullDescription"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Help             *Help          `json:"help,omitempty"`
	DefaultConfig    Config         `json:"defaultConfiguration"`
	Properties       map[string]any `json:"properties,omitempty"`
}

// Help is the rule help text.
type Help struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

// Config is a rule's default configuration.
type Config struct {
	Level string `json:"level"`
}

// Message is a SARIF message.
type Message struct {
	Text string `json:"text"`
}

// Result is one finding.
type Result struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             Message           `json:"message"`
	Locations           []Location        `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	BaselineState       string            `json:"baselineState,omitempty"`
	Suppressions        []Suppression     `json:"suppressions,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

// Suppression records an in-source or baseline suppression.
type Suppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

// Location wraps a physical location.
type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

// PhysicalLocation is a file region.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLoc `json:"artifactLocation"`
	Region           *Region     `json:"region,omitempty"`
}

// ArtifactLoc is a file URI.
type ArtifactLoc struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

// Region is a line/column span.
type Region struct {
	StartLine   int      `json:"startLine"`
	StartColumn int      `json:"startColumn,omitempty"`
	Snippet     *Message `json:"snippet,omitempty"`
}

func level(s model.Severity) string {
	switch {
	case s >= model.SeverityHigh:
		return "error"
	case s == model.SeverityMedium:
		return "warning"
	}
	return "note"
}

// securitySeverity maps to GitHub's numeric scale (critical >= 9.0, high >= 7.0, medium >= 4.0).
func securitySeverity(s model.Severity) string {
	switch s {
	case model.SeverityCritical:
		return "9.5"
	case model.SeverityHigh:
		return "8.0"
	case model.SeverityMedium:
		return "5.5"
	case model.SeverityLow:
		return "3.0"
	}
	return "0.0"
}

func uri(p string) string {
	// SARIF URIs are relative, slash-separated and percent-encoded.
	var b strings.Builder
	for _, r := range p {
		switch r {
		case ' ':
			b.WriteString("%20")
		case '%':
			b.WriteString("%25")
		case '#':
			b.WriteString("%23")
		case '?':
			b.WriteString("%3F")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Build converts a report into a SARIF log.
func Build(r *model.Report) *Log {
	ruleIdx := map[string]int{}
	var rules []Rule
	var results []Result
	for _, f := range r.Findings {
		w := f.Worst()
		if w == nil || f.Severity <= model.SeverityInfo || f.Evidence.Location.Path == "" || f.Evidence.Location.Endpoint != "" {
			continue
		}
		// Code scanning alerts are for production code. Tests, examples and
		// fixtures, and findings whose severity was lowered (PQ fallbacks,
		// hybrid components), stay in the JSON report and CBOM: GitHub
		// takes an alert's severity from its rule, so they would show as
		// the rule's full severity.
		if f.Evidence.Context != model.ContextProduction || f.Severity < w.Severity {
			continue
		}
		idx, ok := ruleIdx[w.RuleID]
		if !ok {
			idx = len(rules)
			ruleIdx[w.RuleID] = idx
			help := fmt.Sprintf("%s. Example: %s\n\nSource: %s (%s)", w.Title, w.Message, w.Citation.Title, w.Citation.URL)
			md := fmt.Sprintf("**%s**\n\nExample: %s\n\nSource: [%s](%s)", w.Title, w.Message, w.Citation.Title, w.Citation.URL)
			if f.Fix != nil {
				help += "\n\nFix: " + f.Fix.Summary
				md += "\n\n**Fix:** " + f.Fix.Summary
			}
			rules = append(rules, Rule{
				ID: w.RuleID, Name: ruleName(w.RuleID),
				ShortDescription: Message{Text: w.Title},
				FullDescription:  Message{Text: w.Title + " (" + w.Citation.Title + ")"},
				HelpURI:          w.Citation.URL,
				Help:             &Help{Text: help, Markdown: md},
				DefaultConfig:    Config{Level: level(w.Severity)},
				Properties: map[string]any{
					"tags":              []string{"security", "cryptography", "post-quantum", w.Policy},
					"security-severity": securitySeverity(w.Severity),
					"precision":         "high",
				},
			})
		}
		loc := f.Evidence.Location
		region := &Region{StartLine: max(loc.Line, 1), StartColumn: loc.Column}
		if loc.Snippet != "" {
			region.Snippet = &Message{Text: loc.Snippet}
		}
		msg := fmt.Sprintf("%s: %s", f.Algorithm.Name, w.Message)
		if f.Evidence.Message != "" {
			msg = fmt.Sprintf("%s (%s). %s", f.Evidence.Message, f.Algorithm.Name, w.Message)
		}
		if len(f.Evidence.Unresolved) > 0 {
			msg += fmt.Sprintf(" Note: %s could not be resolved statically.", strings.Join(f.Evidence.Unresolved, ", "))
		}
		res := Result{
			RuleID: w.RuleID, RuleIndex: idx, Level: level(f.Severity), Message: Message{Text: msg},
			Locations:           []Location{{PhysicalLocation: PhysicalLocation{ArtifactLocation: ArtifactLoc{URI: uri(loc.Path), URIBaseID: "%SRCROOT%"}, Region: region}}},
			PartialFingerprints: map[string]string{"pqgateFingerprint/v1": f.Fingerprint},
			Properties: map[string]any{
				"pqgateId": f.ID, "detectionRule": f.RuleID, "algorithm": f.Algorithm.Name,
				"quantumStatus": string(f.Algorithm.Quantum), "context": string(f.Evidence.Context),
				"confidence": f.Evidence.Confidence,
			},
		}
		if f.Existing {
			res.BaselineState = "unchanged"
		} else {
			res.BaselineState = "new"
		}
		if f.Suppressed != nil {
			kind := "inSource"
			if f.Suppressed.Kind == "baseline" {
				kind = "external"
			}
			res.Suppressions = []Suppression{{Kind: kind, Justification: f.Suppressed.Reason}}
		}
		results = append(results, res)
	}
	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i].Locations[0].PhysicalLocation, results[j].Locations[0].PhysicalLocation
		if a.ArtifactLocation.URI != b.ArtifactLocation.URI {
			return a.ArtifactLocation.URI < b.ArtifactLocation.URI
		}
		return a.Region.StartLine < b.Region.StartLine
	})
	if results == nil {
		results = []Result{}
	}
	if rules == nil {
		rules = []Rule{}
	}
	return &Log{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []Run{{
			Tool:              Tool{Driver: Driver{Name: "pqgate", Version: r.Version, InformationURI: "https://github.com/skayyyone/pqgate", Rules: rules}},
			Results:           results,
			AutomationDetails: &AutomationDetails{ID: "pqgate/"},
		}},
	}
}

func ruleName(id string) string {
	parts := strings.FieldsFunc(id, func(r rune) bool { return r == '.' || r == '-' })
	var b strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		b.WriteString(strings.ToUpper(p[:1]) + p[1:])
	}
	return b.String()
}

// Write encodes the SARIF log.
func Write(w io.Writer, r *model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(Build(r))
}
