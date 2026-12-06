// Package gate decides which findings fail a build: fingerprints that are
// stable across unrelated edits, a committed baseline, and inline
// suppressions that must carry a reason.
package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/skayyyone/pqgate/internal/model"
)

// Fingerprint hashes what identifies a finding independent of its line
// number: rule, normalized snippet, path, enclosing function and
// algorithm. Adding a line above the code does not create a "new" finding.
func Fingerprint(f *model.Finding) string {
	ev := f.Evidence
	loc := ev.Location
	h := sha256.New()
	for _, part := range []string{f.RuleID, normalizeSnippet(loc.Snippet), loc.Path, loc.Endpoint, loc.Function, f.Algorithm.Name} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

func normalizeSnippet(s string) string { return strings.Join(strings.Fields(s), " ") }

// AssignFingerprints sets Fingerprint and ID on every finding, numbering
// otherwise identical occurrences so each stays unique.
func AssignFingerprints(fs []*model.Finding) {
	count := map[string]int{}
	for _, f := range fs {
		fp := Fingerprint(f)
		count[fp]++
		if n := count[fp]; n > 1 {
			fp = fmt.Sprintf("%s-%d", fp, n)
		}
		f.Fingerprint = fp
		f.ID = "PQG-" + strings.ToUpper(fp[:8])
		if i := strings.LastIndexByte(fp, '-'); i > 0 {
			f.ID += fp[i:]
		}
	}
}

// Baseline is the committed list of accepted findings.
type Baseline struct {
	Version  int             `json:"version"`
	Created  string          `json:"created"`
	Findings []BaselineEntry `json:"findings"`

	set map[string]bool
}

// BaselineEntry is one accepted finding.
type BaselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"ruleId"`
	Location    string `json:"location"`
	Algorithm   string `json:"algorithm"`
	Reason      string `json:"reason,omitempty"`
}

// NewBaseline records every unsuppressed finding of a report.
func NewBaseline(r *model.Report, reason string) *Baseline {
	b := &Baseline{Version: 1, Created: time.Now().UTC().Format(time.RFC3339)}
	for _, f := range r.Findings {
		if f.Suppressed != nil || f.Severity == model.SeverityNone {
			continue
		}
		b.Findings = append(b.Findings, BaselineEntry{Fingerprint: f.Fingerprint, RuleID: f.RuleID,
			Location: f.Evidence.Location.String(), Algorithm: f.Algorithm.Name, Reason: reason})
	}
	sort.Slice(b.Findings, func(i, j int) bool { return b.Findings[i].Fingerprint < b.Findings[j].Fingerprint })
	return b
}

// LoadBaseline reads a baseline file.
func LoadBaseline(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if b.Version != 1 {
		return nil, fmt.Errorf("%s: unsupported baseline version %d", path, b.Version)
	}
	return &b, nil
}

// Save writes the baseline as stable, diff-friendly JSON.
func (b *Baseline) Save(path string) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// Add merges fingerprints (e.g. from the base branch) into the baseline.
func (b *Baseline) Add(fps ...string) {
	b.index()
	for _, fp := range fps {
		b.set[fp] = true
	}
}

func (b *Baseline) index() {
	if b.set == nil {
		b.set = map[string]bool{}
		for _, e := range b.Findings {
			b.set[e.Fingerprint] = true
		}
	}
}

// Contains reports whether a fingerprint is accepted.
func (b *Baseline) Contains(fp string) bool {
	if b == nil {
		return false
	}
	b.index()
	return b.set[fp]
}

// suppressRe matches: pqgate:ignore [rule-id[,rule-id...]] -- reason
var suppressRe = regexp.MustCompile(`pqgate:ignore(?:\s+([A-Za-z*][A-Za-z0-9_.*,\-]*))?(?:\s+--\s*(.*))?`)

// Suppression parses an inline suppression comment on a line.
// ok is false if the line has no suppression; a suppression without a
// reason is returned with an empty reason so callers can reject it.
func Suppression(line string) (rules []string, reason string, ok bool) {
	m := suppressRe.FindStringSubmatch(line)
	if m == nil {
		return nil, "", false
	}
	if m[1] != "" && m[1] != "--" {
		rules = strings.Split(m[1], ",")
	}
	reason = strings.TrimSpace(m[2])
	// strip trailing comment closers
	reason = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(reason, "*/"), "-->"))
	return rules, reason, true
}

// Matches reports whether a suppression's rule list covers a finding.
func Matches(rules []string, f *model.Finding) bool {
	if len(rules) == 0 {
		return true
	}
	for _, r := range rules {
		r = strings.TrimSpace(r)
		if r == "*" || r == f.RuleID {
			return true
		}
		for _, v := range f.Verdicts {
			if r == v.RuleID {
				return true
			}
		}
		if strings.HasSuffix(r, "*") && strings.HasPrefix(f.RuleID, strings.TrimSuffix(r, "*")) {
			return true
		}
	}
	return false
}
