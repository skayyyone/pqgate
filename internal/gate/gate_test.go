package gate

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/skayyyone/pqgate/internal/model"
)

func finding(rule, path string, line int, snippet, fn, alg string) *model.Finding {
	return &model.Finding{RuleID: rule, Algorithm: model.Algorithm{Name: alg},
		Evidence: model.Evidence{RuleID: rule, Location: model.Location{Path: path, Line: line, Snippet: snippet, Function: fn}},
		Severity: model.SeverityHigh}
}

func TestFingerprintStability(t *testing.T) {
	a := finding("r", "a.py", 10, "x = rsa.generate(2048)", "f", "RSA-2048")
	b := finding("r", "a.py", 99, "x  =  rsa.generate(2048)", "f", "RSA-2048") // moved, reformatted
	if Fingerprint(a) != Fingerprint(b) {
		t.Error("line moves and whitespace changes must not change the fingerprint")
	}
	for name, c := range map[string]*model.Finding{
		"path":      finding("r", "b.py", 10, "x = rsa.generate(2048)", "f", "RSA-2048"),
		"function":  finding("r", "a.py", 10, "x = rsa.generate(2048)", "g", "RSA-2048"),
		"algorithm": finding("r", "a.py", 10, "x = rsa.generate(2048)", "f", "RSA-3072"),
		"rule":      finding("q", "a.py", 10, "x = rsa.generate(2048)", "f", "RSA-2048"),
	} {
		if Fingerprint(a) == Fingerprint(c) {
			t.Errorf("changing %s must change the fingerprint", name)
		}
	}
}

func TestAssignFingerprintsUnique(t *testing.T) {
	fs := []*model.Finding{
		finding("r", "a.py", 1, "md5(x)", "f", "MD5"),
		finding("r", "a.py", 2, "md5(x)", "f", "MD5"),
		finding("r", "a.py", 3, "md5(x)", "f", "MD5"),
	}
	AssignFingerprints(fs)
	seen := map[string]bool{}
	for _, f := range fs {
		if seen[f.Fingerprint] || seen[f.ID] {
			t.Fatalf("duplicate fingerprint/ID %s %s", f.Fingerprint, f.ID)
		}
		seen[f.Fingerprint], seen[f.ID] = true, true
	}
	if fs[1].Fingerprint != fs[0].Fingerprint+"-2" || fs[2].ID != fs[0].ID+"-3" {
		t.Errorf("unexpected numbering: %s %s %s", fs[0].Fingerprint, fs[1].Fingerprint, fs[2].ID)
	}
}

func TestSuppression(t *testing.T) {
	cases := []struct {
		line   string
		rules  []string
		reason string
		ok     bool
	}{
		{"x = md5(y)", nil, "", false},
		{"x = md5(y)  # pqgate:ignore -- cache key only", nil, "cache key only", true},
		{"x = md5(y)  // pqgate:ignore py.hashlib.named -- legacy", []string{"py.hashlib.named"}, "legacy", true},
		{"/* pqgate:ignore a.b,c.* -- two rules */", []string{"a.b", "c.*"}, "two rules", true},
		{"# pqgate:ignore", nil, "", true},
		{"# pqgate:ignore py.x", []string{"py.x"}, "", true},
		{"<!-- pqgate:ignore * -- html -->", []string{"*"}, "html", true},
	}
	for _, c := range cases {
		rules, reason, ok := Suppression(c.line)
		if ok != c.ok || reason != c.reason || !reflect.DeepEqual(rules, c.rules) {
			t.Errorf("%q: got %v %q %v, want %v %q %v", c.line, rules, reason, ok, c.rules, c.reason, c.ok)
		}
	}
}

func TestMatches(t *testing.T) {
	f := finding("py.hashlib.named", "a.py", 1, "", "", "MD5")
	f.Verdicts = []model.Verdict{{RuleID: "nist8547.collision-broken-hash"}}
	for rules, want := range map[string]bool{
		"":                               true,
		"*":                              true,
		"py.hashlib.named":               true,
		"py.hashlib.*":                   true,
		"py.*":                           true,
		"nist8547.collision-broken-hash": true,
		"js.node.hash":                   false,
		"py.hashlib.new":                 false,
	} {
		var rs []string
		if rules != "" {
			rs = []string{rules}
		}
		if got := Matches(rs, f); got != want {
			t.Errorf("Matches(%q) = %v, want %v", rules, got, want)
		}
	}
}

func TestBaselineRoundTrip(t *testing.T) {
	f1 := finding("r", "a.py", 1, "rsa(2048)", "", "RSA-2048")
	f2 := finding("r", "a.py", 2, "md5()", "", "MD5")
	f3 := finding("r", "a.py", 3, "sup()", "", "MD5")
	f3.Suppressed = &model.Suppression{Kind: "inline", Reason: "x"}
	rep := &model.Report{Findings: []*model.Finding{f1, f2, f3}}
	AssignFingerprints(rep.Findings)
	b := NewBaseline(rep, "accepted risk")
	if len(b.Findings) != 2 {
		t.Fatalf("baseline has %d findings, want 2 (suppressed excluded)", len(b.Findings))
	}
	path := filepath.Join(t.TempDir(), "sub", "baseline.json")
	if err := b.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Contains(f1.Fingerprint) || !got.Contains(f2.Fingerprint) || got.Contains(f3.Fingerprint) {
		t.Error("baseline membership wrong after round trip")
	}
	got.Add("extra")
	if !got.Contains("extra") {
		t.Error("Add did not take effect")
	}
	var nilB *Baseline
	if nilB.Contains("x") {
		t.Error("nil baseline must contain nothing")
	}
	if _, err := LoadBaseline(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("missing baseline must error")
	}
}
