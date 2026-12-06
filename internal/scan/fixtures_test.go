package scan

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/skayyyone/pqgate/internal/engine"
	"github.com/skayyyone/pqgate/internal/model"
	"github.com/skayyyone/pqgate/internal/policy"
	"github.com/skayyyone/pqgate/policies"
	"github.com/skayyyone/pqgate/rules"
)

var expectRe = regexp.MustCompile(`(?:#|//)\s*expect:\s*(.+?)\s*$`)

func testOptions(t testing.TB, root string) Options {
	t.Helper()
	set, err := engine.Load(rules.FS)
	if err != nil {
		t.Fatal(err)
	}
	packs, err := policy.LoadDir(policies.FS)
	if err != nil {
		t.Fatal(err)
	}
	sel, err := policy.Resolve(packs, []string{"nist-ir-8547"})
	if err != nil {
		t.Fatal(err)
	}
	return Options{Root: root, Rules: set, Policies: sel, FailOn: model.SeverityHigh, NoGitignore: true}
}

// TestRuleFixtures checks precision and recall of the detection rules:
// every "expect:" marker must be reported exactly, and lines without a
// marker must produce no finding.
func TestRuleFixtures(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "rules")
	rep, err := Run(context.Background(), testOptions(t, root))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range rep.Diagnostics {
		t.Errorf("diagnostic: %s: %s", d.Path, d.Message)
	}
	got := map[string][]string{}
	for _, f := range rep.Findings {
		k := fmt.Sprintf("%s:%d", f.Evidence.Location.Path, f.Evidence.Location.Line)
		got[k] = append(got[k], f.Algorithm.Name)
	}
	want := map[string][]string{}
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		fh, err := os.Open(p)
		if err != nil {
			return err
		}
		defer fh.Close()
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for n := 1; sc.Scan(); n++ {
			if m := expectRe.FindStringSubmatch(sc.Text()); m != nil {
				for _, a := range strings.Split(m[1], ",") {
					want[fmt.Sprintf("%s:%d", rel, n)] = append(want[fmt.Sprintf("%s:%d", rel, n)], strings.TrimSpace(a))
				}
			}
		}
		return sc.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	hit := map[string]bool{}
	for _, f := range rep.Findings {
		hit[f.RuleID] = true
	}
	for _, r := range testOptions(t, root).Rules.Rules {
		if !hit[r.ID] {
			t.Errorf("rule %s has no fixture: add a line exercising it under testdata/rules", r.ID)
		}
	}
	keys := map[string]bool{}
	for k := range got {
		keys[k] = true
	}
	for k := range want {
		keys[k] = true
	}
	var sorted []string
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, k := range sorted {
		g, w := got[k], want[k]
		sort.Strings(g)
		sort.Strings(w)
		if strings.Join(g, ", ") != strings.Join(w, ", ") {
			t.Errorf("%s: got [%s], want [%s]", k, strings.Join(g, ", "), strings.Join(w, ", "))
		}
	}
}
