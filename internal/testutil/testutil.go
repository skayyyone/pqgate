// Package testutil builds reports from the repository's test fixtures for
// reporter and CLI tests.
package testutil

import (
	"context"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/skayyyone/pqgate/internal/engine"
	"github.com/skayyyone/pqgate/internal/model"
	"github.com/skayyyone/pqgate/internal/policy"
	"github.com/skayyyone/pqgate/internal/scan"
	"github.com/skayyyone/pqgate/policies"
	"github.com/skayyyone/pqgate/rules"
)

// RepoRoot returns the repository root.
func RepoRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..")
}

// Testdata returns a path under testdata/.
func Testdata(parts ...string) string {
	return filepath.Join(append([]string{RepoRoot(), "testdata"}, parts...)...)
}

// ProjectReport scans testdata/project with the given policy packs
// (default nist-ir-8547) and fixes the time fields so output is stable.
func ProjectReport(t testing.TB, packs ...string) *model.Report {
	t.Helper()
	if len(packs) == 0 {
		packs = []string{"nist-ir-8547"}
	}
	set, err := engine.Load(rules.FS)
	if err != nil {
		t.Fatal(err)
	}
	all, err := policy.LoadDir(policies.FS)
	if err != nil {
		t.Fatal(err)
	}
	sel, err := policy.Resolve(all, packs)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := scan.Run(context.Background(), scan.Options{
		Root: Testdata("project"), Rules: set, Policies: sel, FailOn: model.SeverityHigh, NoGitignore: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rep.GeneratedAt = "2026-12-01T00:00:00Z"
	rep.Version = "test"
	rep.Target = "project"
	rep.Stats.DurationMS = 0
	return rep
}
