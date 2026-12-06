package discover

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skayyyone/pqgate/internal/model"
)

func tree(t *testing.T, files ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range files {
		name, body, _ := strings.Cut(f, "=")
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func paths(r *Result) map[string]Kind {
	out := map[string]Kind{}
	for _, f := range r.Files {
		out[f.Path] = f.Kind
	}
	return out
}

func TestWalk(t *testing.T) {
	dir := tree(t,
		"src/app.py=x", "src/app.ts=x", "src/types.d.ts=x", "src/App.cs=x", "src/App.Designer.cs=x",
		"web/app.min.js=x", "node_modules/lib/index.js=x", ".git/config.py=x",
		"packages/core/src/index.ts=x",                  // JS monorepo: scanned
		"Legacy/packages/Newtonsoft.Json.13.0.1/a.cs=x", // NuGet packages folder: skipped
		"tools/bin/cli.js=x",                            // bin scripts: scanned
		"Api/bin/Release/net8.0/gen.cs=x",               // .NET output: skipped
		"ignored/secret.py=x", "keep/a.py=x", "keep/drop.py=x",
		".gitignore=ignored/\n", "keep/.pqgateignore=drop.py\n",
		"certs/server.pem=x", "deploy/nginx.conf=x", "package-lock.json={}", "requirements-dev.txt=x",
		"App.csproj=<Project/>", "README.md=x",
	)
	r, err := Walk(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := paths(r)
	want := map[string]Kind{
		"src/app.py": KindSource, "src/app.ts": KindSource, "src/App.cs": KindSource,
		"packages/core/src/index.ts": KindSource, "tools/bin/cli.js": KindSource, "keep/a.py": KindSource,
		"certs/server.pem": KindMaterial, "deploy/nginx.conf": KindConfig,
		"package-lock.json": KindLockfile, "requirements-dev.txt": KindLockfile, "App.csproj": KindLockfile,
	}
	for p, k := range want {
		if got[p] != k {
			t.Errorf("%s: kind %q, want %q", p, got[p], k)
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("unexpected file %s", p)
		}
	}

	r, err = Walk(dir, Options{NoGitignore: true, Exclude: []string{"src/*.ts"}})
	if err != nil {
		t.Fatal(err)
	}
	got = paths(r)
	if _, ok := got["ignored/secret.py"]; !ok {
		t.Error("--no-gitignore should include gitignored files")
	}
	if _, ok := got["src/app.ts"]; ok {
		t.Error("--exclude pattern not honoured")
	}
	if _, ok := got["keep/drop.py"]; ok {
		t.Error(".pqgateignore applies even with --no-gitignore")
	}
}

func TestMaxFileSize(t *testing.T) {
	dir := tree(t, "big.py="+strings.Repeat("x", 100), "small.py=x")
	r, err := Walk(dir, Options{MaxFileSize: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Files) != 1 || r.Files[0].Path != "small.py" || len(r.Skipped) != 1 {
		t.Errorf("files %+v skipped %+v", r.Files, r.Skipped)
	}
}

func TestPathContext(t *testing.T) {
	for p, want := range map[string]model.Context{
		"src/crypto.py":              model.ContextProduction,
		"tests/test_crypto.py":       model.ContextTest,
		"src/test_crypto.py":         model.ContextTest,
		"src/crypto_test.py":         model.ContextTest,
		"src/__tests__/a.ts":         model.ContextTest,
		"src/a.spec.ts":              model.ContextTest,
		"src/a.test.js":              model.ContextTest,
		"MyApp.Tests/CryptoTests.cs": model.ContextTest,
		"MyApp.UnitTests/Thing.cs":   model.ContextTest,
		"examples/demo.py":           model.ContextExample,
		"docs/snippet.js":            model.ContextExample,
		"src/latest/crypto.py":       model.ContextProduction,
		"src/contest.py":             model.ContextProduction,
		"src/attestation/verify.ts":  model.ContextProduction,
	} {
		if got := PathContext(p); got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
}

func TestIsMinified(t *testing.T) {
	if IsMinified([]byte("a\nb\nc\n")) {
		t.Error("short lines are not minified")
	}
	if !IsMinified([]byte("var a=1;" + strings.Repeat("b=2;", 400))) {
		t.Error("one long line is minified")
	}
	if !IsMinified([]byte(strings.Repeat("x", 70<<10))) {
		t.Error("a line longer than the buffer is minified")
	}
}
