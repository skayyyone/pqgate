// Package discover walks a repository and decides which files each
// collector should read. It honours .gitignore and .pqgateignore files
// and skips vendored, generated and minified code.
package discover

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/go-git/go-git/v5/plumbing/format/gitignore"

	"github.com/skayyyone/pqgate/internal/model"
	"github.com/skayyyone/pqgate/internal/source"
)

// Kind is what a file will be read for.
type Kind string

// File kinds.
const (
	KindSource   Kind = "source"
	KindLockfile Kind = "lockfile"
	KindMaterial Kind = "material" // certificates, keys, JWKS
	KindConfig   Kind = "config"   // server configs
)

// File is one unit of work.
type File struct {
	Path     string // slash-separated, relative to the root
	Abs      string
	Kind     Kind
	Language string // for KindSource
	Size     int64
}

// Options control discovery.
type Options struct {
	MaxFileSize int64    // bytes; 0 means 2 MiB
	Exclude     []string // gitignore-style patterns
	NoGitignore bool
}

// Result is the discovery output.
type Result struct {
	Files   []File
	Skipped []model.Diagnostic
}

var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "bower_components": true,
	"vendor": true, ".venv": true, "venv": true, "__pycache__": true, ".tox": true, ".mypy_cache": true,
	".pytest_cache": true, "site-packages": true, "obj": true, "dist": true, "build": true,
	".next": true, ".nuxt": true, "coverage": true, ".gradle": true, ".idea": true, ".vs": true,
	".terraform": true, ".cache": true,
}

var lockfiles = map[string]bool{
	"package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
	"requirements.txt": true, "Pipfile.lock": true, "poetry.lock": true, "uv.lock": true,
	"packages.lock.json": true, "Directory.Packages.props": true, "packages.config": true,
}

var materialExt = map[string]bool{
	".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true, ".pub": true,
	".csr": true, ".p8": true, ".jwk": true, ".jwks": true,
}

var configNames = map[string]bool{
	"sshd_config": true, "ssh_config": true, "openssl.cnf": true, "nginx.conf": true,
	"httpd.conf": true, "ssl.conf": true, "authorized_keys": true, "known_hosts": true,
}

// Classify decides whether and how a file is scanned.
func Classify(rel string) (Kind, string) {
	base := path.Base(rel)
	lower := strings.ToLower(base)
	if lang := source.DetectLanguage(base); lang != "" {
		return KindSource, lang
	}
	if lockfiles[base] || (strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt")) ||
		strings.HasSuffix(lower, ".csproj") || strings.HasSuffix(lower, ".fsproj") {
		return KindLockfile, ""
	}
	if materialExt[path.Ext(lower)] || strings.HasSuffix(lower, "jwks.json") {
		return KindMaterial, ""
	}
	if configNames[lower] || strings.HasSuffix(lower, ".conf") || strings.HasSuffix(lower, ".cnf") {
		return KindConfig, ""
	}
	return "", ""
}

// Walk discovers files under root.
func Walk(root string, opt Options) (*Result, error) {
	if opt.MaxFileSize <= 0 {
		opt.MaxFileSize = 2 << 20
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	var patterns []gitignore.Pattern
	for _, p := range opt.Exclude {
		patterns = append(patterns, gitignore.ParsePattern(p, nil))
	}
	res := &Result{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			res.Skipped = append(res.Skipped, model.Diagnostic{Path: p, Message: err.Error()})
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		var parts []string
		if rel != "." {
			parts = strings.Split(rel, "/")
		}
		if d.IsDir() {
			if rel != "." && (skipDirs[d.Name()] || isBuildOutput(p, d.Name())) {
				return fs.SkipDir
			}
			if rel != "." && gitignore.NewMatcher(patterns).Match(parts, true) {
				return fs.SkipDir
			}
			if !opt.NoGitignore {
				patterns = append(patterns, readIgnore(filepath.Join(p, ".gitignore"), parts)...)
			}
			patterns = append(patterns, readIgnore(filepath.Join(p, ".pqgateignore"), parts)...)
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // never follow symlinks or devices
		}
		if gitignore.NewMatcher(patterns).Match(parts, false) {
			return nil
		}
		kind, lang := Classify(rel)
		if kind == "" {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		if info.Size() > opt.MaxFileSize {
			res.Skipped = append(res.Skipped, model.Diagnostic{Path: rel, Message: "skipped: larger than max file size"})
			return nil
		}
		if kind == KindSource && isGeneratedName(rel) {
			return nil
		}
		res.Files = append(res.Files, File{Path: rel, Abs: p, Kind: kind, Language: lang, Size: info.Size()})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(res.Files, func(i, j int) bool { return res.Files[i].Path < res.Files[j].Path })
	return res, nil
}

var nugetPackageDir = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.\-]*\.\d+\.\d+(\.\d+)*([-+][0-9A-Za-z.\-]+)?$`)

// isBuildOutput recognises .NET build output (bin/Debug, bin/Release) and
// the legacy NuGet "packages" folder without skipping a JavaScript
// monorepo's packages/ or a project's bin/ scripts.
func isBuildOutput(abs, name string) bool {
	switch name {
	case "bin":
		for _, sub := range []string{"Debug", "Release"} {
			if fi, err := os.Stat(filepath.Join(abs, sub)); err == nil && fi.IsDir() {
				return true
			}
		}
	case "packages":
		entries, err := os.ReadDir(abs)
		if err != nil {
			return false
		}
		for _, e := range entries {
			if e.IsDir() && nugetPackageDir.MatchString(e.Name()) {
				return true
			}
		}
	}
	return false
}

func isGeneratedName(rel string) bool {
	l := strings.ToLower(rel)
	return strings.HasSuffix(l, ".min.js") || strings.HasSuffix(l, ".bundle.js") ||
		strings.HasSuffix(l, ".designer.cs") || strings.HasSuffix(l, ".g.cs") ||
		strings.HasSuffix(l, "_pb2.py") || strings.HasSuffix(l, ".pb.go")
}

// IsMinified reports whether source looks machine-generated: a very long
// line early in the file is a strong signal.
func IsMinified(src []byte) bool {
	head := src
	if len(head) > 64<<10 {
		head = head[:64<<10]
	}
	sc := bufio.NewScanner(bytes.NewReader(head))
	sc.Buffer(make([]byte, 0, 64<<10), 64<<10+1)
	for sc.Scan() {
		if len(sc.Bytes()) > 1000 {
			return true
		}
	}
	return sc.Err() != nil // a line longer than the buffer
}

func readIgnore(file string, domain []string) []gitignore.Pattern {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	var ps []gitignore.Pattern
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ps = append(ps, gitignore.ParsePattern(line, append([]string(nil), domain...)))
	}
	return ps
}

// PathContext classifies a path: tests, fixtures, examples and docs are
// not production code.
func PathContext(rel string) model.Context {
	l := "/" + strings.ToLower(rel)
	for _, seg := range []string{"/test/", "/tests/", "/__tests__/", "/spec/", "/specs/", "/testdata/",
		"/fixtures/", "/__fixtures__/", "/mocks/", "/__mocks__/", "/testing/", "/test-d/", "/tap/", "/e2e/"} {
		if strings.Contains(l, seg) {
			return model.ContextTest
		}
	}
	base := path.Base(l)
	dir := path.Dir(l)
	if strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py") || strings.HasSuffix(base, "_tests.py") ||
		strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") ||
		strings.HasSuffix(base, "tests.cs") || strings.HasSuffix(base, "test.cs") || base == "conftest.py" {
		return model.ContextTest
	}
	for _, seg := range strings.Split(dir, "/") {
		if strings.HasSuffix(seg, ".tests") || strings.HasSuffix(seg, ".test") || strings.HasSuffix(seg, ".unittests") ||
			strings.HasSuffix(seg, ".integrationtests") {
			return model.ContextTest
		}
	}
	for _, seg := range []string{"/examples/", "/example/", "/samples/", "/sample/", "/docs/", "/doc/", "/demo/", "/demos/"} {
		if strings.Contains(l, seg) {
			return model.ContextExample
		}
	}
	return model.ContextProduction
}
