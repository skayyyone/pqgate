package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skayyyone/pqgate/internal/testutil"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Execute(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const ecdhPy = "from cryptography.hazmat.primitives.asymmetric import ec\n\ndef agree(priv, peer):\n    return priv.exchange(ec.ECDH(), peer)\n"
const sigPy = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n"

func TestExitCodes(t *testing.T) {
	clean := t.TempDir()
	write(t, clean, "a.py", "print('hello')\n")
	if code, out, _ := run(t, "scan", clean, "--no-color"); code != ExitOK || !strings.Contains(out, "PASS") {
		t.Errorf("clean repo: exit %d\n%s", code, out)
	}

	dirty := t.TempDir()
	write(t, dirty, "src/kex.py", ecdhPy)
	write(t, dirty, "src/sig.py", sigPy)
	if code, out, _ := run(t, "scan", dirty, "--no-color"); code != ExitFindings || !strings.Contains(out, "FAIL") {
		t.Errorf("ECDH must fail at default high: exit %d\n%s", code, out)
	}
	if code, _, _ := run(t, "scan", dirty, "--fail-on", "critical"); code != ExitOK {
		t.Errorf("--fail-on critical: exit %d", code)
	}
	if code, _, _ := run(t, "scan", dirty, "--fail-on", "none"); code != ExitOK {
		t.Errorf("--fail-on none: exit %d", code)
	}
	t.Setenv("PQGATE_FAIL_ON", "critical")
	if code, _, _ := run(t, "scan", dirty); code != ExitOK {
		t.Errorf("PQGATE_FAIL_ON=critical: exit %d", code)
	}
	if code, _, _ := run(t, "scan", dirty, "--fail-on", "high"); code != ExitFindings {
		t.Errorf("flag must override env: exit %d", code)
	}
	t.Setenv("PQGATE_FAIL_ON", "")

	for _, args := range [][]string{
		{"scan", dirty, "--fail-on", "bogus"},
		{"scan", dirty, "--format", "xml"},
		{"scan", dirty, "--policy", "nope"},
		{"scan", dirty, "--tls", "no-port"},
		{"scan", dirty, "--baseline", filepath.Join(dirty, "missing.json")},
		{"scan", dirty, "--cbom-version", "1.4", "--cbom", filepath.Join(t.TempDir(), "x.json")},
		{"nonsense"},
	} {
		if code, _, errOut := run(t, args...); code != ExitError {
			t.Errorf("%v: exit %d, want %d (%s)", args, code, ExitError, errOut)
		}
	}
}

func TestOutputsAndConfig(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "src/kex.py", ecdhPy)
	write(t, dir, ".pqgate.yaml", "policies: [nist-ir-8547, cnsa-2.0]\nfail_on: critical\nexclude: [\"vendor2/\"]\n")
	write(t, dir, "vendor2/x.py", ecdhPy)
	outDir := t.TempDir()
	code, stdout, errOut := run(t, "scan", dir, "-f", "json",
		"--sarif", filepath.Join(outDir, "r.sarif"), "--cbom", filepath.Join(outDir, "cbom.json"),
		"--markdown", filepath.Join(outDir, "c.md"), "--json", filepath.Join(outDir, "full.json"))
	if code != ExitOK {
		t.Fatalf("exit %d (config sets fail_on critical): %s", code, errOut)
	}
	var rep struct {
		Policies []string `json:"policies"`
		Findings []struct {
			Evidence struct {
				Location struct {
					Path string `json:"path"`
				} `json:"location"`
			} `json:"evidence"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("stdout is not JSON: %v", err)
	}
	if strings.Join(rep.Policies, ",") != "nist-ir-8547,cnsa-2.0" {
		t.Errorf("policies from config: %v", rep.Policies)
	}
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.Evidence.Location.Path, "vendor2/") {
			t.Error("exclude from config not honoured")
		}
	}
	sarifBytes, err := os.ReadFile(filepath.Join(outDir, "r.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	testutil.ValidateJSON(t, "sarif-schema-2.1.0.json", sarifBytes)
	cbomBytes, err := os.ReadFile(filepath.Join(outDir, "cbom.json"))
	if err != nil {
		t.Fatal(err)
	}
	testutil.ValidateJSON(t, "bom-1.6.schema.json", cbomBytes)
	md, _ := os.ReadFile(filepath.Join(outDir, "c.md"))
	if !strings.Contains(string(md), "<!-- pqgate-report -->") || !strings.Contains(string(md), "ECDH") {
		t.Errorf("markdown comment:\n%s", md)
	}

	write(t, dir, ".pqgate.yaml", "polices: [typo]\n")
	if code, _, _ := run(t, "scan", dir); code != ExitError {
		t.Error("unknown config keys must be rejected")
	}
}

func TestBaselineCreate(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "src/kex.py", ecdhPy)
	if code, out, errOut := run(t, "baseline", "create", dir, "--reason", "legacy, tracked in JIRA-1"); code != ExitOK {
		t.Fatalf("baseline create: %d %s %s", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, ".pqgate-baseline.json")); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run(t, "scan", dir); code != ExitOK {
		t.Errorf("baselined findings must not fail: exit %d", code)
	}
	write(t, dir, "src/kex2.py", ecdhPy)
	if code, _, _ := run(t, "scan", dir); code != ExitFindings {
		t.Errorf("a new finding must fail: exit %d", code)
	}
}

func TestDiffBase(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.email=t@example.test", "-c", "user.name=t", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q", "-b", "main")
	write(t, dir, "app/src/kex.py", ecdhPy)
	git("add", ".")
	git("commit", "-q", "-m", "base")
	git("checkout", "-q", "-b", "feature")
	write(t, dir, "app/src/kex.py", "# moved down\n\n"+ecdhPy)
	git("commit", "-qam", "shift")

	if code, out, errOut := run(t, "scan", filepath.Join(dir, "app"), "--diff-base", "main", "--no-color"); code != ExitOK {
		t.Errorf("existing finding on the base branch must not fail: exit %d\n%s%s", code, out, errOut)
	}
	write(t, dir, "app/src/new.py", ecdhPy)
	if code, _, _ := run(t, "scan", filepath.Join(dir, "app"), "--diff-base", "main"); code != ExitFindings {
		t.Errorf("a new finding must fail with --diff-base: exit %d", code)
	}
	if code, _, _ := run(t, "scan", filepath.Join(dir, "app"), "--diff-base", "does-not-exist"); code != ExitError {
		t.Errorf("unknown ref: exit %d", code)
	}
	// The temporary worktree is cleaned up.
	out, _ := exec.Command("git", "-C", dir, "worktree", "list").Output()
	if strings.Count(string(out), "\n") != 1 {
		t.Errorf("leftover worktrees:\n%s", out)
	}
}

func TestRulesAndVersion(t *testing.T) {
	code, out, _ := run(t, "rules")
	if code != ExitOK || !strings.Contains(out, "py.cryptography.rsa.generate") || !strings.Contains(out, "cnsa-2.0") {
		t.Errorf("rules: %d\n%s", code, out)
	}
	if code, out, _ := run(t, "version"); code != ExitOK || !strings.HasPrefix(out, "pqgate ") {
		t.Errorf("version: %d %q", code, out)
	}
}
