// Package cli implements the pqgate command line.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/skayyyone/pqgate/internal/collect/network"
	"github.com/skayyyone/pqgate/internal/engine"
	"github.com/skayyyone/pqgate/internal/gate"
	"github.com/skayyyone/pqgate/internal/model"
	"github.com/skayyyone/pqgate/internal/policy"
	"github.com/skayyyone/pqgate/internal/report/cbom"
	"github.com/skayyyone/pqgate/internal/report/jsonout"
	"github.com/skayyyone/pqgate/internal/report/markdown"
	"github.com/skayyyone/pqgate/internal/report/sarif"
	"github.com/skayyyone/pqgate/internal/report/terminal"
	"github.com/skayyyone/pqgate/internal/scan"
	"github.com/skayyyone/pqgate/internal/version"
	"github.com/skayyyone/pqgate/policies"
	"github.com/skayyyone/pqgate/rules"
)

// Exit codes are a contract for CI.
const (
	ExitOK       = 0
	ExitFindings = 1
	ExitError    = 2
)

// ErrGateFailed signals exit code 1.
var ErrGateFailed = errors.New("gate failed")

type scanFlags struct {
	format       string
	output       string
	sarifOut     string
	cbomOut      string
	jsonOut      string
	markdownOut  string
	cbomVersion  string
	policies     []string
	failOn       string
	baseline     string
	diffBase     string
	exclude      []string
	maxFileSize  int64
	workers      int
	tls          []string
	ssh          []string
	probeTimeout time.Duration
	showAll      bool
	explain      bool
	noColor      bool
	gateTests    bool
	noGitignore  bool
	configPath   string
}

// Execute runs the CLI and returns the process exit code.
func Execute(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	root := newRoot(stdout)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	err := root.ExecuteContext(ctx)
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, ErrGateFailed):
		return ExitFindings
	default:
		fmt.Fprintln(stderr, "pqgate: error:", err)
		return ExitError
	}
}

func newRoot(stdout io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:   "pqgate",
		Short: "Find quantum-vulnerable cryptography and gate it in CI",
		Long: `pqgate inventories cryptography in source code (Python, JavaScript/TypeScript, C#),
dependency lockfiles, certificates, keys and server configs, and on live TLS/SSH
endpoints. It writes a CycloneDX CBOM and SARIF, judges findings against
NIST IR 8547 and CNSA 2.0, and fails CI only on new findings.

Exit codes: 0 = clean, 1 = new findings at or above --fail-on, 2 = error.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newScan(stdout), newProbe(stdout), newBaseline(stdout),
		newRules(stdout), newVersion(stdout))
	return root
}

func addScanFlags(cmd *cobra.Command, f *scanFlags, withPath bool) {
	fl := cmd.Flags()
	fl.StringVarP(&f.format, "format", "f", "terminal", "stdout format: terminal, json, sarif, cbom, markdown")
	fl.StringVarP(&f.output, "output", "o", "", "write the --format output to this file instead of stdout")
	fl.StringVar(&f.sarifOut, "sarif", "", "also write SARIF 2.1.0 to this file")
	fl.StringVar(&f.cbomOut, "cbom", "", "also write a CycloneDX CBOM to this file")
	fl.StringVar(&f.jsonOut, "json", "", "also write the full JSON report to this file")
	fl.StringVar(&f.markdownOut, "markdown", "", "also write a pull-request comment (Markdown) to this file")
	fl.StringVar(&f.cbomVersion, "cbom-version", "", "CycloneDX spec version: 1.6 (default) or 1.7")
	fl.StringSliceVarP(&f.policies, "policy", "p", nil, "policy pack id or YAML file (repeatable; default nist-ir-8547)")
	fl.StringVar(&f.failOn, "fail-on", "", "fail (exit 1) on new findings at or above: critical, high, medium, low, info, none (default high)")
	fl.StringVar(&f.baseline, "baseline", "", "baseline file of accepted findings (default .pqgate-baseline.json if present)")
	fl.StringSliceVar(&f.tls, "tls", nil, "also probe this TLS endpoint host:port (repeatable)")
	fl.StringSliceVar(&f.ssh, "ssh", nil, "also probe this SSH endpoint host:port (repeatable)")
	fl.DurationVar(&f.probeTimeout, "probe-timeout", 5*time.Second, "timeout per network handshake")
	fl.BoolVar(&f.showAll, "show-all", false, "list info findings and findings in tests too")
	fl.BoolVar(&f.explain, "explain-score", false, "list every score deduction")
	fl.BoolVar(&f.noColor, "no-color", false, "disable colour (also honours NO_COLOR)")
	fl.StringVar(&f.configPath, "config", "", "config file (default <path>/.pqgate.yaml)")
	if withPath {
		fl.StringVar(&f.diffBase, "diff-base", "", "git ref: findings that also exist there are not new (PR mode)")
		fl.StringSliceVar(&f.exclude, "exclude", nil, "gitignore-style pattern to skip (repeatable)")
		fl.Int64Var(&f.maxFileSize, "max-file-size", 2<<20, "skip files larger than this many bytes")
		fl.IntVar(&f.workers, "workers", 0, "parallel workers (default: number of CPUs)")
		fl.BoolVar(&f.gateTests, "gate-tests", false, "let findings in tests and examples fail the gate")
		fl.BoolVar(&f.noGitignore, "no-gitignore", false, "do not honour .gitignore files")
	}
}

func newScan(stdout io.Writer) *cobra.Command {
	f := &scanFlags{}
	cmd := &cobra.Command{
		Use:   "scan [path]",
		Short: "Scan a repository (and optionally live endpoints)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "."
			if len(args) == 1 {
				path = args[0]
			}
			return runScan(cmd.Context(), path, f, stdout)
		},
	}
	addScanFlags(cmd, f, true)
	return cmd
}

func newProbe(stdout io.Writer) *cobra.Command {
	f := &scanFlags{}
	cmd := &cobra.Command{
		Use:   "probe target...",
		Short: "Probe live TLS/SSH endpoints (host:port, or ssh://host:port)",
		Long: `Probe live endpoints. Targets are TLS by default; prefix ssh:// for SSH.
Only probe systems you are authorized to test. pqgate performs handshakes only
and never sends application data.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, a := range args {
				switch {
				case strings.HasPrefix(a, "ssh://"):
					f.ssh = append(f.ssh, strings.TrimPrefix(a, "ssh://"))
				default:
					f.tls = append(f.tls, strings.TrimPrefix(strings.TrimPrefix(a, "tls://"), "https://"))
				}
			}
			return runScan(cmd.Context(), "", f, stdout)
		},
	}
	addScanFlags(cmd, f, false)
	return cmd
}

func newBaseline(stdout io.Writer) *cobra.Command {
	cmd := &cobra.Command{Use: "baseline", Short: "Manage the baseline of accepted findings"}
	f := &scanFlags{}
	var out, reason string
	create := &cobra.Command{
		Use:   "create [path]",
		Short: "Record current findings as accepted, so only new ones fail CI",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "."
			if len(args) == 1 {
				path = args[0]
			}
			opt, _, err := buildOptions(path, f, true)
			if err != nil {
				return err
			}
			opt.Baseline = nil
			rep, err := scan.Run(cmd.Context(), opt)
			if err != nil {
				return err
			}
			if out == "" {
				out = filepath.Join(path, ".pqgate-baseline.json")
			}
			b := gate.NewBaseline(rep, reason)
			if err := b.Save(out); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Wrote %s with %d finding(s). Commit it so CI only fails on new findings.\n", out, len(b.Findings))
			return nil
		},
	}
	create.Flags().StringVarP(&out, "output", "o", "", "baseline file (default <path>/.pqgate-baseline.json)")
	create.Flags().StringVar(&reason, "reason", "", "reason recorded with each accepted finding")
	create.Flags().StringSliceVarP(&f.policies, "policy", "p", nil, "policy pack id or YAML file (repeatable)")
	create.Flags().StringSliceVar(&f.exclude, "exclude", nil, "gitignore-style pattern to skip (repeatable)")
	create.Flags().StringVar(&f.configPath, "config", "", "config file (default <path>/.pqgate.yaml)")
	cmd.AddCommand(create)
	return cmd
}

func newRules(stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "rules",
		Short: "List built-in detection rules and policy packs",
		RunE: func(cmd *cobra.Command, args []string) error {
			set, err := engine.Load(rules.FS)
			if err != nil {
				return err
			}
			for _, r := range set.Rules {
				fmt.Fprintf(stdout, "%-40s %-11s %s\n", r.ID, r.Language, r.Library)
			}
			packs, err := policy.LoadDir(policies.FS)
			if err != nil {
				return err
			}
			var ids []string
			for id := range packs {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			fmt.Fprintf(stdout, "\n%d detection rules. Policy packs: %s\n", len(set.Rules), strings.Join(ids, ", "))
			return nil
		},
	}
}

func newVersion(stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Run: func(cmd *cobra.Command, args []string) {
			s := "pqgate " + version.Version
			if version.Commit != "" {
				s += " (" + version.Commit + ")"
			}
			fmt.Fprintln(stdout, s)
		},
	}
}

func envList(name string) []string {
	v := os.Getenv(name)
	if v == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// buildOptions merges flags, environment and config file into scan options.
func buildOptions(path string, f *scanFlags, withPath bool) (scan.Options, *FileConfig, error) {
	cfgPath := f.configPath
	explicit := cfgPath != ""
	if !explicit {
		dir := path
		if dir == "" {
			dir = "."
		}
		cfgPath = filepath.Join(dir, DefaultConfigName)
	}
	cfg, err := loadFileConfig(cfgPath, explicit)
	if err != nil {
		return scan.Options{}, nil, err
	}
	pick := func(flag []string, env string, file []string) []string {
		if len(flag) > 0 {
			return flag
		}
		if e := envList(env); len(e) > 0 {
			return e
		}
		return file
	}
	pickS := func(flag, env, file, def string) string {
		if flag != "" {
			return flag
		}
		if e := os.Getenv(env); e != "" {
			return e
		}
		if file != "" {
			return file
		}
		return def
	}
	ruleSet, err := engine.Load(rules.FS)
	if err != nil {
		return scan.Options{}, nil, fmt.Errorf("built-in rules: %w", err)
	}
	packs, err := policy.LoadDir(policies.FS)
	if err != nil {
		return scan.Options{}, nil, fmt.Errorf("built-in policies: %w", err)
	}
	selected, err := policy.Resolve(packs, pick(f.policies, "PQGATE_POLICY", orDefault(cfg.Policies, []string{"nist-ir-8547"})))
	if err != nil {
		return scan.Options{}, nil, err
	}
	failOn, err := model.ParseSeverity(pickS(f.failOn, "PQGATE_FAIL_ON", cfg.FailOn, "high"))
	if err != nil {
		return scan.Options{}, nil, fmt.Errorf("--fail-on: %w", err)
	}
	opt := scan.Options{
		Rules: ruleSet, Policies: selected, FailOn: failOn,
		TLSTargets: pick(f.tls, "PQGATE_TLS_TARGETS", cfg.TLSTargets),
		SSHTargets: pick(f.ssh, "PQGATE_SSH_TARGETS", cfg.SSHTargets),
		Probe:      network.Options{Timeout: f.probeTimeout, Delay: 50 * time.Millisecond},
	}
	if withPath {
		opt.Root = path
		opt.Exclude = append(append([]string(nil), cfg.Exclude...), f.exclude...)
		opt.MaxFileSize = f.maxFileSize
		if cfg.MaxFileSize > 0 && f.maxFileSize == 2<<20 {
			opt.MaxFileSize = cfg.MaxFileSize
		}
		opt.Workers = f.workers
		opt.NoGitignore = f.noGitignore
		opt.GateTests = f.gateTests || (cfg.GateTests != nil && *cfg.GateTests)
		bl := pickS(f.baseline, "PQGATE_BASELINE", cfg.Baseline, "")
		if bl == "" {
			def := filepath.Join(path, ".pqgate-baseline.json")
			if _, err := os.Stat(def); err == nil {
				bl = def
			}
		}
		if bl != "" {
			b, err := gate.LoadBaseline(bl)
			if err != nil {
				return scan.Options{}, nil, err
			}
			opt.Baseline = b
		}
	}
	for _, t := range append(append([]string(nil), opt.TLSTargets...), opt.SSHTargets...) {
		if _, _, err := network.SplitTarget(t); err != nil {
			return scan.Options{}, nil, err
		}
	}
	return opt, cfg, nil
}

func orDefault(v, def []string) []string {
	if len(v) > 0 {
		return v
	}
	return def
}

func runScan(ctx context.Context, path string, f *scanFlags, stdout io.Writer) error {
	opt, cfg, err := buildOptions(path, f, path != "")
	if err != nil {
		return err
	}
	if f.diffBase != "" {
		if opt.Baseline == nil {
			opt.Baseline = &gate.Baseline{Version: 1}
		}
		fps, err := baseFingerprints(ctx, path, f.diffBase, opt)
		if err != nil {
			return fmt.Errorf("--diff-base %s: %w", f.diffBase, err)
		}
		opt.Baseline.Add(fps...)
	}
	rep, err := scan.Run(ctx, opt)
	if err != nil {
		return err
	}
	cv, err := cbom.ParseSpecVersion(pickFirst(f.cbomVersion, cfg.CBOMVersion))
	if err != nil {
		return err
	}
	color := !f.noColor && os.Getenv("NO_COLOR") == "" && isTerminal(stdout) && f.output == ""
	write := func(format string, w io.Writer) error {
		switch format {
		case "terminal", "text":
			return terminal.Write(w, rep, terminal.Options{Color: color, ShowAll: f.showAll, Explain: f.explain})
		case "json":
			return jsonout.Write(w, rep)
		case "sarif":
			return sarif.Write(w, rep)
		case "cbom", "cyclonedx":
			return cbom.Write(w, rep, cbom.Options{SpecVersion: cv})
		case "markdown", "md":
			return markdown.Write(w, rep)
		}
		return fmt.Errorf("unknown format %q (terminal, json, sarif, cbom, markdown)", format)
	}
	if f.output != "" {
		if err := writeFile(f.output, func(w io.Writer) error { return write(f.format, w) }); err != nil {
			return err
		}
	} else if err := write(f.format, stdout); err != nil {
		return err
	}
	for format, file := range map[string]string{"sarif": f.sarifOut, "cbom": f.cbomOut, "json": f.jsonOut, "markdown": f.markdownOut} {
		if file == "" {
			continue
		}
		format := format
		if err := writeFile(file, func(w io.Writer) error { return write(format, w) }); err != nil {
			return err
		}
	}
	if rep.Stats.Gating > 0 {
		return ErrGateFailed
	}
	return nil
}

func pickFirst(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func writeFile(path string, fn func(io.Writer) error) error {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	fh, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := fn(fh); err != nil {
		_ = fh.Close()
		return err
	}
	return fh.Close()
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// baseFingerprints scans the same path at a git ref in a temporary
// worktree and returns the fingerprints found there.
func baseFingerprints(ctx context.Context, path, ref string, opt scan.Options) ([]string, error) {
	git := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", path}, args...)...) //nolint:gosec // fixed git subcommands; the ref is validated and passed after --end-of-options
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return strings.TrimSpace(string(out)), nil
	}
	prefix, err := git("rev-parse", "--show-prefix")
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(ref, "-") {
		return nil, fmt.Errorf("invalid git ref %q", ref)
	}
	commit, err := git("rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("unknown git ref %q (in CI, fetch it first, e.g. git fetch origin main)", ref)
	}
	tmp, err := os.MkdirTemp("", "pqgate-base-")
	if err != nil {
		return nil, err
	}
	wt := filepath.Join(tmp, "wt")
	if _, err := git("worktree", "add", "--detach", wt, commit); err != nil {
		_ = os.RemoveAll(tmp)
		return nil, err
	}
	defer func() {
		_, _ = git("worktree", "remove", "--force", wt)
		_ = os.RemoveAll(tmp)
	}()
	baseOpt := opt
	baseOpt.Root = filepath.Join(wt, filepath.FromSlash(prefix))
	baseOpt.Baseline = nil
	baseOpt.TLSTargets, baseOpt.SSHTargets = nil, nil
	if _, err := os.Stat(baseOpt.Root); err != nil {
		return nil, nil // path did not exist at the base ref: everything is new
	}
	rep, err := scan.Run(ctx, baseOpt)
	if err != nil {
		return nil, err
	}
	var fps []string
	for _, f := range rep.Findings {
		fps = append(fps, f.Fingerprint)
	}
	return fps, nil
}
