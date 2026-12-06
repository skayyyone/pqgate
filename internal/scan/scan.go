// Package scan runs pqgate's pipeline: discover, collect, normalize,
// evaluate, gate and score.
package scan

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/skayyyone/pqgate/internal/collect/config"
	"github.com/skayyyone/pqgate/internal/collect/deps"
	"github.com/skayyyone/pqgate/internal/collect/network"
	"github.com/skayyyone/pqgate/internal/discover"
	"github.com/skayyyone/pqgate/internal/engine"
	"github.com/skayyyone/pqgate/internal/fixes"
	"github.com/skayyyone/pqgate/internal/gate"
	"github.com/skayyyone/pqgate/internal/model"
	"github.com/skayyyone/pqgate/internal/normalize"
	"github.com/skayyyone/pqgate/internal/policy"
	"github.com/skayyyone/pqgate/internal/score"
	"github.com/skayyyone/pqgate/internal/source"
	"github.com/skayyyone/pqgate/internal/version"
)

// Options configure a run.
type Options struct {
	Root        string // directory to scan; empty skips the file scan
	Rules       *engine.Set
	Policies    []*policy.Pack
	FailOn      model.Severity
	GateTests   bool // let findings in tests/examples fail the gate
	Exclude     []string
	MaxFileSize int64
	Workers     int
	NoGitignore bool
	Baseline    *gate.Baseline
	TLSTargets  []string
	SSHTargets  []string
	Probe       network.Options
}

type fileResult struct {
	assets []*model.Asset
	diags  []model.Diagnostic
	lines  []string // kept only for files containing suppressions
	lang   string
}

// Run executes a scan and returns the report.
func Run(ctx context.Context, opt Options) (*model.Report, error) {
	start := time.Now()
	if opt.Rules == nil {
		return nil, fmt.Errorf("scan: no rules loaded")
	}
	if opt.Workers <= 0 {
		opt.Workers = runtime.NumCPU()
	}
	rep := &model.Report{
		Tool: "pqgate", Version: version.Version, Target: opt.Root,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339), FailOn: opt.FailOn,
		Stats: model.Stats{ByLanguage: map[string]int{}, BySeverity: map[string]int{}},
	}
	for _, p := range opt.Policies {
		rep.Policies = append(rep.Policies, p.ID)
	}
	var assets []*model.Asset
	lines := map[string][]string{}

	if opt.Root != "" {
		st, err := os.Stat(opt.Root)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			return nil, fmt.Errorf("%s is not a directory", opt.Root)
		}
		disc, err := discover.Walk(opt.Root, discover.Options{MaxFileSize: opt.MaxFileSize, Exclude: opt.Exclude, NoGitignore: opt.NoGitignore})
		if err != nil {
			return nil, err
		}
		rep.Diagnostics = append(rep.Diagnostics, disc.Skipped...)
		proj := csharpProject(disc.Files)

		jobs := make(chan discover.File)
		results := make(chan struct {
			f discover.File
			r fileResult
		})
		var wg sync.WaitGroup
		for i := 0; i < opt.Workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for f := range jobs {
					results <- struct {
						f discover.File
						r fileResult
					}{f, scanFile(f, opt.Rules, proj)}
				}
			}()
		}
		go func() {
			defer close(jobs)
			for _, f := range disc.Files {
				select {
				case <-ctx.Done():
					return
				case jobs <- f:
				}
			}
		}()
		go func() { wg.Wait(); close(results) }()
		for res := range results {
			assets = append(assets, res.r.assets...)
			rep.Diagnostics = append(rep.Diagnostics, res.r.diags...)
			if res.r.lines != nil {
				lines[res.f.Path] = res.r.lines
			}
			rep.Stats.FilesScanned++
			if res.r.lang != "" {
				rep.Stats.ByLanguage[res.r.lang]++
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	for _, t := range opt.TLSTargets {
		r, err := network.ProbeTLS(ctx, t, opt.Probe)
		if err != nil {
			rep.Diagnostics = append(rep.Diagnostics, model.Diagnostic{Path: t, Message: err.Error()})
			if r == nil {
				continue
			}
		}
		assets = append(assets, network.TLSAssets(r)...)
	}
	for _, t := range opt.SSHTargets {
		r, err := network.ProbeSSH(ctx, t, "pqgate_"+version.Version, opt.Probe)
		if err != nil {
			rep.Diagnostics = append(rep.Diagnostics, model.Diagnostic{Path: t, Message: err.Error()})
			continue
		}
		assets = append(assets, network.SSHAssets(r)...)
	}

	rep.Assets = normalize.Group(assets)
	if err := evaluate(rep, opt, lines); err != nil {
		return nil, err
	}
	sort.SliceStable(rep.Diagnostics, func(i, j int) bool { return rep.Diagnostics[i].Path < rep.Diagnostics[j].Path })
	rep.Stats.DurationMS = time.Since(start).Milliseconds()
	return rep, nil
}

// csharpProject collects `global using` directives across all C# files.
func csharpProject(files []discover.File) *source.CSharpProject {
	proj := &source.CSharpProject{GlobalAliases: map[string]string{}}
	for _, f := range files {
		if f.Language != source.CSharp {
			continue
		}
		data, err := os.ReadFile(f.Abs)
		if err != nil || !bytes.Contains(data, []byte("global using")) {
			continue
		}
		ns, aliases, err := source.CSharpGlobals(data)
		if err != nil {
			continue
		}
		proj.GlobalNamespaces = append(proj.GlobalNamespaces, ns...)
		for k, v := range aliases {
			proj.GlobalAliases[k] = v
		}
	}
	sort.Strings(proj.GlobalNamespaces)
	return proj
}

func scanFile(f discover.File, rules *engine.Set, proj *source.CSharpProject) (res fileResult) {
	defer func() {
		if r := recover(); r != nil {
			res = fileResult{diags: []model.Diagnostic{{Path: f.Path, Message: fmt.Sprintf("internal error: %v", r)}}}
		}
	}()
	data, err := os.ReadFile(f.Abs)
	if err != nil {
		return fileResult{diags: []model.Diagnostic{{Path: f.Path, Message: err.Error()}}}
	}
	ctx := discover.PathContext(f.Path)
	if bytes.Contains(data, []byte("pqgate:ignore")) {
		res.lines = strings.Split(string(data), "\n")
	}
	switch f.Kind {
	case discover.KindSource:
		res.lang = f.Language
		if (f.Language == source.JavaScript || f.Language == source.TypeScript) && discover.IsMinified(data) {
			res.diags = append(res.diags, model.Diagnostic{Path: f.Path, Message: "skipped: looks minified"})
			return res
		}
		facts, err := source.Extract(f.Language, data, proj)
		if err != nil {
			res.diags = append(res.diags, model.Diagnostic{Path: f.Path, Message: err.Error()})
			return res
		}
		if facts.HasErrors {
			res.diags = append(res.diags, model.Diagnostic{Path: f.Path, Message: "syntax errors; results for this file may be incomplete"})
		}
		for _, ev := range rules.MatchFile(f.Path, facts, ctx) {
			a := normalize.Algorithm(ev)
			res.assets = append(res.assets, &model.Asset{ID: normalize.AssetID(a), Kind: model.AssetAlgorithm, Algorithm: a, Evidence: []model.Evidence{ev}})
		}
	case discover.KindLockfile:
		as, err := deps.Collect(f.Path, data, ctx)
		if err != nil {
			res.diags = append(res.diags, model.Diagnostic{Path: f.Path, Message: err.Error()})
		}
		res.assets = append(res.assets, as...)
	case discover.KindMaterial:
		m := config.ScanMaterial(f.Path, data, ctx)
		res.assets = append(res.assets, m.Assets...)
		res.diags = append(res.diags, m.Diagnostics...)
	case discover.KindConfig:
		res.assets = append(res.assets, config.ScanServerConfig(f.Path, data, ctx)...)
	}
	return res
}

func ruleLanguage(ev model.Evidence) string {
	switch ev.Source {
	case model.SourceCode:
		return source.RuleLanguage(ev.Language)
	case model.SourceConfig, model.SourceNetwork:
		return "config"
	}
	return ""
}

func evaluate(rep *model.Report, opt Options, lines map[string][]string) error {
	type occ struct {
		path, endpoint string
		line, col      int
		asset          string
	}
	markHybrids(rep.Assets)
	seen := map[occ]bool{}
	var findings []*model.Finding
	for _, a := range rep.Assets {
		for i := range a.Evidence {
			ev := a.Evidence[i]
			k := occ{ev.Location.Path, ev.Location.Endpoint, ev.Location.Line, ev.Location.Column, a.ID}
			if seen[k] {
				continue // same asset, same spot, matched by two rules
			}
			seen[k] = true
			f := &model.Finding{RuleID: ev.RuleID, AssetID: a.ID, Algorithm: a.Algorithm, Evidence: ev}
			for _, p := range opt.Policies {
				v, err := p.Evaluate(a, &ev)
				if err != nil {
					return err
				}
				if v != nil {
					f.Verdicts = append(f.Verdicts, *v)
					if v.Severity > f.Severity {
						f.Severity = v.Severity
					}
				}
			}
			if ev.Context == model.ContextNonSecurity && f.Severity > model.SeverityInfo {
				f.Severity = model.SeverityInfo
			}
			if (ev.Params[model.ParamFallback] != "" || ev.Params[model.ParamHybridWith] != "") && f.Severity > model.SeverityLow {
				f.Severity = model.SeverityLow
			}
			if w := f.Worst(); w != nil && w.FixID != "" {
				f.Fix = fixes.Lookup(w.FixID, ruleLanguage(ev))
			}
			findings = append(findings, f)
		}
	}
	model.SortFindings(findings)
	gate.AssignFingerprints(findings)

	for _, f := range findings {
		applySuppression(f, lines, rep)
		if opt.Baseline.Contains(f.Fingerprint) {
			f.Existing = true
		}
		prodLike := f.Evidence.Context == model.ContextProduction || (opt.GateTests && f.Evidence.Context != model.ContextNonSecurity)
		f.Gating = f.Suppressed == nil && !f.Existing && prodLike && f.Severity >= opt.FailOn && opt.FailOn > model.SeverityNone
		rep.Stats.BySeverity[f.Severity.String()]++
		if f.Suppressed != nil {
			rep.Stats.Suppressed++
		}
		if !f.Existing && f.Suppressed == nil && f.Severity > model.SeverityInfo {
			rep.Stats.New++
		}
		if f.Gating {
			rep.Stats.Gating++
		}
	}
	rep.Findings = findings
	rep.Score = score.Compute(findings)
	return nil
}

func applySuppression(f *model.Finding, lines map[string][]string, rep *model.Report) {
	ls, ok := lines[f.Evidence.Location.Path]
	if !ok || f.Evidence.Location.Line <= 0 {
		return
	}
	for _, ln := range []int{f.Evidence.Location.Line, f.Evidence.Location.Line - 1} {
		if ln < 1 || ln > len(ls) {
			continue
		}
		rules, reason, found := gate.Suppression(ls[ln-1])
		if !found || !gate.Matches(rules, f) {
			continue
		}
		if reason == "" {
			rep.Diagnostics = append(rep.Diagnostics, model.Diagnostic{Path: fmt.Sprintf("%s:%d", f.Evidence.Location.Path, ln),
				Message: "pqgate:ignore without a reason (`-- reason`) is not honoured"})
			return
		}
		f.Suppressed = &model.Suppression{Kind: "inline", Reason: reason}
		return
	}
}

// markHybrids finds classical key agreement (X25519, ECDH) that runs in the
// same function as a post-quantum KEM, as in hand-built hybrid key
// exchanges, and marks it so it is not reported as a standalone risk.
func markHybrids(assets []*model.Asset) {
	type scope struct{ path, fn string }
	pq := map[scope]string{}
	for _, a := range assets {
		if a.Algorithm.Quantum != model.QuantumSafe || a.Algorithm.Primitive != model.PrimitiveKEM {
			continue
		}
		for _, ev := range a.Evidence {
			if ev.Location.Function != "" && ev.Source == model.SourceCode {
				pq[scope{ev.Location.Path, ev.Location.Function}] = a.Algorithm.Name
			}
		}
	}
	if len(pq) == 0 {
		return
	}
	for _, a := range assets {
		if a.Algorithm.Quantum != model.QuantumVulnerable || a.Algorithm.Primitive != model.PrimitiveKeyAgree {
			continue
		}
		for i := range a.Evidence {
			ev := &a.Evidence[i]
			if name, ok := pq[scope{ev.Location.Path, ev.Location.Function}]; ok && ev.Location.Function != "" {
				if ev.Params == nil {
					ev.Params = map[string]string{}
				}
				ev.Params[model.ParamHybridWith] = name
				ev.Message += " (combined with " + name + " in a hybrid key exchange)"
			}
		}
	}
}
