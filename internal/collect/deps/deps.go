// Package deps reads dependency lockfiles and manifests and reports
// crypto-bearing third-party packages.
package deps

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/pelletier/go-toml/v2"

	"github.com/skayyyone/pqgate/internal/model"
)

// Dep is one resolved dependency.
type Dep struct {
	Ecosystem string
	Name      string
	Version   string
	Direct    bool
}

// Parse dispatches on the file name. It returns the dependencies found.
func Parse(rel string, data []byte) ([]Dep, error) {
	base := path.Base(rel)
	lower := strings.ToLower(base)
	switch {
	case base == "package-lock.json" || base == "npm-shrinkwrap.json":
		return parseNpmLock(data)
	case base == "yarn.lock":
		return parseYarnLock(data), nil
	case base == "pnpm-lock.yaml":
		return parsePnpmLock(data)
	case base == "Pipfile.lock":
		return parsePipfileLock(data)
	case base == "poetry.lock" || base == "uv.lock":
		return parseTomlPackages(data)
	case strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt"):
		return parseRequirements(data), nil
	case base == "packages.lock.json":
		return parseNugetLock(data)
	case strings.HasSuffix(lower, ".csproj") || strings.HasSuffix(lower, ".fsproj") || base == "Directory.Packages.props":
		return parseMSBuild(data)
	case base == "packages.config":
		return parsePackagesConfig(data)
	}
	return nil, nil
}

// Collect turns crypto-bearing dependencies into library assets.
func Collect(rel string, data []byte, ctx model.Context) ([]*model.Asset, error) {
	ds, err := Parse(rel, data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	seen := map[string]bool{}
	var out []*model.Asset
	for _, d := range ds {
		pkg, ok := Lookup(d.Ecosystem, d.Name)
		if !ok {
			continue
		}
		key := d.Ecosystem + "/" + NormalizeName(d.Ecosystem, d.Name) + "@" + d.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		purl := "pkg:" + d.Ecosystem + "/" + purlName(d.Ecosystem, d.Name)
		if d.Version != "" {
			purl += "@" + d.Version
		}
		q := model.QuantumVulnerable
		if pkg.PQ {
			q = model.QuantumSafe
		}
		lineNo := findLine(data, d.Name)
		ev := model.Evidence{
			RuleID:     "dep.crypto-package",
			Source:     model.SourceDependency,
			Location:   model.Location{Path: rel, Line: lineNo, Snippet: snippetAt(data, lineNo)},
			Library:    d.Name,
			Algorithm:  d.Name,
			Context:    ctx,
			Confidence: 1,
			Message:    fmt.Sprintf("Dependency %s %s implements %s", d.Name, d.Version, strings.Join(pkg.Implements, ", ")),
		}
		out = append(out, &model.Asset{
			ID:   "library/" + d.Ecosystem + "/" + NormalizeName(d.Ecosystem, d.Name) + "@" + d.Version,
			Kind: model.AssetLibrary,
			Algorithm: model.Algorithm{
				Name: d.Name, Family: "Library", Primitive: model.PrimitiveOther, Quantum: q,
			},
			Library: &model.LibraryInfo{
				Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version, PURL: purl,
				Implements: append([]string(nil), pkg.Implements...), Direct: d.Direct,
			},
			Evidence: []model.Evidence{ev},
		})
	}
	return out, nil
}

func purlName(eco, name string) string {
	switch eco {
	case "npm":
		if strings.HasPrefix(name, "@") {
			return "%40" + strings.TrimPrefix(name, "@")
		}
	case "pypi":
		return NormalizeName(eco, name)
	}
	return name
}

func findLine(data []byte, name string) int {
	if name == "" {
		return 0
	}
	lowerName := strings.ToLower(name)
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 1<<16), 1<<22)
	n := 0
	for sc.Scan() {
		n++
		l := strings.ToLower(sc.Text())
		if i := strings.Index(l, lowerName); i >= 0 {
			// require a non-identifier character around the match
			before := i == 0 || strings.ContainsRune(" \t\"'/=@[", rune(l[i-1]))
			j := i + len(lowerName)
			after := j == len(l) || strings.ContainsRune(" \t\"'@=<>~!;:,[", rune(l[j]))
			if before && after {
				return n
			}
		}
	}
	return 0
}

func snippetAt(data []byte, line int) string {
	if line <= 0 {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 1<<16), 1<<22)
	for n := 1; sc.Scan(); n++ {
		if n == line {
			s := strings.TrimSpace(sc.Text())
			if len(s) > 200 {
				s = s[:200] + "…"
			}
			return s
		}
	}
	return ""
}

// --- npm -----------------------------------------------------------------

func parseNpmLock(data []byte) ([]Dep, error) {
	var lock struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Version         string            `json:"version"`
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
			Optional        map[string]string `json:"optionalDependencies"`
			Link            bool              `json:"link"`
		} `json:"packages"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	var out []Dep
	if len(lock.Packages) > 0 {
		direct := map[string]bool{}
		if root, ok := lock.Packages[""]; ok {
			for _, m := range []map[string]string{root.Dependencies, root.DevDependencies, root.Optional} {
				for k := range m {
					direct[k] = true
				}
			}
		}
		for p, info := range lock.Packages {
			if p == "" || info.Link {
				continue
			}
			i := strings.LastIndex(p, "node_modules/")
			if i < 0 {
				continue
			}
			name := p[i+len("node_modules/"):]
			nested := strings.Count(p, "node_modules/") > 1
			out = append(out, Dep{Ecosystem: "npm", Name: name, Version: info.Version, Direct: direct[name] && !nested})
		}
		return sortDeps(out), nil
	}
	// lockfile v1: nested "dependencies"
	var walk func(m map[string]json.RawMessage)
	walk = func(m map[string]json.RawMessage) {
		for name, raw := range m {
			var d struct {
				Version      string                     `json:"version"`
				Dependencies map[string]json.RawMessage `json:"dependencies"`
			}
			if json.Unmarshal(raw, &d) != nil {
				continue
			}
			out = append(out, Dep{Ecosystem: "npm", Name: name, Version: d.Version, Direct: false})
			walk(d.Dependencies)
		}
	}
	walk(lock.Dependencies)
	return sortDeps(out), nil
}

func parseYarnLock(data []byte) []Dep {
	var out []Dep
	var names []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") && strings.HasSuffix(line, ":") {
			names = names[:0]
			for _, spec := range strings.Split(strings.TrimSuffix(line, ":"), ",") {
				spec = strings.Trim(strings.TrimSpace(spec), `"`)
				if n := yarnSpecName(spec); n != "" && n != "__metadata" {
					names = append(names, n)
				}
			}
			continue
		}
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "version ") || strings.HasPrefix(t, "version:") {
			v := strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(t, "version:"), "version ")), `"`)
			seen := map[string]bool{}
			for _, n := range names {
				if !seen[n] {
					seen[n] = true
					out = append(out, Dep{Ecosystem: "npm", Name: n, Version: v})
				}
			}
			names = names[:0]
		}
	}
	return sortDeps(out)
}

// yarnSpecName extracts "name" from "name@^1.0.0" or "@scope/name@npm:1.0".
func yarnSpecName(spec string) string {
	if spec == "" {
		return ""
	}
	start := 0
	if strings.HasPrefix(spec, "@") {
		start = 1
	}
	if i := strings.Index(spec[start:], "@"); i >= 0 {
		return spec[:start+i]
	}
	return spec
}

func parsePnpmLock(data []byte) ([]Dep, error) {
	var lock struct {
		Importers map[string]struct {
			Dependencies    map[string]any `yaml:"dependencies"`
			DevDependencies map[string]any `yaml:"devDependencies"`
		} `yaml:"importers"`
		Dependencies map[string]any `yaml:"dependencies"`
		Packages     map[string]any `yaml:"packages"`
	}
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	direct := map[string]bool{}
	for _, imp := range lock.Importers {
		for k := range imp.Dependencies {
			direct[k] = true
		}
		for k := range imp.DevDependencies {
			direct[k] = true
		}
	}
	for k := range lock.Dependencies {
		direct[k] = true
	}
	var out []Dep
	for key := range lock.Packages {
		k := strings.TrimPrefix(key, "/")
		if i := strings.Index(k, "("); i >= 0 { // peer suffixes
			k = k[:i]
		}
		name, ver := k, ""
		// v6: name/1.2.3 or name@1.2.3; v9: name@1.2.3
		at := strings.LastIndex(k, "@")
		if at > 0 {
			name, ver = k[:at], k[at+1:]
		} else if sl := strings.LastIndex(k, "/"); sl > 0 {
			name, ver = k[:sl], k[sl+1:]
		}
		out = append(out, Dep{Ecosystem: "npm", Name: name, Version: ver, Direct: direct[name]})
	}
	return sortDeps(out), nil
}

// --- Python --------------------------------------------------------------

func parseRequirements(data []byte) []Dep {
	var out []Dep
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") || strings.Contains(line, "://") {
			continue
		}
		if i := strings.IndexAny(line, ";"); i >= 0 { // environment markers
			line = line[:i]
		}
		name := line
		ver := ""
		if i := strings.IndexAny(line, "=<>!~ ["); i >= 0 {
			name = line[:i]
			rest := line[i:]
			if j := strings.Index(rest, "]"); strings.HasPrefix(rest, "[") && j >= 0 {
				rest = rest[j+1:]
			}
			if strings.HasPrefix(rest, "==") {
				ver = strings.TrimSpace(strings.SplitN(strings.TrimPrefix(rest, "=="), ",", 2)[0])
			}
		}
		name = strings.TrimSpace(name)
		if name != "" {
			out = append(out, Dep{Ecosystem: "pypi", Name: name, Version: ver, Direct: true})
		}
	}
	return sortDeps(out)
}

func parsePipfileLock(data []byte) ([]Dep, error) {
	var lock map[string]json.RawMessage
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	var out []Dep
	for _, section := range []string{"default", "develop"} {
		var pkgs map[string]struct {
			Version string `json:"version"`
		}
		if raw, ok := lock[section]; ok && json.Unmarshal(raw, &pkgs) == nil {
			for name, p := range pkgs {
				out = append(out, Dep{Ecosystem: "pypi", Name: name, Version: strings.TrimPrefix(p.Version, "=="), Direct: true})
			}
		}
	}
	return sortDeps(out), nil
}

func parseTomlPackages(data []byte) ([]Dep, error) {
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
		} `toml:"package"`
	}
	if err := toml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	var out []Dep
	for _, p := range lock.Package {
		out = append(out, Dep{Ecosystem: "pypi", Name: p.Name, Version: p.Version})
	}
	return sortDeps(out), nil
}

// --- NuGet ---------------------------------------------------------------

func parseNugetLock(data []byte) ([]Dep, error) {
	var lock struct {
		Dependencies map[string]map[string]struct {
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	var out []Dep
	for _, fw := range lock.Dependencies {
		for name, d := range fw {
			out = append(out, Dep{Ecosystem: "nuget", Name: name, Version: d.Resolved, Direct: strings.EqualFold(d.Type, "Direct")})
		}
	}
	return sortDeps(out), nil
}

func parseMSBuild(data []byte) ([]Dep, error) {
	type ref struct {
		Include     string `xml:"Include,attr"`
		Update      string `xml:"Update,attr"`
		VersionAttr string `xml:"Version,attr"`
		VersionElem string `xml:"Version"`
	}
	var proj struct {
		ItemGroups []struct {
			Refs     []ref `xml:"PackageReference"`
			Versions []ref `xml:"PackageVersion"`
		} `xml:"ItemGroup"`
	}
	if err := xml.Unmarshal(data, &proj); err != nil {
		return nil, err
	}
	var out []Dep
	for _, g := range proj.ItemGroups {
		for _, r := range append(g.Refs, g.Versions...) {
			name := r.Include
			if name == "" {
				name = r.Update
			}
			v := r.VersionAttr
			if v == "" {
				v = strings.TrimSpace(r.VersionElem)
			}
			if name != "" {
				out = append(out, Dep{Ecosystem: "nuget", Name: name, Version: v, Direct: true})
			}
		}
	}
	return sortDeps(out), nil
}

func parsePackagesConfig(data []byte) ([]Dep, error) {
	var pc struct {
		Packages []struct {
			ID      string `xml:"id,attr"`
			Version string `xml:"version,attr"`
		} `xml:"package"`
	}
	if err := xml.Unmarshal(data, &pc); err != nil {
		return nil, err
	}
	var out []Dep
	for _, p := range pc.Packages {
		out = append(out, Dep{Ecosystem: "nuget", Name: p.ID, Version: p.Version, Direct: true})
	}
	return sortDeps(out), nil
}

func sortDeps(ds []Dep) []Dep {
	sort.Slice(ds, func(i, j int) bool {
		if ds[i].Name != ds[j].Name {
			return ds[i].Name < ds[j].Name
		}
		return ds[i].Version < ds[j].Version
	})
	return ds
}
