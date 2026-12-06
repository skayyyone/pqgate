package deps

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/skayyyone/pqgate/internal/model"
)

func names(ds []Dep) string {
	var s []string
	for _, d := range ds {
		s = append(s, fmt.Sprintf("%s:%s@%s", d.Ecosystem, d.Name, d.Version))
	}
	sort.Strings(s)
	return strings.Join(s, " ")
}

func TestParsers(t *testing.T) {
	cases := []struct {
		file, body, want string
	}{
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/jose":{"version":"5.2.0"},"node_modules/a/node_modules/@noble/curves":{"version":"1.4.0"}}}`,
			"npm:@noble/curves@1.4.0 npm:jose@5.2.0"},
		{"package-lock.json", `{"lockfileVersion":1,"dependencies":{"node-forge":{"version":"0.10.0","dependencies":{"elliptic":{"version":"6.5.4"}}}}}`,
			"npm:elliptic@6.5.4 npm:node-forge@0.10.0"},
		{"yarn.lock", "# yarn lockfile v1\n\n\"jsonwebtoken@^9.0.0\", jsonwebtoken@^9.0.2:\n  version \"9.0.2\"\n\n\"@noble/curves@^1.0.0\":\n  version \"1.4.0\"\n",
			"npm:@noble/curves@1.4.0 npm:jsonwebtoken@9.0.2"},
		{"yarn.lock", "__metadata:\n  version: 8\n\n\"tweetnacl@npm:^1.0.3\":\n  version: 1.0.3\n  resolution: \"tweetnacl@npm:1.0.3\"\n",
			"npm:tweetnacl@1.0.3"},
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  jose@5.2.0:\n    resolution: {integrity: sha512-x}\n  '@noble/post-quantum@0.2.0':\n    resolution: {integrity: sha512-y}\n",
			"npm:@noble/post-quantum@0.2.0 npm:jose@5.2.0"},
		{"requirements.txt", "# comment\ncryptography==43.0.1 ; python_version>'3.8'\nPyJWT[crypto]>=2.8\n-r other.txt\nrequests==2.0\n",
			"pypi:PyJWT@ pypi:cryptography@43.0.1 pypi:requests@2.0"},
		{"Pipfile.lock", `{"default":{"pycryptodome":{"version":"==3.20.0"}},"develop":{"paramiko":{"version":"==3.4.0"}}}`,
			"pypi:paramiko@3.4.0 pypi:pycryptodome@3.20.0"},
		{"poetry.lock", "[[package]]\nname = \"cryptography\"\nversion = \"42.0.5\"\n\n[[package]]\nname = \"rsa\"\nversion = \"4.9\"\n",
			"pypi:cryptography@42.0.5 pypi:rsa@4.9"},
		{"packages.lock.json", `{"version":1,"dependencies":{"net8.0":{"BouncyCastle.Cryptography":{"type":"Direct","resolved":"2.4.0"}}}}`,
			"nuget:BouncyCastle.Cryptography@2.4.0"},
		{"App.csproj", `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="System.IdentityModel.Tokens.Jwt" Version="7.5.0" /><PackageReference Include="Foo"><Version>1.0</Version></PackageReference></ItemGroup></Project>`,
			"nuget:Foo@1.0 nuget:System.IdentityModel.Tokens.Jwt@7.5.0"},
		{"packages.config", `<?xml version="1.0"?><packages><package id="Portable.BouncyCastle" version="1.9.0" /></packages>`,
			"nuget:Portable.BouncyCastle@1.9.0"},
	}
	for _, c := range cases {
		ds, err := Parse(c.file, []byte(c.body))
		if err != nil {
			t.Errorf("%s: %v", c.file, err)
			continue
		}
		if got := names(ds); got != c.want {
			t.Errorf("%s:\n got  %s\n want %s", c.file, got, c.want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, f := range []string{"package-lock.json", "Pipfile.lock", "packages.lock.json", "poetry.lock"} {
		if _, err := Parse(f, []byte("{not valid")); err == nil {
			t.Errorf("%s: want a parse error", f)
		}
	}
}

func TestCollect(t *testing.T) {
	body := "cryptography==43.0.1\nrequests==2.31.0\noqs==0.10.0\nCryptography==43.0.1\n"
	as, err := Collect("svc/requirements.txt", []byte(body), model.ContextProduction)
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 2 {
		t.Fatalf("got %d assets, want 2 (requests is not crypto, duplicates merge)", len(as))
	}
	byName := map[string]*model.Asset{}
	for _, a := range as {
		byName[NormalizeName("pypi", a.Library.Name)] = a
	}
	c := byName["cryptography"]
	if c == nil || c.Library.PURL != "pkg:pypi/cryptography@43.0.1" || c.Algorithm.Quantum != model.QuantumVulnerable {
		t.Errorf("cryptography asset: %+v", c)
	}
	if c != nil && c.Evidence[0].Location.Line < 1 {
		t.Errorf("line = %d, want >= 1", c.Evidence[0].Location.Line)
	}
	if o := byName["oqs"]; o == nil || o.Algorithm.Quantum != model.QuantumSafe {
		t.Errorf("oqs should be a PQ library: %+v", o)
	}
}

func TestNormalizeName(t *testing.T) {
	if NormalizeName("pypi", "PyCryptodome_X.Y") != "pycryptodome-x-y" {
		t.Error(NormalizeName("pypi", "PyCryptodome_X.Y"))
	}
	if NormalizeName("nuget", "BouncyCastle.Cryptography") != "bouncycastle.cryptography" {
		t.Error(NormalizeName("nuget", "BouncyCastle.Cryptography"))
	}
}
