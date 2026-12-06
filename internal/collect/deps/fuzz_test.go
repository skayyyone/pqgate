package deps

import (
	"testing"

	"github.com/skayyyone/pqgate/internal/model"
)

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"lockfileVersion":3,"packages":{"node_modules/jose":{"version":"5.0.0"}}}`))
	f.Add([]byte("cryptography==43.0.1\n"))
	f.Add([]byte("[[package]]\nname = \"rsa\"\nversion = \"4.9\"\n"))
	f.Add([]byte(`<Project><ItemGroup><PackageReference Include="A" Version="1"/></ItemGroup></Project>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, name := range []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "requirements.txt", "Pipfile.lock",
			"poetry.lock", "packages.lock.json", "a.csproj", "packages.config"} {
			_, _ = Collect(name, b, model.ContextProduction)
		}
	})
}
