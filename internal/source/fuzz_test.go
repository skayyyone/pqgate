package source

import (
	"strings"
	"testing"
)

func FuzzExtract(f *testing.F) {
	for _, src := range []string{
		"from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n",
		"import crypto from 'node:crypto';\nconst k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n",
		"using System.Security.Cryptography;\nclass A { void M() { var r = RSA.Create(2048); } }\n",
		"const x = `${a}` + 'b'; new Foo(...args)?.bar?.();",
		"global using X = System;\nnamespace N;\nclass C { const int B = 1 << 12; }",
	} {
		f.Add([]byte(src))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		for _, lang := range []string{Python, JavaScript, TypeScript, TSX, CSharp} {
			if _, err := Extract(lang, src, nil); err != nil && strings.Contains(err.Error(), "panic") {
				t.Fatalf("%s: %v", lang, err)
			}
		}
	})
}
