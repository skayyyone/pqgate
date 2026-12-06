// Package fixes holds migration advice referenced by policy rules.
// Advice is library-aware where pqgate knows the library in use.
package fixes

import "github.com/skayyyone/pqgate/internal/model"

type entry struct {
	title   string
	summary string
	url     string
	// examples keyed by rule language ("python", "javascript", "csharp", "config")
	examples map[string]string
}

var catalog = map[string]entry{
	"migrate-kem": {
		title:   "Move key establishment to ML-KEM",
		summary: "Replace RSA/ECDH/DH key establishment with ML-KEM (FIPS 203). For TLS, enable the hybrid group X25519MLKEM768 (or SecP384r1MLKEM1024 for CNSA 2.0) so classical security is kept during the transition.",
		url:     "https://csrc.nist.gov/pubs/fips/203/final",
		examples: map[string]string{
			"python":     "# pyca/cryptography >= 47:\nfrom cryptography.hazmat.primitives.asymmetric import mlkem\nkey = mlkem.MLKEM768PrivateKey.generate()",
			"javascript": "// Node.js 24.7+:\nconst { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-768');\n// or @noble/post-quantum: ml_kem768.keygen()",
			"csharp":     "// .NET 10+:\nusing MLKem key = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);",
			"config":     "# nginx with OpenSSL 3.5+:\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
		},
	},
	"migrate-signature": {
		title:   "Plan signature migration to ML-DSA",
		summary: "Inventory where these signatures are verified, then move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Long-lived roots and firmware signing should move first; LMS/XMSS suit firmware.",
		url:     "https://csrc.nist.gov/pubs/fips/204/final",
		examples: map[string]string{
			"python":     "# pyca/cryptography >= 47:\nfrom cryptography.hazmat.primitives.asymmetric import mldsa\nkey = mldsa.MLDSA65PrivateKey.generate()",
			"javascript": "// @noble/post-quantum:\nimport { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';\nconst keys = ml_dsa65.keygen();",
			"csharp":     "// .NET 10+:\nusing MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);",
		},
	},
	"migrate-public-key": {
		title:   "Migrate quantum-vulnerable public-key crypto",
		summary: "Use ML-KEM for key establishment and ML-DSA for signatures. Hybrid modes keep classical security during the transition.",
		url:     "https://csrc.nist.gov/pubs/ir/8547/final",
	},
	"replace-broken-hash": {
		title:   "Replace collision-broken hashes",
		summary: "Use SHA-256 or stronger (SHA-384 for CNSA 2.0). If the hash is not security-relevant (cache keys, ETags), mark it so (Python: usedforsecurity=False) or suppress with a reason.",
		examples: map[string]string{
			"python":     "hashlib.sha256(data).hexdigest()\n# non-security use:\nhashlib.md5(data, usedforsecurity=False)",
			"javascript": "crypto.createHash('sha256').update(data).digest('hex');",
			"csharp":     "byte[] digest = SHA256.HashData(data);",
		},
	},
	"replace-broken-crypto": {
		title:   "Replace classically broken cryptography",
		summary: "Use AES-256-GCM (or ChaCha20-Poly1305) instead of DES, 3DES, RC4, Blowfish or ECB mode, and at least 3072-bit RSA/DH or P-256 where classical algorithms must remain.",
		examples: map[string]string{
			"python":     "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\naead = AESGCM(AESGCM.generate_key(bit_length=256))",
			"javascript": "const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);",
			"csharp":     "using var aes = new AesGcm(key, tagSizeInBytes: 16);",
		},
	},
	"aes-256": {
		title:   "Use AES-256",
		summary: "CNSA 2.0 requires 256-bit AES keys.",
	},
	"sha-384": {
		title:   "Use SHA-384 or SHA-512",
		summary: "CNSA 2.0 approves SHA-384 and SHA-512 for hashing.",
	},
	"disable-legacy-tls": {
		title:   "Disable legacy TLS versions",
		summary: "Allow only TLS 1.2 and 1.3; hybrid ML-KEM key exchange requires TLS 1.3.",
		examples: map[string]string{
			"config": "ssl_protocols TLSv1.2 TLSv1.3;",
		},
	},
}

// Lookup returns the fix for id, with an example for the language if known.
func Lookup(id, language string) *model.Fix {
	e, ok := catalog[id]
	if !ok {
		return nil
	}
	f := &model.Fix{ID: id, Title: e.title, Summary: e.summary, URL: e.url}
	if ex, ok := e.examples[language]; ok {
		f.Example = ex
	}
	return f
}

// IDs returns every fix id (for validation tests).
func IDs() []string {
	out := make([]string, 0, len(catalog))
	for k := range catalog {
		out = append(out, k)
	}
	return out
}
