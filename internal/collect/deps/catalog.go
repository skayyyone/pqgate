package deps

import "strings"

// Package describes a crypto-bearing third-party package.
type Package struct {
	Implements []string
	// PQ marks packages whose purpose is post-quantum cryptography.
	PQ bool
}

// catalog maps ecosystem -> normalized package name -> what it implements.
var catalog = map[string]map[string]Package{
	"npm": {
		"node-forge":          {Implements: []string{"RSA", "Ed25519", "AES", "3DES", "SHA-1", "MD5"}},
		"jsrsasign":           {Implements: []string{"RSA", "ECDSA", "DSA"}},
		"node-rsa":            {Implements: []string{"RSA"}},
		"jsencrypt":           {Implements: []string{"RSA"}},
		"elliptic":            {Implements: []string{"ECDSA", "ECDH", "EdDSA"}},
		"secp256k1":           {Implements: []string{"ECDSA"}},
		"@noble/curves":       {Implements: []string{"ECDSA", "EdDSA", "ECDH"}},
		"@noble/secp256k1":    {Implements: []string{"ECDSA"}},
		"@noble/ed25519":      {Implements: []string{"EdDSA"}},
		"tweetnacl":           {Implements: []string{"Ed25519", "X25519"}},
		"libsodium-wrappers":  {Implements: []string{"Ed25519", "X25519"}},
		"jsonwebtoken":        {Implements: []string{"RSA", "ECDSA", "HMAC"}},
		"jose":                {Implements: []string{"RSA", "ECDSA", "EdDSA", "ECDH", "AES", "ML-DSA"}},
		"node-jose":           {Implements: []string{"RSA", "ECDSA", "ECDH", "AES"}},
		"jwk-to-pem":          {Implements: []string{"RSA", "ECDSA"}},
		"openpgp":             {Implements: []string{"RSA", "ECDSA", "EdDSA", "ECDH", "AES"}},
		"ssh2":                {Implements: []string{"RSA", "ECDSA", "Ed25519", "ECDH", "DH"}},
		"crypto-js":           {Implements: []string{"AES", "3DES", "RC4", "MD5", "SHA-1"}},
		"@peculiar/webcrypto": {Implements: []string{"RSA", "ECDSA", "ECDH", "AES"}},
		"@peculiar/x509":      {Implements: []string{"RSA", "ECDSA"}},
		"ethers":              {Implements: []string{"ECDSA"}},
		"@noble/post-quantum": {Implements: []string{"ML-KEM", "ML-DSA", "SLH-DSA"}, PQ: true},
		"crystals-kyber":      {Implements: []string{"ML-KEM"}, PQ: true},
		"mlkem":               {Implements: []string{"ML-KEM"}, PQ: true},
	},
	"pypi": {
		"cryptography":  {Implements: []string{"RSA", "ECDSA", "EdDSA", "ECDH", "DH", "DSA", "AES"}},
		"pycryptodome":  {Implements: []string{"RSA", "ECDSA", "DSA", "AES", "3DES", "DES", "RC4"}},
		"pycryptodomex": {Implements: []string{"RSA", "ECDSA", "DSA", "AES", "3DES", "DES", "RC4"}},
		"pycrypto":      {Implements: []string{"RSA", "DSA", "AES", "DES", "3DES", "RC4"}},
		"rsa":           {Implements: []string{"RSA"}},
		"ecdsa":         {Implements: []string{"ECDSA"}},
		"pyjwt":         {Implements: []string{"RSA", "ECDSA", "EdDSA", "HMAC"}},
		"python-jose":   {Implements: []string{"RSA", "ECDSA", "HMAC"}},
		"jwcrypto":      {Implements: []string{"RSA", "ECDSA", "EdDSA", "ECDH", "AES"}},
		"authlib":       {Implements: []string{"RSA", "ECDSA", "EdDSA", "HMAC"}},
		"paramiko":      {Implements: []string{"RSA", "ECDSA", "Ed25519", "ECDH", "DH"}},
		"asyncssh":      {Implements: []string{"RSA", "ECDSA", "Ed25519", "ECDH", "DH"}},
		"pynacl":        {Implements: []string{"Ed25519", "X25519"}},
		"pyopenssl":     {Implements: []string{"RSA", "ECDSA", "DH"}},
		"m2crypto":      {Implements: []string{"RSA", "ECDSA", "DSA", "DH"}},
		"python-gnupg":  {Implements: []string{"RSA"}},
		"fido2":         {Implements: []string{"ECDSA", "EdDSA"}},
		"liboqs-python": {Implements: []string{"ML-KEM", "ML-DSA", "SLH-DSA"}, PQ: true},
		"oqs":           {Implements: []string{"ML-KEM", "ML-DSA", "SLH-DSA"}, PQ: true},
		"pqcrypto":      {Implements: []string{"ML-KEM", "ML-DSA"}, PQ: true},
		"kyber-py":      {Implements: []string{"ML-KEM"}, PQ: true},
		"dilithium-py":  {Implements: []string{"ML-DSA"}, PQ: true},
	},
	"nuget": {
		"bouncycastle.cryptography":             {Implements: []string{"RSA", "ECDSA", "EdDSA", "ECDH", "DH", "DSA", "AES", "ML-KEM", "ML-DSA"}},
		"portable.bouncycastle":                 {Implements: []string{"RSA", "ECDSA", "EdDSA", "ECDH", "DH", "DSA", "AES"}},
		"bouncycastle.netcore":                  {Implements: []string{"RSA", "ECDSA", "EdDSA", "ECDH", "DH", "DSA", "AES"}},
		"bouncycastle":                          {Implements: []string{"RSA", "ECDSA", "ECDH", "DH", "DSA", "AES"}},
		"system.identitymodel.tokens.jwt":       {Implements: []string{"RSA", "ECDSA", "HMAC"}},
		"microsoft.identitymodel.tokens":        {Implements: []string{"RSA", "ECDSA", "HMAC"}},
		"microsoft.identitymodel.jsonwebtokens": {Implements: []string{"RSA", "ECDSA", "HMAC"}},
		"jose-jwt":                              {Implements: []string{"RSA", "ECDSA", "HMAC", "AES"}},
		"ssh.net":                               {Implements: []string{"RSA", "ECDSA", "Ed25519", "ECDH", "DH"}},
		"nsec.cryptography":                     {Implements: []string{"Ed25519", "X25519"}},
		"sodium.core":                           {Implements: []string{"Ed25519", "X25519"}},
		"pgpcore":                               {Implements: []string{"RSA"}},
		"system.security.cryptography.xml":      {Implements: []string{"RSA", "ECDSA"}},
		"system.security.cryptography.pkcs":     {Implements: []string{"RSA", "ECDSA"}},
	},
}

// NormalizeName folds package names the way each ecosystem compares them.
func NormalizeName(eco, name string) string {
	name = strings.TrimSpace(name)
	switch eco {
	case "pypi":
		// PEP 503: runs of -, _ and . are equivalent, case-insensitive.
		name = strings.ToLower(name)
		var b strings.Builder
		prevSep := false
		for _, r := range name {
			if r == '-' || r == '_' || r == '.' {
				if !prevSep {
					b.WriteByte('-')
				}
				prevSep = true
				continue
			}
			prevSep = false
			b.WriteRune(r)
		}
		return b.String()
	case "nuget":
		return strings.ToLower(name)
	}
	return name
}

// Lookup returns the catalog entry for a package, if any.
func Lookup(eco, name string) (Package, bool) {
	p, ok := catalog[eco][NormalizeName(eco, name)]
	if ok && len(p.Implements) == 0 {
		return Package{}, false
	}
	return p, ok
}
