package algo

import "github.com/skayyyone/pqgate/internal/model"

var aliasIndex = map[string]Spec{}

func alias(s Spec, names ...string) {
	for _, n := range names {
		k := norm(n)
		if prev, dup := aliasIndex[k]; dup && prev != s {
			panic("algo: conflicting alias " + n)
		}
		aliasIndex[k] = s
	}
}

func buildAliases() {
	sig := model.PrimitiveSignature
	pke := model.PrimitivePKE
	ka := model.PrimitiveKeyAgree
	mac := model.PrimitiveMAC

	// Plain family names and common spellings.
	alias(Spec{Family: "RSA"}, "RSA", "rsaEncryption", "1.2.840.113549.1.1.1")
	alias(Spec{Family: "RSA", Primitive: sig, Padding: "pss"}, "RSASSA-PSS", "RSA-PSS", "1.2.840.113549.1.1.10")
	alias(Spec{Family: "RSA", Primitive: pke, Padding: "oaep"}, "RSAES-OAEP", "RSA-OAEP", "RSA-OAEP-256", "RSA-OAEP-384", "RSA-OAEP-512")
	alias(Spec{Family: "RSA", Primitive: pke, Padding: "pkcs1v15"}, "RSA1_5", "RSAES-PKCS1-v1_5")
	alias(Spec{Family: "RSA", Primitive: sig, Padding: "pkcs1v15"}, "RSASSA-PKCS1-v1_5")
	alias(Spec{Family: "RSA", Primitive: pke, Padding: "pkcs1v15"}, "RsaPKCS1")
	// OpenSSL / Node / Java / BouncyCastle signature names.
	for _, h := range []string{"1", "224", "256", "384", "512"} {
		hash := "SHA-" + h
		if h == "1" {
			hash = "SHA-1"
		}
		alias(Spec{Family: "RSA", Primitive: sig, Hash: hash}, "RSA-SHA"+h, "SHA"+h+"withRSA")
		alias(Spec{Family: "RSA", Primitive: sig, Padding: "pss", Hash: hash}, "SHA"+h+"withRSAandMGF1", "SHA"+h+"withRSA/PSS")
		alias(Spec{Family: "ECDSA", Hash: hash}, "SHA"+h+"withECDSA")
		alias(Spec{Family: "DSA", Hash: hash}, "SHA"+h+"withDSA")
	}
	alias(Spec{Family: "DSA"}, "DSA", "1.2.840.10040.4.1")
	alias(Spec{Family: "DH"}, "DH", "FFDH", "DiffieHellman", "dhKeyAgreement", "1.2.840.113549.1.3.1")
	alias(Spec{Family: "ECDSA"}, "ECDSA")
	alias(Spec{Family: "EC"}, "EC", "ecPublicKey", "1.2.840.10045.2.1")
	alias(Spec{Family: "ECDH"}, "ECDH", "ECDHE")
	alias(Spec{Family: "ECDH", Curve: "Curve25519"}, "X25519")
	alias(Spec{Family: "ECDH", Curve: "Curve448"}, "X448")
	alias(Spec{Family: "EdDSA"}, "EdDSA")
	alias(Spec{Family: "EdDSA", Curve: "Ed25519"}, "Ed25519", "1.3.101.112")
	alias(Spec{Family: "EdDSA", Curve: "Ed448"}, "Ed448", "1.3.101.113")

	// JOSE / JWT algorithm names (RFC 7518, RFC 8037).
	for _, h := range []struct{ suffix, hash string }{{"256", "SHA-256"}, {"384", "SHA-384"}, {"512", "SHA-512"}} {
		alias(Spec{Family: "RSA", Primitive: sig, Padding: "pkcs1v15", Hash: h.hash}, "RS"+h.suffix)
		alias(Spec{Family: "RSA", Primitive: sig, Padding: "pss", Hash: h.hash}, "PS"+h.suffix)
		alias(Spec{Family: "HMAC", Primitive: mac, Hash: h.hash}, "HS"+h.suffix)
	}
	alias(Spec{Family: "ECDSA", Curve: "P-256", Hash: "SHA-256"}, "ES256")
	alias(Spec{Family: "ECDSA", Curve: "P-384", Hash: "SHA-384"}, "ES384")
	alias(Spec{Family: "ECDSA", Curve: "P-521", Hash: "SHA-512"}, "ES512")
	alias(Spec{Family: "ECDSA", Curve: "secp256k1", Hash: "SHA-256"}, "ES256K")
	alias(Spec{Family: "ECDH", Primitive: ka}, "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW")

	// .NET SecurityAlgorithms / XML-DSig style names.
	alias(Spec{Family: "RSA", Primitive: sig, Hash: "SHA-1"}, "RsaSha1", "sha1WithRSAEncryption", "1.2.840.113549.1.1.5")
	alias(Spec{Family: "RSA", Primitive: sig, Hash: "SHA-256"}, "RsaSha256", "RsaSha256Signature", "sha256WithRSAEncryption", "1.2.840.113549.1.1.11")
	alias(Spec{Family: "RSA", Primitive: sig, Hash: "SHA-384"}, "RsaSha384", "RsaSha384Signature", "sha384WithRSAEncryption", "1.2.840.113549.1.1.12")
	alias(Spec{Family: "RSA", Primitive: sig, Hash: "SHA-512"}, "RsaSha512", "RsaSha512Signature", "sha512WithRSAEncryption", "1.2.840.113549.1.1.13")
	alias(Spec{Family: "RSA", Primitive: sig, Hash: "MD5"}, "md5WithRSAEncryption", "1.2.840.113549.1.1.4")
	alias(Spec{Family: "RSA", Primitive: sig, Padding: "pss", Hash: "SHA-256"}, "RsaSsaPssSha256", "RsaSsaPssSha256Signature")
	alias(Spec{Family: "RSA", Primitive: sig, Padding: "pss", Hash: "SHA-384"}, "RsaSsaPssSha384", "RsaSsaPssSha384Signature")
	alias(Spec{Family: "RSA", Primitive: sig, Padding: "pss", Hash: "SHA-512"}, "RsaSsaPssSha512", "RsaSsaPssSha512Signature")
	alias(Spec{Family: "ECDSA", Hash: "SHA-256"}, "EcdsaSha256", "EcdsaSha256Signature", "ecdsa-with-SHA256", "1.2.840.10045.4.3.2")
	alias(Spec{Family: "ECDSA", Hash: "SHA-384"}, "EcdsaSha384", "EcdsaSha384Signature", "ecdsa-with-SHA384", "1.2.840.10045.4.3.3")
	alias(Spec{Family: "ECDSA", Hash: "SHA-512"}, "EcdsaSha512", "EcdsaSha512Signature", "ecdsa-with-SHA512", "1.2.840.10045.4.3.4")
	alias(Spec{Family: "ECDSA", Hash: "SHA-1"}, "ecdsa-with-SHA1", "1.2.840.10045.4.1")
	alias(Spec{Family: "DSA", Hash: "SHA-256"}, "dsa-with-sha256", "2.16.840.1.101.3.4.3.2")
	alias(Spec{Family: "DSA", Hash: "SHA-1"}, "dsa-with-sha1", "1.2.840.10040.4.3")
	alias(Spec{Family: "HMAC", Primitive: mac, Hash: "SHA-256"}, "HmacSha256", "HmacSha256Signature", "HMACSHA256", "hmac-sha256", "hmac-sha2-256")
	alias(Spec{Family: "HMAC", Primitive: mac, Hash: "SHA-384"}, "HmacSha384", "HmacSha384Signature", "HMACSHA384", "hmac-sha384")
	alias(Spec{Family: "HMAC", Primitive: mac, Hash: "SHA-512"}, "HmacSha512", "HmacSha512Signature", "HMACSHA512", "hmac-sha512", "hmac-sha2-512")
	alias(Spec{Family: "HMAC", Primitive: mac, Hash: "SHA-1"}, "HMACSHA1", "hmac-sha1")
	alias(Spec{Family: "HMAC", Primitive: mac, Hash: "MD5"}, "HMACMD5", "hmac-md5")
	alias(Spec{Family: "HMAC", Primitive: mac}, "HMAC")

	// NIST PQC (FIPS 203/204/205/206 draft) and their OIDs.
	alias(Spec{Family: "ML-KEM", ParamSet: "512"}, "ML-KEM-512", "MLKEM512", "Kyber512", "2.16.840.1.101.3.4.4.1")
	alias(Spec{Family: "ML-KEM", ParamSet: "768"}, "ML-KEM-768", "MLKEM768", "Kyber768", "2.16.840.1.101.3.4.4.2")
	alias(Spec{Family: "ML-KEM", ParamSet: "1024"}, "ML-KEM-1024", "MLKEM1024", "Kyber1024", "2.16.840.1.101.3.4.4.3")
	alias(Spec{Family: "ML-KEM"}, "ML-KEM", "Kyber")
	alias(Spec{Family: "ML-DSA", ParamSet: "44"}, "ML-DSA-44", "MLDSA44", "Dilithium2", "2.16.840.1.101.3.4.3.17")
	alias(Spec{Family: "ML-DSA", ParamSet: "65"}, "ML-DSA-65", "MLDSA65", "Dilithium3", "2.16.840.1.101.3.4.3.18")
	alias(Spec{Family: "ML-DSA", ParamSet: "87"}, "ML-DSA-87", "MLDSA87", "Dilithium5", "2.16.840.1.101.3.4.3.19")
	alias(Spec{Family: "ML-DSA"}, "ML-DSA", "Dilithium")
	alias(Spec{Family: "SLH-DSA"}, "SLH-DSA", "SPHINCS+", "SPHINCSPLUS")
	for i, ps := range []string{"SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
		"SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"} {
		oid := "2.16.840.1.101.3.4.3." + itoa(20+i)
		alias(Spec{Family: "SLH-DSA", ParamSet: ps}, "SLH-DSA-"+ps, oid)
	}
	alias(Spec{Family: "FN-DSA", ParamSet: "512"}, "FN-DSA-512", "Falcon-512", "Falcon512")
	alias(Spec{Family: "FN-DSA", ParamSet: "1024"}, "FN-DSA-1024", "Falcon-1024", "Falcon1024")
	alias(Spec{Family: "FN-DSA"}, "FN-DSA", "Falcon")
	alias(Spec{Family: "LMS"}, "LMS", "HSS", "HSS/LMS", "1.2.840.113549.1.9.16.3.17")
	alias(Spec{Family: "XMSS"}, "XMSS", "XMSSMT", "XMSS^MT")
	alias(Spec{Family: "HQC"}, "HQC", "HQC-128", "HQC-192", "HQC-256")
	alias(Spec{Family: "FrodoKEM"}, "FrodoKEM", "FrodoKEM-640", "FrodoKEM-976", "FrodoKEM-1344")
	alias(Spec{Family: "Classic-McEliece"}, "Classic-McEliece", "McEliece")

	// TLS / SSH hybrid groups.
	alias(Spec{Family: "X25519MLKEM768"}, "X25519MLKEM768", "x25519_mlkem768")
	alias(Spec{Family: "SecP256r1MLKEM768"}, "SecP256r1MLKEM768", "secp256r1_mlkem768", "p256_mlkem768")
	alias(Spec{Family: "SecP384r1MLKEM1024"}, "SecP384r1MLKEM1024", "secp384r1_mlkem1024", "p384_mlkem1024")
	alias(Spec{Family: "X25519Kyber768Draft00"}, "X25519Kyber768Draft00", "x25519_kyber768")
	alias(Spec{Family: "mlkem768x25519-sha256"}, "mlkem768x25519-sha256")
	alias(Spec{Family: "sntrup761x25519-sha512"}, "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")

	// TLS finite-field groups (RFC 7919).
	for _, n := range []int{2048, 3072, 4096, 6144, 8192} {
		alias(Spec{Family: "DH", KeySize: n, Primitive: ka}, "ffdhe"+itoa(n))
	}

	// SSH key exchange (RFC 4253, 8268, 8731, 9142) and host keys.
	alias(Spec{Family: "ECDH", Curve: "Curve25519", Primitive: ka}, "curve25519-sha256", "curve25519-sha256@libssh.org")
	alias(Spec{Family: "ECDH", Curve: "Curve448", Primitive: ka}, "curve448-sha512")
	alias(Spec{Family: "ECDH", Curve: "P-256", Primitive: ka}, "ecdh-sha2-nistp256")
	alias(Spec{Family: "ECDH", Curve: "P-384", Primitive: ka}, "ecdh-sha2-nistp384")
	alias(Spec{Family: "ECDH", Curve: "P-521", Primitive: ka}, "ecdh-sha2-nistp521")
	alias(Spec{Family: "DH", KeySize: 1024, Primitive: ka}, "diffie-hellman-group1-sha1")
	alias(Spec{Family: "DH", KeySize: 2048, Primitive: ka}, "diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256")
	alias(Spec{Family: "DH", KeySize: 4096, Primitive: ka}, "diffie-hellman-group16-sha512")
	alias(Spec{Family: "DH", KeySize: 6144, Primitive: ka}, "diffie-hellman-group17-sha512")
	alias(Spec{Family: "DH", KeySize: 8192, Primitive: ka}, "diffie-hellman-group18-sha512")
	alias(Spec{Family: "DH", Primitive: ka}, "diffie-hellman-group-exchange-sha1", "diffie-hellman-group-exchange-sha256")
	alias(Spec{Family: "RSA", Primitive: sig, Hash: "SHA-1"}, "ssh-rsa", "ssh-rsa-cert-v01@openssh.com")
	alias(Spec{Family: "RSA", Primitive: sig, Hash: "SHA-256"}, "rsa-sha2-256", "rsa-sha2-256-cert-v01@openssh.com")
	alias(Spec{Family: "RSA", Primitive: sig, Hash: "SHA-512"}, "rsa-sha2-512", "rsa-sha2-512-cert-v01@openssh.com")
	alias(Spec{Family: "DSA", Primitive: sig}, "ssh-dss", "ssh-dss-cert-v01@openssh.com")
	alias(Spec{Family: "EdDSA", Curve: "Ed25519"}, "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com", "sk-ssh-ed25519@openssh.com")
	alias(Spec{Family: "EdDSA", Curve: "Ed448"}, "ssh-ed448")
	alias(Spec{Family: "ECDSA", Curve: "P-256"}, "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256-cert-v01@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
	alias(Spec{Family: "ECDSA", Curve: "P-384"}, "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384-cert-v01@openssh.com")
	alias(Spec{Family: "ECDSA", Curve: "P-521"}, "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521-cert-v01@openssh.com")
	alias(Spec{Family: "ML-DSA", ParamSet: "44"}, "ssh-mldsa44")
	alias(Spec{Family: "ML-DSA", ParamSet: "65"}, "ssh-mldsa65")
	alias(Spec{Family: "ML-DSA", ParamSet: "87"}, "ssh-mldsa87")

	// Symmetric.
	alias(Spec{Family: "AES"}, "AES", "Rijndael", "AesManaged", "AesCryptoServiceProvider", "AesCng")
	alias(Spec{Family: "AES", KeySize: 128}, "AES-128", "AES128")
	alias(Spec{Family: "AES", KeySize: 192}, "AES-192", "AES192")
	alias(Spec{Family: "AES", KeySize: 256}, "AES-256", "AES256")
	for _, m := range []string{"GCM", "CBC", "CTR", "ECB", "CFB", "OFB", "CCM"} {
		for _, k := range []string{"128", "192", "256"} {
			alias(Spec{Family: "AES", KeySize: atoi(k), Mode: m}, "aes-"+k+"-"+m)
		}
	}
	for _, m := range []string{"GCM", "CBC", "CTR", "ECB", "CFB", "OFB", "CCM", "KW"} {
		alias(Spec{Family: "AES", Mode: m}, "AES-"+m, "AES/"+m)
	}
	alias(Spec{Family: "AES", KeySize: 128, Mode: "GCM"}, "A128GCM", "aes128-gcm@openssh.com")
	alias(Spec{Family: "AES", KeySize: 192, Mode: "GCM"}, "A192GCM")
	alias(Spec{Family: "AES", KeySize: 256, Mode: "GCM"}, "A256GCM", "aes256-gcm@openssh.com")
	alias(Spec{Family: "AES", KeySize: 128, Mode: "CBC"}, "A128CBC-HS256")
	alias(Spec{Family: "AES", KeySize: 192, Mode: "CBC"}, "A192CBC-HS384")
	alias(Spec{Family: "AES", KeySize: 256, Mode: "CBC"}, "A256CBC-HS512")
	alias(Spec{Family: "ChaCha20"}, "ChaCha20", "ChaCha")
	alias(Spec{Family: "ChaCha20-Poly1305"}, "ChaCha20-Poly1305", "chacha20-poly1305@openssh.com", "XChaCha20-Poly1305")
	alias(Spec{Family: "3DES"}, "3DES", "TripleDES", "DES-EDE3", "DESede", "TDEA", "TripleDESCryptoServiceProvider", "DES3")
	alias(Spec{Family: "3DES", Mode: "CBC"}, "des-ede3-cbc", "3des-cbc")
	alias(Spec{Family: "DES"}, "DES", "des-cbc", "DESCryptoServiceProvider")
	alias(Spec{Family: "RC4"}, "RC4", "ARC4", "ARCFOUR", "arcfour128", "arcfour256")
	alias(Spec{Family: "RC2"}, "RC2", "ARC2", "RC2CryptoServiceProvider")
	alias(Spec{Family: "Blowfish"}, "Blowfish", "bf-cbc", "blowfish-cbc")
	alias(Spec{Family: "Camellia"}, "Camellia")

	// Hashes.
	alias(Spec{Family: "MD4"}, "MD4")
	alias(Spec{Family: "MD5"}, "MD5", "MD5CryptoServiceProvider")
	alias(Spec{Family: "SHA-1"}, "SHA-1", "SHA1", "SHA", "SHA1Managed", "SHA1CryptoServiceProvider", "1.3.14.3.2.26")
	alias(Spec{Family: "RIPEMD-160"}, "RIPEMD160", "RIPEMD-160", "RMD160")
	alias(Spec{Family: "SHA-224"}, "SHA-224", "SHA224")
	alias(Spec{Family: "SHA-256"}, "SHA-256", "SHA256", "SHA2-256", "SHA256Managed", "2.16.840.1.101.3.4.2.1")
	alias(Spec{Family: "SHA-384"}, "SHA-384", "SHA384", "SHA2-384", "SHA384Managed", "2.16.840.1.101.3.4.2.2")
	alias(Spec{Family: "SHA-512"}, "SHA-512", "SHA512", "SHA2-512", "SHA512Managed", "2.16.840.1.101.3.4.2.3")
	alias(Spec{Family: "SHA-512/256"}, "SHA-512/256", "SHA512_256")
	alias(Spec{Family: "SHA3-224"}, "SHA3-224", "SHA3_224")
	alias(Spec{Family: "SHA3-256"}, "SHA3-256", "SHA3_256")
	alias(Spec{Family: "SHA3-384"}, "SHA3-384", "SHA3_384")
	alias(Spec{Family: "SHA3-512"}, "SHA3-512", "SHA3_512")
	alias(Spec{Family: "SHAKE128"}, "SHAKE128", "SHAKE-128")
	alias(Spec{Family: "SHAKE256"}, "SHAKE256", "SHAKE-256")
	alias(Spec{Family: "BLAKE2b"}, "BLAKE2b", "BLAKE2b512")
	alias(Spec{Family: "BLAKE2s"}, "BLAKE2s", "BLAKE2s256")

	// KDFs and MACs.
	alias(Spec{Family: "PBKDF2"}, "PBKDF2", "PBKDF2HMAC", "Rfc2898DeriveBytes")
	alias(Spec{Family: "HKDF"}, "HKDF")
	alias(Spec{Family: "scrypt"}, "scrypt")
	alias(Spec{Family: "Argon2"}, "Argon2", "Argon2id", "Argon2i", "Argon2d")
	alias(Spec{Family: "bcrypt"}, "bcrypt")
	alias(Spec{Family: "CMAC"}, "CMAC", "AES-CMAC")
	alias(Spec{Family: "Poly1305"}, "Poly1305")
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	p := len(b)
	for i > 0 {
		p--
		b[p] = byte('0' + i%10)
		i /= 10
	}
	return string(b[p:])
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		n = n*10 + int(r-'0')
	}
	return n
}
