// Fixture for .NET and BouncyCastle rules.
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto.Generators;

namespace Fixture;

public class Crypto
{
    private const int Bits = 4096;

    public void Keys()
    {
        using var a = RSA.Create(2048); // expect: RSA-2048
        using var b = RSA.Create(Bits); // expect: RSA-4096
        using var c = ECDsa.Create(ECCurve.NamedCurves.nistP384); // expect: ECDSA-P-384
        using var d = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256); // expect: ECDH-P-256
        using var e = DSA.Create(1024); // expect: DSA-1024
        using var f = new RSACryptoServiceProvider(1024); // expect: RSA-1024
        using var g = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // expect: ML-KEM-768
        using var h = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87); // expect: ML-DSA-87
    }

    public void Use(RSA rsa, byte[] data, byte[] key)
    {
        var ct = rsa.Encrypt(data, RSAEncryptionPadding.Pkcs1); // expect: RSA
        var ct2 = rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256); // expect: RSA
        var h1 = SHA256.HashData(data); // expect: SHA-256
        var h2 = MD5.HashData(data); // expect: MD5
        using var h3 = SHA1.Create(); // expect: SHA-1
        using var m = new HMACSHA256(key); // expect: HMAC
        using var aes = Aes.Create(); // expect: AES
        aes.Mode = CipherMode.ECB; // expect: AES-ECB
        using var des = TripleDES.Create(); // expect: 3DES
        var dk = Rfc2898DeriveBytes.Pbkdf2(data, key, 600000, HashAlgorithmName.SHA256, 32); // expect: PBKDF2
        var alg = SecurityAlgorithms.RsaSha256; // expect: RSA
        var alg2 = SecurityAlgorithms.EcdsaSha384; // expect: ECDSA
    }

    public void Bouncy()
    {
        var gen = GeneratorUtilities.GetKeyPairGenerator("RSA"); // expect: RSA
        var sig = SignerUtilities.GetSigner("SHA256withECDSA"); // expect: ECDSA
        var cip = CipherUtilities.GetCipher("AES/ECB/PKCS7Padding"); // expect: AES-ECB
    }
}

// Negatives: local type shadowing the BCL name.
public class SHA1Lookalike { public static SHA1Lookalike Create() => new(); }
