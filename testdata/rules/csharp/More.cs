using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace Fixture.More;

internal static class More
{
    internal static void Run()
    {
        using var a = new MD5CryptoServiceProvider(); // expect: MD5
        using var b = new SHA1Managed(); // expect: SHA-1
        var c = HashAlgorithm.Create("SHA384"); // expect: SHA-384
        using var d = new RijndaelManaged(); // expect: AES
        using var e = new AesGcm(new byte[32], 16); // expect: AES-GCM
        using var f = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s); // expect: SLH-DSA-SHA2-128s
        var g = new RsaKeyPairGenerator(); // expect: RSA
        var h = new RsaKeyGenerationParameters(BigInteger.ValueOf(65537), new SecureRandom(), 1024, 80); // expect: RSA-1024
        var i = new DesEdeEngine(); // expect: 3DES
        var j = new ECDsaSigner(); // expect: ECDSA
        var k = new Sha1Digest(); // expect: SHA-1
        var l = MLKemParameters.ml_kem_1024; // expect: ML-KEM-1024
        var m = new Ed25519KeyPairGenerator(); // expect: Ed25519
    }
}
