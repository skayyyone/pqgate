import ecdsa
from ecdsa import SigningKey, NIST384p
from jose import jws
from nacl.public import PrivateKey, Box
import paramiko
from pqcrypto.kem import ml_kem_768
from pqcrypto.sign.ml_dsa_44 import generate_keypair
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5
from Crypto.Signature import pkcs1_15, pss, eddsa
from cryptography.hazmat.primitives.asymmetric import ec

def more(pem, payload, k, secret):
    a = SigningKey.generate(curve=NIST384p)  # expect: ECDSA-P-384
    b = ecdsa.SigningKey.generate()  # expect: ECDSA-P-192
    t = jws.sign(payload, k, algorithm="ES512")  # expect: ECDSA-P-521
    p = PrivateKey.generate()  # expect: X25519
    key = paramiko.RSAKey.from_private_key_file("id_rsa")  # expect: RSA
    pk, sk = ml_kem_768.generate_keypair()  # expect: ML-KEM-768
    pk2, sk2 = generate_keypair()  # expect: ML-DSA-44
    r = RSA.import_key(pem)  # expect: RSA
    c = PKCS1_v1_5.new(r)  # expect: RSA
    s1 = pkcs1_15.new(r)  # expect: RSA
    s2 = pss.new(r)  # expect: RSA
    s3 = eddsa.new(k, "rfc8032")  # expect: EdDSA
    d = ec.derive_private_key(secret, ec.SECP521R1())  # expect: EC-P-521
    return a, b, t, p, key, pk, sk, pk2, sk2, r, c, s1, s2, s3, d
