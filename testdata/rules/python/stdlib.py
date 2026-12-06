import hashlib
import hmac
import hashlib as hl
from hashlib import sha1, md5
import jwt
import rsa as pyrsa
from Crypto.PublicKey import RSA, ECC, DSA
from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.Hash import SHA256
import paramiko
from nacl.signing import SigningKey
import oqs

def f(data, key, body, secret):
    a = hashlib.sha256(data)  # expect: SHA-256
    b = hashlib.md5(data).hexdigest()  # expect: MD5
    etag = hashlib.md5(body).hexdigest()  # expect: MD5
    c = hashlib.new("sha1", data)  # expect: SHA-1
    d = hl.sha512(data)  # expect: SHA-512
    e = sha1(data)  # expect: SHA-1
    m = hmac.new(key, data, hashlib.sha256)  # expect: HMAC
    dk = hashlib.pbkdf2_hmac("sha256", secret, b"salt", 100000)  # expect: PBKDF2
    nonsec = hashlib.md5(body, usedforsecurity=False)  # expect: MD5
    return a, b, etag, c, d, e, m, dk, nonsec

def tokens(payload, key):
    t1 = jwt.encode(payload, key, algorithm="RS256")  # expect: RSA
    t2 = jwt.encode(payload, key, algorithm="ES256")  # expect: ECDSA-P-256
    t3 = jwt.encode(payload, key, algorithm="HS256")  # expect: HMAC
    t4 = jwt.encode(payload, key)  # expect: HMAC
    return t1, t2, t3, t4

def dome(key, data):
    k = RSA.generate(2048)  # expect: RSA-2048
    e = ECC.generate(curve="P-256")  # expect: EC-P-256
    d = DSA.generate(1024)  # expect: DSA-1024
    c = AES.new(key, AES.MODE_ECB)  # expect: AES-ECB
    c2 = AES.new(key, AES.MODE_GCM)  # expect: AES-GCM
    c3 = DES.new(key, DES.MODE_CBC)  # expect: DES-CBC
    o = PKCS1_OAEP.new(k)  # expect: RSA
    h = SHA256.new(data)  # expect: SHA-256
    return k, e, d, c, c2, c3, o, h

def misc():
    pub, priv = pyrsa.newkeys(512)  # expect: RSA-512
    k = paramiko.RSAKey.generate(2048)  # expect: RSA-2048
    k2 = paramiko.ECDSAKey.generate(bits=384)  # expect: ECDSA-P-384
    s = SigningKey.generate()  # expect: Ed25519
    kem = oqs.KeyEncapsulation("ML-KEM-768")  # expect: ML-KEM-768
    sig = oqs.Signature("ML-DSA-87")  # expect: ML-DSA-87
    return pub, priv, k, k2, s, kem, sig
