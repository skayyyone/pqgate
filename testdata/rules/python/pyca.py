# Fixture for pyca/cryptography rules. Each "expect:" marker lists the
# algorithms pqgate must report on that line; lines without one must be clean.
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, dh, padding, ed25519, x25519, ed448, x448, mlkem, mldsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.fernet import Fernet

KEY_BITS = 3072

def keys():
    a = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # expect: RSA-2048
    b = rsa.generate_private_key(65537, KEY_BITS)  # expect: RSA-3072
    c = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # expect: RSA-1024
    d = ec.generate_private_key(ec.SECP384R1())  # expect: EC-P-384
    e = ec.generate_private_key(curve=ec.SECP256K1())  # expect: EC-secp256k1
    f = dsa.generate_private_key(key_size=2048)  # expect: DSA-2048
    g = dh.generate_parameters(generator=2, key_size=2048)  # expect: DH-2048
    h = ed25519.Ed25519PrivateKey.generate()  # expect: Ed25519
    i = x25519.X25519PrivateKey.generate()  # expect: X25519
    j = ed448.Ed448PrivateKey.generate()  # expect: Ed448
    k = x448.X448PrivateKey.generate()  # expect: X448
    l = mlkem.MLKEM768PrivateKey.generate()  # expect: ML-KEM-768
    m = mlkem.MLKEM1024PrivateKey.generate()  # expect: ML-KEM-1024
    n = mldsa.MLDSA65PrivateKey.generate()  # expect: ML-DSA-65
    return a, b, c, d, e, f, g, h, i, j, k, l, m, n

def use(priv, peer, data):
    sig = priv.sign(data, ec.ECDSA(hashes.SHA256()))  # expect: ECDSA, SHA-256
    shared = priv.exchange(ec.ECDH(), peer)  # expect: ECDH
    ct = peer.encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))  # expect: RSA, SHA-256, SHA-256
    s2 = priv.sign(data, padding.PKCS1v15(), hashes.SHA1())  # expect: RSA, SHA-1
    s3 = priv.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())  # expect: RSA, SHA-256, SHA-256
    return sig, shared, ct, s2, s3

def ciphers(key, iv):
    c1 = Cipher(algorithms.AES(key), modes.GCM(iv))  # expect: AES-GCM
    c2 = Cipher(algorithms.AES(key), modes.ECB())  # expect: AES-ECB
    c3 = Cipher(algorithms.TripleDES(key), modes.CBC(iv))  # expect: 3DES-CBC
    g = AESGCM(key)  # expect: AES-GCM
    cc = ChaCha20Poly1305(key)  # expect: ChaCha20-Poly1305
    fe = Fernet(key)  # expect: AES-128-CBC
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=iv, iterations=600000)  # expect: PBKDF2, SHA-256
    return c1, c2, c3, g, cc, fe, kdf

def hashing(data):
    h = hashes.Hash(hashes.SHA3_256())  # expect: SHA3-256
    h2 = hashes.Hash(hashes.MD5())  # expect: MD5
    return h, h2

# Negatives: look-alikes that are not cryptography.
class Thing:
    def generate_private_key(self, key_size):
        return key_size

def negatives(t):
    t.generate_private_key(key_size=1024)
    generate_private_key = lambda **kw: None
    generate_private_key(key_size=1024)
    return "rsa.generate_private_key(key_size=512)"
