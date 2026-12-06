const jwt = require("jsonwebtoken");
const { SignJWT, generateKeyPair } = require("jose");
const forge = require("node-forge");
const NodeRSA = require("node-rsa");
const EC = require("elliptic").ec;
const { ml_kem768 } = require("@noble/post-quantum/ml-kem");
const nacl = require("tweetnacl");
const CryptoJS = require("crypto-js");

async function run(payload, key, data) {
  const t1 = jwt.sign(payload, key, { algorithm: "RS256" }); // expect: RSA
  const t2 = jwt.sign(payload, key, { algorithm: "ES384" }); // expect: ECDSA-P-384
  const t3 = jwt.sign(payload, key); // expect: HMAC
  const kp = await generateKeyPair("PS256"); // expect: RSA
  const t4 = await new SignJWT(payload).setProtectedHeader({ alg: "EdDSA" }).sign(key); // expect: EdDSA
  const f = forge.pki.rsa.generateKeyPair({ bits: 2048 }); // expect: RSA-2048
  const md = forge.md.md5.create(); // expect: MD5
  const nr = new NodeRSA({ b: 1024 }); // expect: RSA-1024
  const ec = new EC("secp256k1"); // expect: EC-secp256k1
  const pq = ml_kem768.keygen(); // expect: ML-KEM-768
  const box = nacl.box.keyPair(); // expect: X25519
  const enc = CryptoJS.DES.encrypt(data, key); // expect: DES
  const h = CryptoJS.SHA256(data); // expect: SHA-256
  return [t1, t2, t3, kp, t4, f, md, nr, ec, pq, box, enc, h];
}
module.exports = { run };
