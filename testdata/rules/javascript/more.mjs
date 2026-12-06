import * as jose from "jose";
import forge from "node-forge";
import elliptic from "elliptic";
import { secp256k1 } from "@noble/curves/secp256k1";
import { createSign, createDiffieHellman, generateKeySync, publicEncrypt } from "node:crypto";

export async function more(jwk, key, data, msg, priv) {
  const k = await jose.importJWK(jwk, "ES256"); // expect: ECDSA-P-256
  const kp = forge.pki.ed25519.generateKeyPair(); // expect: Ed25519
  const c = forge.cipher.createCipher("AES-CBC", key); // expect: AES-CBC
  const ed = new elliptic.eddsa("ed25519"); // expect: Ed25519
  const sig = secp256k1.sign(msg, priv); // expect: ECDSA-secp256k1
  const s = createSign("RSA-SHA256"); // expect: RSA
  const s2 = createSign("sha256");
  const dh = createDiffieHellman(1024); // expect: DH-1024
  const hk = generateKeySync("hmac", { length: 512 }); // expect: HMAC
  const ak = generateKeySync("aes", { length: 128 }); // expect: AES-128
  const ct = publicEncrypt(key, data); // expect: RSA
  const ik = await crypto.subtle.importKey("spki", data, { name: "ECDH", namedCurve: "P-521" }, false, []); // expect: ECDH-P-521
  const sg = await crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, key, data); // expect: RSA
  const sg2 = await crypto.subtle.sign("Ed25519", key, data); // expect: Ed25519
  return [k, kp, c, ed, sig, s, s2, dh, hk, ak, ct, ik, sg, sg2];
}
