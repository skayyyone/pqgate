// Fixture for Node crypto and WebCrypto rules.
import crypto, { createHash, generateKeyPairSync } from "node:crypto";
import * as nodeCrypto from "crypto";

const BITS = 4096;
const CURVE = "prime256v1" as const;

export function keys() {
  const a = generateKeyPairSync("rsa", { modulusLength: 2048 }); // expect: RSA-2048
  const b = crypto.generateKeyPairSync("rsa", { modulusLength: BITS }); // expect: RSA-4096
  const c = crypto.generateKeyPairSync("ec", { namedCurve: CURVE }); // expect: EC-P-256
  const d = nodeCrypto.generateKeyPairSync("ed25519"); // expect: Ed25519
  const e = crypto.generateKeyPairSync("ml-kem-768"); // expect: ML-KEM-768
  const f = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 }); // expect: RSA-1024
  const g = crypto.createECDH("secp384r1"); // expect: ECDH-P-384
  const h = crypto.getDiffieHellman("modp14"); // expect: DH-2048
  return [a, b, c, d, e, f, g, h];
}

export function sym(key: Buffer, iv: Buffer, data: Buffer) {
  const c1 = crypto.createCipheriv("aes-256-gcm", key, iv); // expect: AES-256-GCM
  const c2 = crypto.createCipheriv("des-ede3-cbc", key, iv); // expect: 3DES-CBC
  const c3 = crypto.createCipheriv("aes-128-ecb", key, null); // expect: AES-128-ECB
  const h1 = createHash("sha256").update(data).digest("hex"); // expect: SHA-256
  const h2 = createHash("md5").update(data).digest("hex"); // expect: MD5
  const m = crypto.createHmac("sha1", key); // expect: HMAC
  const s = crypto.sign("sha256", data, key);
  const k = crypto.pbkdf2Sync(key, iv, 100000, 32, "sha512"); // expect: PBKDF2
  return [c1, c2, c3, h1, h2, m, s, k];
}

export async function web(data: ArrayBuffer) {
  const k1 = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign"]); // expect: ECDSA-P-384
  const k2 = await window.crypto.subtle.generateKey({ name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["encrypt"]); // expect: RSA-3072
  const d = await crypto.subtle.digest("SHA-1", data); // expect: SHA-1
  const k3 = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]); // expect: AES-256-GCM
  return [k1, k2, d, k3];
}

// Negatives
const notCrypto = { createHash: (s: string) => s };
notCrypto.createHash("md5");
const msg = "crypto.createHash('md5')";
