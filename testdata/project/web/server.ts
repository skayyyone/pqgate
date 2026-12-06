// Fixture for Node crypto and WebCrypto rules.
import crypto, { createHash, generateKeyPairSync } from "node:crypto";
import * as nodeCrypto from "crypto";

const BITS = 4096;
const CURVE = "prime256v1" as const;

export function keys() {
  const a = generateKeyPairSync("rsa", { modulusLength: 2048 }); // note: RSA-2048
  const b = crypto.generateKeyPairSync("rsa", { modulusLength: BITS }); // note: RSA-4096
  const c = crypto.generateKeyPairSync("ec", { namedCurve: CURVE }); // note: EC-P-256
  const d = nodeCrypto.generateKeyPairSync("ed25519"); // note: Ed25519
  const e = crypto.generateKeyPairSync("ml-kem-768"); // note: ML-KEM-768
  const f = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 }); // note: RSA-1024
  const g = crypto.createECDH("secp384r1"); // note: ECDH-P-384
  const h = crypto.getDiffieHellman("modp14"); // note: DH-2048
  return [a, b, c, d, e, f, g, h];
}

export function sym(key: Buffer, iv: Buffer, data: Buffer) {
  const c1 = crypto.createCipheriv("aes-256-gcm", key, iv); // note: AES-256-GCM
  const c2 = crypto.createCipheriv("des-ede3-cbc", key, iv); // note: 3DES-CBC
  const c3 = crypto.createCipheriv("aes-128-ecb", key, null); // note: AES-128-ECB
  const h1 = createHash("sha256").update(data).digest("hex"); // note: SHA-256
  const h2 = createHash("md5").update(data).digest("hex"); // note: MD5
  const m = crypto.createHmac("sha1", key); // note: HMAC
  const s = crypto.sign("sha256", data, key);
  const k = crypto.pbkdf2Sync(key, iv, 100000, 32, "sha512"); // note: PBKDF2
  return [c1, c2, c3, h1, h2, m, s, k];
}

export async function web(data: ArrayBuffer) {
  const k1 = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign"]); // note: ECDSA-P-384
  const k2 = await window.crypto.subtle.generateKey({ name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["encrypt"]); // note: RSA-3072
  const d = await crypto.subtle.digest("SHA-1", data); // note: SHA-1
  const k3 = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]); // note: AES-256-GCM
  return [k1, k2, d, k3];
}

// Negatives
const notCrypto = { createHash: (s: string) => s };
notCrypto.createHash("md5");
const msg = "crypto.createHash('md5')";
