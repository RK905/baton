import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import { canonicalize, sha256Hex } from "./canonical.js";
import type { Packet, Signature } from "./schema.js";

export interface KeyPair {
  keyId: string;
  /** base64 SPKI DER */
  publicKey: string;
  /** PKCS8 PEM — keep this secret */
  privateKeyPem: string;
}

export function keyIdFor(publicKeyB64: string): string {
  return `k_${sha256Hex(Buffer.from(publicKeyB64, "base64")).slice(0, 16)}`;
}

export function generateSigningKey(): KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ type: "spki", format: "der" }).toString("base64");
  return {
    keyId: keyIdFor(pub),
    publicKey: pub,
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

export function publicKeyFromPrivate(privateKeyPem: string): string {
  return createPublicKey(createPrivateKey(privateKeyPem)).export({ type: "spki", format: "der" }).toString("base64");
}

/** The content hash covers everything except the hash and signature fields themselves. */
export function hashPacket(p: Packet): string {
  const { hash: _h, signature: _s, ...manifest } = p.manifest;
  return `sha256:${sha256Hex(canonicalize({ ...p, manifest }))}`;
}

export function signPacket(p: Packet, privateKeyPem: string): Packet {
  const key = createPrivateKey(privateKeyPem);
  const publicKey = publicKeyFromPrivate(privateKeyPem);
  const hash = hashPacket(p);
  const signature: Signature = {
    alg: "ed25519",
    key_id: keyIdFor(publicKey),
    public_key: publicKey,
    value: sign(null, Buffer.from(hash), key).toString("base64"),
  };
  return { ...p, manifest: { ...p.manifest, hash, signature } };
}

export type IntegrityResult =
  | { ok: true; signed: true; keyId: string; publicKey: string; hash: string }
  | { ok: true; signed: false; hash: string }
  | { ok: false; reason: string };

/**
 * Checks that `manifest.hash` matches the content and, if a signature is present, that it is valid.
 * A valid signature proves integrity, not identity: callers decide whether `keyId` is trusted.
 */
export function verifyIntegrity(p: Packet): IntegrityResult {
  const actual = hashPacket(p);
  if (p.manifest.hash && p.manifest.hash !== actual) {
    return { ok: false, reason: `content hash mismatch: manifest says ${p.manifest.hash}, content is ${actual}` };
  }
  const sig = p.manifest.signature;
  if (!sig) return { ok: true, signed: false, hash: actual };
  if (!p.manifest.hash) return { ok: false, reason: "signature present without manifest.hash" };
  if (keyIdFor(sig.public_key) !== sig.key_id) return { ok: false, reason: "signature key_id does not match public_key" };
  let pub: KeyObject;
  try {
    pub = createPublicKey({ key: Buffer.from(sig.public_key, "base64"), format: "der", type: "spki" });
  } catch {
    return { ok: false, reason: "signature public_key is not a valid SPKI key" };
  }
  if (pub.asymmetricKeyType !== "ed25519") return { ok: false, reason: "signature key is not ed25519" };
  const valid = verify(null, Buffer.from(actual), pub, Buffer.from(sig.value, "base64"));
  if (!valid) return { ok: false, reason: "signature does not verify" };
  return { ok: true, signed: true, keyId: sig.key_id, publicKey: sig.public_key, hash: actual };
}
