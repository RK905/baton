import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { ulid } from "@geeksdobyte/baton-spec";
import { ConfigError } from "./config.js";

export interface KeyRing {
  primary: string;
  keys: Map<string, Buffer>;
}

export function loadKeyRing(spec: string | undefined, production: boolean, warn: (m: string) => void): KeyRing {
  if (!spec) {
    if (production) throw new ConfigError("BATON_ENCRYPTION_KEYS is required in production");
    warn("BATON_ENCRYPTION_KEYS not set — using an insecure, well-known development key. Never do this in production.");
    return { primary: "dev", keys: new Map([["dev", createHash("sha256").update("baton-insecure-dev-key").digest()]]) };
  }
  const keys = new Map<string, Buffer>();
  let primary = "";
  for (const part of spec.split(",").map((s) => s.trim()).filter(Boolean)) {
    const [kid, b64] = part.split(":");
    if (!kid || !b64) throw new ConfigError("every BATON_ENCRYPTION_KEYS entry must look like kid:base64key");
    const key = Buffer.from(b64, "base64");
    if (key.length !== 32) throw new ConfigError(`encryption key "${kid}" must decode to 32 bytes`);
    keys.set(kid, key);
    primary ||= kid;
  }
  return { primary, keys };
}

/** AES-256-GCM envelope. `aad` binds ciphertext to its row (org + id) so blobs cannot be swapped between rows. */
export function encrypt(ring: KeyRing, plaintext: string, aad: string): { kid: string; data: string } {
  const key = ring.keys.get(ring.primary)!;
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(plaintext, "utf8"), c.final()]);
  return { kid: ring.primary, data: Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64") };
}

export function decrypt(ring: KeyRing, kid: string, data: string, aad: string): string {
  const key = ring.keys.get(kid);
  if (!key) throw new Error(`encryption key "${kid}" is not loaded`);
  const buf = Buffer.from(data, "base64");
  const d = createDecipheriv("aes-256-gcm", key, buf.subarray(0, 12));
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([d.update(buf.subarray(28)), d.final()]).toString("utf8");
}

export const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
export const hmac = (key: string, s: string) => createHmac("sha256", key).update(s).digest("hex");
export const token = (bytes = 32) => randomBytes(bytes).toString("base64url");
export const newId = (prefix: string) => `${prefix}_${ulid().toLowerCase()}`;

export function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** API keys look like bk_<8-char prefix>_<secret>. Only sha256(key) is stored. */
export function newApiKey(): { key: string; prefix: string; hash: string } {
  const prefix = randomBytes(6).toString("base64url").slice(0, 8);
  const key = `bk_${prefix}_${token(32)}`;
  return { key, prefix, hash: sha256(key) };
}
