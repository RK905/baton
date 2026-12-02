import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { generateSigningKey, parsePacket, publicKeyFromPrivate, keyIdFor, type Packet } from "@geeksdobyte/baton-spec";
import type { RedactionPolicy } from "@geeksdobyte/baton-redact";

export interface BatonConfig {
  /** Baton server base URL for cloud/team sharing. Env: BATON_SERVER */
  server?: string;
  /** API key for the server. Prefer the BATON_API_KEY env var or an OS keychain over this file. */
  api_key?: string;
  /** Default author identity stamped on packets. */
  user?: string;
  /** Default expiry for new packets, in days. */
  default_expiry_days?: number;
}

export function batonHome(): string {
  return resolve(process.env.BATON_HOME ?? join(homedir(), ".baton"));
}

function ensureDir(p: string, mode = 0o700) {
  if (!existsSync(p)) mkdirSync(p, { recursive: true, mode });
  return p;
}

export const dirs = {
  home: () => ensureDir(batonHome()),
  outbox: () => ensureDir(join(batonHome(), "outbox")),
  inbox: () => ensureDir(join(batonHome(), "inbox")),
  keys: () => ensureDir(join(batonHome(), "keys")),
};

export function loadConfig(): BatonConfig {
  const f = join(batonHome(), "config.json");
  const file: BatonConfig = existsSync(f) ? JSON.parse(readFileSync(f, "utf8")) : {};
  return {
    ...file,
    server: process.env.BATON_SERVER ?? file.server,
    api_key: process.env.BATON_API_KEY ?? file.api_key,
    user: process.env.BATON_USER ?? file.user,
  };
}

export function saveConfig(patch: Partial<BatonConfig>): BatonConfig {
  dirs.home();
  const f = join(batonHome(), "config.json");
  const cur: BatonConfig = existsSync(f) ? JSON.parse(readFileSync(f, "utf8")) : {};
  const next = { ...cur, ...patch };
  writeFileSync(f, JSON.stringify(next, null, 2) + "\n", { mode: 0o600 });
  chmodSync(f, 0o600);
  return next;
}

export function loadPolicy(): RedactionPolicy {
  const f = join(batonHome(), "policy.json");
  return existsSync(f) ? (JSON.parse(readFileSync(f, "utf8")) as RedactionPolicy) : {};
}

export function loadOrCreateKey(): { keyId: string; publicKey: string; privateKeyPem: string; created: boolean } {
  const f = join(dirs.keys(), "ed25519.pem");
  if (existsSync(f)) {
    const pem = readFileSync(f, "utf8");
    const publicKey = publicKeyFromPrivate(pem);
    return { keyId: keyIdFor(publicKey), publicKey, privateKeyPem: pem, created: false };
  }
  const kp = generateSigningKey();
  writeFileSync(f, kp.privateKeyPem, { mode: 0o600 });
  writeFileSync(join(dirs.keys(), "ed25519.pub"), kp.publicKey + "\n", { mode: 0o644 });
  return { ...kp, created: true };
}

/** Local trust store: public keys of people you have chosen to trust (`baton keys trust`). */
export function trustedKeys(): Map<string, string> {
  const f = join(dirs.keys(), "trusted.json");
  const m = new Map<string, string>();
  if (existsSync(f)) for (const [k, v] of Object.entries(JSON.parse(readFileSync(f, "utf8")) as Record<string, string>)) m.set(k, v);
  return m;
}

export function trustKey(publicKey: string, label: string): string {
  const f = join(dirs.keys(), "trusted.json");
  const cur: Record<string, string> = existsSync(f) ? JSON.parse(readFileSync(f, "utf8")) : {};
  const id = keyIdFor(publicKey);
  cur[id] = label;
  writeFileSync(f, JSON.stringify(cur, null, 2) + "\n", { mode: 0o600 });
  return id;
}

export function writePacket(p: Packet, box: "outbox" | "inbox" = "outbox"): string {
  const f = join(dirs[box](), `${p.manifest.id}.baton.json`);
  writeFileSync(f, JSON.stringify(p, null, 2) + "\n", { mode: 0o600 });
  return f;
}

export function readPacketFile(path: string): Packet {
  return parsePacket(JSON.parse(readFileSync(path, "utf8")));
}

export interface LocalEntry {
  path: string;
  box: "outbox" | "inbox";
  id: string;
  title: string;
  status: string;
  created_at: string;
  recipients: string[];
  mtime: number;
}

export function listLocal(): LocalEntry[] {
  const out: LocalEntry[] = [];
  for (const box of ["outbox", "inbox"] as const) {
    const d = dirs[box]();
    for (const name of readdirSync(d)) {
      if (!name.endsWith(".baton.json")) continue;
      const path = join(d, name);
      try {
        const p = JSON.parse(readFileSync(path, "utf8")) as Packet;
        out.push({ path, box, id: p.manifest.id, title: p.manifest.title, status: p.manifest.status, created_at: p.manifest.created_at, recipients: p.manifest.recipients ?? [], mtime: statSync(path).mtimeMs });
      } catch {
        /* skip unreadable files */
      }
    }
  }
  return out.sort((a, b) => b.mtime - a.mtime);
}
