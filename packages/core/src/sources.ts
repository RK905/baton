import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { sha256Hex, type Packet } from "@geeksdobyte/baton-spec";

export interface FileRef {
  path: string;
  startLine?: number;
  endLine?: number;
}

/** Parses "src/a.ts", "src/a.ts:88", "src/a.ts:88-92", "src/a.ts#L88-L92". */
export function parseFileRef(value: string): FileRef {
  const m = value.match(/^(.*?)(?::(\d+)(?:-(\d+))?|#L(\d+)(?:-L?(\d+))?)?$/);
  if (!m) return { path: value };
  const start = m[2] ?? m[4];
  const end = m[3] ?? m[5];
  return {
    path: m[1]!,
    startLine: start ? Number(start) : undefined,
    endLine: end ? Number(end) : start ? Number(start) : undefined,
  };
}

/**
 * Resolve a referenced path inside one of the allowed roots. Paths that escape every root
 * (absolute paths elsewhere, "../" traversal, symlinks pointing out) are refused, so a hostile
 * packet cannot make a receiver probe arbitrary files on disk.
 */
export function resolveInRoots(p: string, roots: string[]): string | null {
  for (const root of roots) {
    let realRoot: string;
    try {
      realRoot = realpathSync(root);
    } catch {
      continue;
    }
    const candidates = isAbsolute(p) ? [p] : [resolve(realRoot, p), ...stripRepoPrefix(p).map((q) => resolve(realRoot, q))];
    for (const c of candidates) {
      if (!existsSync(c)) continue;
      let real: string;
      try {
        real = realpathSync(c);
      } catch {
        continue;
      }
      const rel = relative(realRoot, real);
      if (rel === "" || (!rel.startsWith("..") && !isAbsolute(rel) && !rel.startsWith(`..${sep}`))) {
        if (statSync(real).isFile()) return real;
      }
    }
  }
  return null;
}

/** "orders-service/src/a.ts" may be cited from a workspace root or from inside the repo itself. */
function stripRepoPrefix(p: string): string[] {
  const parts = p.split("/");
  return parts.length > 1 ? [parts.slice(1).join("/")] : [];
}

function region(content: string, ref: FileRef): string {
  if (!ref.startLine) return content;
  const lines = content.split(/\r?\n/);
  return lines.slice(ref.startLine - 1, ref.endLine ?? ref.startLine).join("\n");
}

export function captureSource(value: string, roots: string[]): { hash?: string; excerpt?: string } {
  const ref = parseFileRef(value);
  const file = resolveInRoots(ref.path, roots);
  if (!file) return {};
  const text = readFileSync(file, "utf8");
  const r = region(text, ref);
  return { hash: `sha256:${sha256Hex(r)}`, excerpt: ref.startLine ? r.slice(0, 500) : undefined };
}

export type SourceStatus = "ok" | "changed" | "moved" | "missing" | "unchecked" | "outside_roots";

export interface SourceCheck {
  fact_id: string;
  status: SourceStatus;
  detail?: string;
}

/**
 * Re-check every file-backed fact against the receiver's working tree.
 * ok       — file exists and the captured region is unchanged (or nothing was captured to compare)
 * moved    — the captured excerpt still exists in the file, but at different lines
 * changed  — file exists but the cited region differs from what the author saw
 * missing  — file not found under any root
 * unchecked — non-file source (command, url, human…); the receiver must judge it
 */
export function verifySources(packet: Packet, roots: string[]): SourceCheck[] {
  return packet.facts.map((f) => {
    if (f.source.type !== "file") return { fact_id: f.id, status: "unchecked" as const, detail: `${f.source.type} source` };
    const ref = parseFileRef(f.source.value);
    if (isAbsolute(ref.path) && !resolveInRoots(ref.path, roots) && existsSync(ref.path)) {
      return { fact_id: f.id, status: "outside_roots" as const, detail: "absolute path outside the verification roots was not read" };
    }
    const file = resolveInRoots(ref.path, roots);
    if (!file) return { fact_id: f.id, status: "missing" as const, detail: `${ref.path} not found` };
    if (!f.source.hash) return { fact_id: f.id, status: "ok" as const, detail: "file exists (no fingerprint captured)" };
    const text = readFileSync(file, "utf8");
    const now = `sha256:${sha256Hex(region(text, ref))}`;
    if (now === f.source.hash) return { fact_id: f.id, status: "ok" as const };
    if (f.source.excerpt && text.includes(f.source.excerpt)) {
      const line = text.slice(0, text.indexOf(f.source.excerpt)).split(/\r?\n/).length;
      return { fact_id: f.id, status: "moved" as const, detail: `excerpt now starts at line ${line}` };
    }
    return { fact_id: f.id, status: "changed" as const, detail: "cited region differs from capture" };
  });
}

/** Mark facts whose sources changed or disappeared as stale. Returns a new packet (content changes ⇒ hash cleared). */
export function applyStaleness(packet: Packet, checks: SourceCheck[]): Packet {
  const stale = new Set(checks.filter((c) => c.status === "changed" || c.status === "missing").map((c) => c.fact_id));
  if (!stale.size) return packet;
  return { ...packet, facts: packet.facts.map((f) => (stale.has(f.id) ? { ...f, confidence: "stale" as const } : f)) };
}
