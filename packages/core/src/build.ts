import { packetId, parsePacket, SPEC_VERSION, type Packet } from "@geeksdobyte/baton-spec";
import { captureSource } from "./sources.js";

export interface DraftInput {
  title: string;
  summary: string;
  status?: Packet["manifest"]["status"];
  classification?: Packet["manifest"]["classification"];
  facts?: unknown[];
  decisions?: unknown[];
  open_items?: unknown[] | string;
  pitfalls?: unknown[] | string;
  artifacts?: unknown[];
  recipients?: string[];
  scope?: { repos?: string[]; envs?: string[]; tags?: string[] };
  parent?: string;
  expires_in_days?: number;
  author?: Packet["manifest"]["author"];
  permissions?: { can_reshare?: boolean; can_query?: boolean };
}

/** Accept either structured items or a markdown list ("- do X\n- do Y") for open items / pitfalls. */
function listify(v: unknown[] | string | undefined, prefix: string): unknown[] {
  if (v === undefined) return [];
  if (Array.isArray(v)) {
    return v.map((x, i) => (typeof x === "string" ? { id: `${prefix}${i + 1}`, text: x } : { id: `${prefix}${i + 1}`, ...(x as object) }));
  }
  return v
    .split(/\r?\n/)
    .map((l) => l.replace(/^\s*(?:[-*+]|\d+[.)])\s+(?:\[[ xX]\]\s+)?/, "").trim())
    .filter(Boolean)
    .map((text, i) => ({ id: `${prefix}${i + 1}`, text }));
}

function withIds(v: unknown[] | undefined, prefix: string): unknown[] {
  return (v ?? []).map((x, i) => ({ id: `${prefix}${i + 1}`, ...(x as object) }));
}

/**
 * Build a validated packet from loosely-shaped agent input. Missing ids are generated,
 * file sources are fingerprinted (hash + excerpt) relative to `cwd` so receivers can detect staleness.
 */
export function buildPacket(input: DraftInput, opts: { cwd?: string; now?: Date } = {}): Packet {
  const now = opts.now ?? new Date();
  const facts = withIds(input.facts, "f").map((f) => {
    const fact = f as { source?: { type?: string; value?: string; hash?: string } };
    if (fact.source?.type === "file" && fact.source.value && !fact.source.hash && opts.cwd) {
      return { ...fact, source: { ...fact.source, ...captureSource(fact.source.value, [opts.cwd]) } };
    }
    return fact;
  });
  const expires =
    input.expires_in_days === undefined ? undefined : new Date(now.getTime() + input.expires_in_days * 86_400_000).toISOString();
  return parsePacket({
    manifest: {
      spec: SPEC_VERSION,
      id: packetId(now.getTime()),
      title: input.title,
      created_at: now.toISOString(),
      author: input.author ?? { type: "human+agent" },
      recipients: input.recipients ?? [],
      scope: { repos: input.scope?.repos ?? [], envs: input.scope?.envs ?? [], tags: input.scope?.tags ?? [] },
      status: input.status ?? "in_progress",
      classification: input.classification ?? "internal",
      expires_at: expires,
      permissions: { can_reshare: input.permissions?.can_reshare ?? false, can_query: input.permissions?.can_query ?? true },
      parent: input.parent,
    },
    summary: input.summary,
    facts,
    decisions: withIds(input.decisions, "d"),
    open_items: listify(input.open_items, "o"),
    pitfalls: listify(input.pitfalls, "p"),
    artifacts: input.artifacts ?? [],
  });
}
