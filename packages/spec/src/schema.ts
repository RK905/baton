import { z } from "zod";

/** Current spec identifier. Readers MUST reject packets whose major version they do not know. */
export const SPEC_VERSION = "baton/1.0" as const;

/** Hard limits keep packets small enough to load into any agent context and cheap to scan. */
export const LIMITS = {
  title: 200,
  summary: 8_000,
  claim: 1_000,
  facts: 500,
  decisions: 200,
  openItems: 200,
  pitfalls: 200,
  artifacts: 50,
  artifactBytes: 256 * 1024,
  packetBytes: 2 * 1024 * 1024,
} as const;

const isoDate = z.iso.datetime({ offset: true });
const id = z.string().min(1).max(64).regex(/^[A-Za-z0-9_.:-]+$/, "ids may only contain A-Z a-z 0-9 _ . : -");

export const SourceType = z.enum(["file", "command", "url", "human", "ticket", "log", "query", "packet"]);

export const Source = z.object({
  type: SourceType,
  /** e.g. "orders-service/src/main.ts:88", "aws sqs get-queue-attributes …", a URL, a ticket key. */
  value: z.string().min(1).max(2_000),
  /** Optional hash of the referenced content when the fact was captured (enables staleness checks). */
  hash: z.string().max(200).optional(),
  /** Optional excerpt of the referenced content when the fact was captured. */
  excerpt: z.string().max(2_000).optional(),
});
export type Source = z.infer<typeof Source>;

export const Confidence = z.enum(["verified", "inferred", "reported", "stale"]);
export type Confidence = z.infer<typeof Confidence>;

export const Fact = z.object({
  id,
  claim: z.string().min(1).max(LIMITS.claim),
  source: Source,
  confidence: Confidence,
  observed_at: isoDate.optional(),
  tags: z.array(z.string().max(64)).max(20).optional(),
});
export type Fact = z.infer<typeof Fact>;

export const Decision = z.object({
  id,
  decision: z.string().min(1).max(2_000),
  rationale: z.string().min(1).max(4_000),
  alternatives: z.array(z.string().max(1_000)).max(20).default([]),
  fact_ids: z.array(id).max(50).default([]),
  decided_by: z.string().max(200).optional(),
});
export type Decision = z.infer<typeof Decision>;

export const OpenItem = z.object({
  id,
  text: z.string().min(1).max(2_000),
  priority: z.enum(["p0", "p1", "p2", "p3"]).optional(),
  owner: z.string().max(200).optional(),
  blocked_by: z.string().max(1_000).optional(),
  /** True when the item changes shared systems and a human must confirm before an agent acts on it. */
  requires_confirmation: z.boolean().default(true),
});
export type OpenItem = z.infer<typeof OpenItem>;

export const Pitfall = z.object({
  id,
  text: z.string().min(1).max(2_000),
  fact_ids: z.array(id).max(50).default([]),
});
export type Pitfall = z.infer<typeof Pitfall>;

export const Artifact = z.object({
  name: z.string().min(1).max(200).regex(/^[A-Za-z0-9_.\- ]+$/, "artifact names must be plain file names"),
  mime: z.string().max(100).default("text/plain"),
  encoding: z.enum(["utf8", "base64"]).default("utf8"),
  content: z.string().max(Math.ceil((LIMITS.artifactBytes * 4) / 3) + 4),
});
export type Artifact = z.infer<typeof Artifact>;

export const Classification = z.enum(["public", "internal", "confidential", "restricted"]);
export type Classification = z.infer<typeof Classification>;

export const Author = z.object({
  type: z.enum(["human", "agent", "human+agent"]),
  user: z.string().max(200).optional(),
  agent: z.string().max(100).optional(),
  model: z.string().max(100).optional(),
});

export const RedactionReport = z.object({
  engine: z.string(),
  findings: z.number().int().nonnegative(),
  by_rule: z.record(z.string(), z.number().int().nonnegative()).default({}),
  reviewed_by_author: z.boolean().default(false),
});

export const Signature = z.object({
  alg: z.literal("ed25519"),
  key_id: z.string(),
  /** base64 SPKI DER public key */
  public_key: z.string(),
  /** base64 signature over the UTF-8 bytes of `manifest.hash` */
  value: z.string(),
});
export type Signature = z.infer<typeof Signature>;

export const Manifest = z.object({
  spec: z.literal(SPEC_VERSION),
  id: z.string().regex(/^hp_[0-9A-HJKMNP-TV-Z]{26}$/, "packet ids look like hp_<ULID>"),
  title: z.string().min(1).max(LIMITS.title),
  created_at: isoDate,
  author: Author,
  recipients: z.array(z.string().max(200)).max(100).default([]),
  scope: z
    .object({
      repos: z.array(z.string().max(200)).max(50).default([]),
      envs: z.array(z.string().max(64)).max(20).default([]),
      tags: z.array(z.string().max(64)).max(50).default([]),
    })
    .default({ repos: [], envs: [], tags: [] }),
  status: z.enum(["in_progress", "blocked", "done"]),
  classification: Classification.default("internal"),
  expires_at: isoDate.optional(),
  permissions: z
    .object({ can_reshare: z.boolean().default(false), can_query: z.boolean().default(true) })
    .default({ can_reshare: false, can_query: true }),
  parent: z.string().optional(),
  redaction: RedactionReport.optional(),
  hash: z.string().regex(/^sha256:[0-9a-f]{64}$/).optional(),
  signature: Signature.optional(),
});
export type Manifest = z.infer<typeof Manifest>;

export const Packet = z.object({
  manifest: Manifest,
  summary: z.string().min(1).max(LIMITS.summary),
  facts: z.array(Fact).max(LIMITS.facts).default([]),
  decisions: z.array(Decision).max(LIMITS.decisions).default([]),
  open_items: z.array(OpenItem).max(LIMITS.openItems).default([]),
  pitfalls: z.array(Pitfall).max(LIMITS.pitfalls).default([]),
  artifacts: z.array(Artifact).max(LIMITS.artifacts).default([]),
});
export type Packet = z.infer<typeof Packet>;
export type PacketInput = z.input<typeof Packet>;

export interface ValidationIssue {
  path: string;
  message: string;
}

/** Structural checks that a schema alone cannot express (unique ids, dangling references, size). */
export function semanticIssues(p: Packet): ValidationIssue[] {
  const issues: ValidationIssue[] = [];
  const seen = new Map<string, string>();
  const check = (kind: string, list: { id: string }[]) =>
    list.forEach((x, i) => {
      const prev = seen.get(x.id);
      if (prev) issues.push({ path: `${kind}[${i}].id`, message: `duplicate id "${x.id}" (also used in ${prev})` });
      else seen.set(x.id, kind);
    });
  check("facts", p.facts);
  check("decisions", p.decisions);
  check("open_items", p.open_items);
  check("pitfalls", p.pitfalls);

  const factIds = new Set(p.facts.map((f) => f.id));
  p.decisions.forEach((d, i) =>
    d.fact_ids.forEach((f) => {
      if (!factIds.has(f)) issues.push({ path: `decisions[${i}].fact_ids`, message: `unknown fact id "${f}"` });
    }),
  );
  p.pitfalls.forEach((d, i) =>
    d.fact_ids.forEach((f) => {
      if (!factIds.has(f)) issues.push({ path: `pitfalls[${i}].fact_ids`, message: `unknown fact id "${f}"` });
    }),
  );
  const names = new Set<string>();
  p.artifacts.forEach((a, i) => {
    if (names.has(a.name)) issues.push({ path: `artifacts[${i}].name`, message: `duplicate artifact "${a.name}"` });
    names.add(a.name);
    const bytes = a.encoding === "base64" ? Buffer.byteLength(a.content, "base64") : Buffer.byteLength(a.content);
    if (bytes > LIMITS.artifactBytes) issues.push({ path: `artifacts[${i}]`, message: `artifact exceeds ${LIMITS.artifactBytes} bytes` });
  });
  if (Buffer.byteLength(JSON.stringify(p)) > LIMITS.packetBytes) {
    issues.push({ path: "", message: `packet exceeds ${LIMITS.packetBytes} bytes` });
  }
  return issues;
}

export class PacketValidationError extends Error {
  constructor(public readonly issues: ValidationIssue[]) {
    super(`Invalid Baton packet:\n${issues.map((i) => `  - ${i.path || "<root>"}: ${i.message}`).join("\n")}`);
    this.name = "PacketValidationError";
  }
}

/** Parse + validate untrusted input. Throws PacketValidationError with every problem found. */
export function parsePacket(input: unknown): Packet {
  const res = Packet.safeParse(input);
  if (!res.success) {
    throw new PacketValidationError(
      res.error.issues.map((i) => ({ path: i.path.map(String).join("."), message: i.message })),
    );
  }
  const issues = semanticIssues(res.data);
  if (issues.length) throw new PacketValidationError(issues);
  return res.data;
}
