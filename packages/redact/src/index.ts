import { ENGINE, BUILTIN_RULES, ENTROPY_RULE, type Rule, type Severity } from "./rules.js";
import type { Packet } from "@geeksdobyte/baton-spec";

export { ENGINE, BUILTIN_RULES, ENTROPY_RULE, shannonEntropy, type Rule, type Severity } from "./rules.js";

export interface Finding {
  rule: string;
  severity: Severity;
  /** JSON path inside the packet, e.g. "facts[2].claim" */
  path: string;
  start: number;
  end: number;
  /** Masked preview, never the secret itself: "AKIA…7XQ (20 chars)" */
  preview: string;
}

export interface CustomRule {
  id: string;
  pattern: string;
  flags?: string;
  severity: Severity;
  description?: string;
}

/** Org- or user-level policy. Lives in ~/.baton/policy.json locally and in the org settings server-side. */
export interface RedactionPolicy {
  /** Lowest severity that blocks sending. Default "high". "none" never blocks. */
  block_severity?: Severity | "none";
  custom_rules?: CustomRule[];
  disabled_rules?: string[];
  /** Regexes; a finding whose matched text matches any of these is ignored. */
  allowlist?: string[];
  entropy?: boolean;
}

const RANK: Record<Severity, number> = { low: 1, medium: 2, high: 3 };

export function compileRules(policy: RedactionPolicy = {}): Rule[] {
  const disabled = new Set(policy.disabled_rules ?? []);
  const rules = BUILTIN_RULES.filter((r) => !disabled.has(r.id));
  if (policy.entropy !== false && !disabled.has(ENTROPY_RULE.id)) rules.push(ENTROPY_RULE);
  for (const c of policy.custom_rules ?? []) {
    const flags = new Set((c.flags ?? "").split(""));
    flags.add("g");
    rules.push({
      id: `custom:${c.id}`,
      description: c.description ?? c.id,
      severity: c.severity,
      re: new RegExp(c.pattern, [...flags].join("")),
    });
  }
  return rules;
}

function mask(s: string): string {
  if (s.length <= 8) return `${"*".repeat(s.length)} (${s.length} chars)`;
  return `${s.slice(0, 4)}…${s.slice(-3)} (${s.length} chars)`;
}

/** Scan one string. Overlapping findings are resolved in favor of the highest severity, then the longest. */
export function scanText(text: string, path = "", policy: RedactionPolicy = {}, rules = compileRules(policy)): Finding[] {
  const allow = (policy.allowlist ?? []).map((a) => new RegExp(a));
  const raw: Finding[] = [];
  for (const rule of rules) {
    rule.re.lastIndex = 0;
    for (const m of text.matchAll(rule.re)) {
      const secret = m[1] ?? m[0];
      if (!secret || secret.includes("[REDACTED")) continue; // already masked: redaction is idempotent
      if (rule.validate && !rule.validate(secret)) continue;
      if (allow.some((a) => a.test(secret))) continue;
      const offset = m[1] !== undefined ? m[0].indexOf(m[1]) : 0;
      const start = (m.index ?? 0) + offset;
      raw.push({ rule: rule.id, severity: rule.severity, path, start, end: start + secret.length, preview: mask(secret) });
    }
  }
  raw.sort((a, b) => RANK[b.severity] - RANK[a.severity] || b.end - b.start - (a.end - a.start) || a.start - b.start);
  const kept: Finding[] = [];
  for (const f of raw) if (!kept.some((k) => f.start < k.end && k.start < f.end)) kept.push(f);
  return kept.sort((a, b) => a.start - b.start);
}

export function redactText(text: string, findings: Finding[]): string {
  let out = text;
  for (const f of [...findings].sort((a, b) => b.start - a.start)) {
    out = `${out.slice(0, f.start)}[REDACTED:${f.rule}]${out.slice(f.end)}`;
  }
  return out;
}

/** Fields that are addressing/integrity metadata, not content (author + recipient identities are intentional). They are never scanned or rewritten. */
const SKIP = new Set(["manifest.author", "manifest.recipients", "manifest.hash", "manifest.signature", "manifest.id", "manifest.created_at", "manifest.expires_at", "manifest.parent", "manifest.spec", "manifest.redaction"]);

type Visit = (path: string, value: string, set: (v: string) => void) => void;

function walk(node: unknown, path: string, visit: Visit, set: (v: unknown) => void): void {
  if (SKIP.has(path)) return;
  if (typeof node === "string") return visit(path, node, set);
  if (Array.isArray(node)) {
    node.forEach((v, i) => walk(v, `${path}[${i}]`, visit, (nv) => (node[i] = nv)));
    return;
  }
  if (node && typeof node === "object") {
    const obj = node as Record<string, unknown>;
    for (const k of Object.keys(obj)) {
      if (path.match(/^artifacts\[\d+\]$/) && k === "content" && obj.encoding === "base64") {
        const decoded = Buffer.from(String(obj.content), "base64").toString("utf8");
        visit(`${path}.content`, decoded, () => {
          obj.content = Buffer.from("[REDACTED:binary-artifact]").toString("base64");
        });
        continue;
      }
      if (/(^|\.)id$/.test(k) && typeof obj[k] === "string") continue; // ids are structural
      walk(obj[k], path ? `${path}.${k}` : k, visit, (nv) => (obj[k] = nv));
    }
  }
}

export interface ScanReport {
  engine: string;
  findings: Finding[];
  by_rule: Record<string, number>;
  blocked: boolean;
  block_severity: Severity | "none";
}

function report(findings: Finding[], policy: RedactionPolicy): ScanReport {
  const block = policy.block_severity ?? "high";
  const by_rule: Record<string, number> = {};
  for (const f of findings) by_rule[f.rule] = (by_rule[f.rule] ?? 0) + 1;
  return {
    engine: ENGINE,
    findings,
    by_rule,
    block_severity: block,
    blocked: block !== "none" && findings.some((f) => RANK[f.severity] >= RANK[block]),
  };
}

export function scanPacket(packet: Packet, policy: RedactionPolicy = {}): ScanReport {
  const rules = compileRules(policy);
  const findings: Finding[] = [];
  walk(structuredClone(packet), "", (path, value) => findings.push(...scanText(value, path, policy, rules)), () => {});
  return report(findings, policy);
}

/**
 * Returns a redacted copy of the packet plus the report of what was removed.
 * The returned packet has `manifest.redaction` filled in and hash/signature cleared
 * (content changed, so it must be re-signed).
 */
export function redactPacket(packet: Packet, policy: RedactionPolicy = {}): { packet: Packet; report: ScanReport } {
  const rules = compileRules(policy);
  const copy = structuredClone(packet);
  const findings: Finding[] = [];
  walk(copy, "", (path, value, set) => {
    const f = scanText(value, path, policy, rules);
    if (!f.length) return;
    findings.push(...f);
    set(redactText(value, f));
  }, () => {});
  const rep = report(findings, policy);
  const { hash: _h, signature: _s, ...manifest } = copy.manifest;
  copy.manifest = {
    ...manifest,
    redaction: {
      engine: ENGINE,
      findings: findings.length + (packet.manifest.redaction?.findings ?? 0),
      by_rule: mergeCounts(packet.manifest.redaction?.by_rule ?? {}, rep.by_rule),
      reviewed_by_author: packet.manifest.redaction?.reviewed_by_author ?? false,
    },
  };
  return { packet: copy, report: { ...rep, blocked: false } };
}

function mergeCounts(a: Record<string, number>, b: Record<string, number>) {
  const out = { ...a };
  for (const [k, v] of Object.entries(b)) out[k] = (out[k] ?? 0) + v;
  return out;
}
