import { canonicalize } from "@geeksdobyte/baton-spec";
import type { Queryable } from "./db.js";
import { newId, sha256 } from "./secrets.js";

export interface AuditInput {
  org_id: string;
  actor_type: "user" | "api_key" | "link" | "system";
  actor_id: string | null;
  action: string;
  target_type?: string | null;
  target_id?: string | null;
  ip?: string | null;
  user_agent?: string | null;
  request_id?: string | null;
  metadata?: Record<string, unknown>;
}

interface Row {
  id: string;
  org_id: string;
  org_seq: number;
  at: string;
  actor_type: string;
  actor_id: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  ip: string | null;
  user_agent: string | null;
  request_id: string | null;
  metadata: Record<string, unknown>;
  prev_hash: string;
}

export function eventHash(e: Row): string {
  return `sha256:${sha256(canonicalize({ ...e, org_seq: Number(e.org_seq) }))}`;
}

/**
 * Append an event to the org's tamper-evident chain. MUST run inside the same transaction as the
 * change it records, so an action and its audit row commit or roll back together. The org row lock
 * serializes writers per org across all replicas.
 */
export async function audit(q: Queryable, e: AuditInput): Promise<void> {
  const [org] = await q.query<{ audit_head: string; audit_seq: number }>(`SELECT audit_head, audit_seq FROM orgs WHERE id = $1 FOR UPDATE`, [e.org_id]);
  if (!org) throw new Error(`audit: unknown org ${e.org_id}`);
  const row: Row = {
    id: newId("aud"),
    org_id: e.org_id,
    org_seq: Number(org.audit_seq) + 1,
    at: new Date().toISOString(),
    actor_type: e.actor_type,
    actor_id: e.actor_id,
    action: e.action,
    target_type: e.target_type ?? null,
    target_id: e.target_id ?? null,
    ip: e.ip ?? null,
    user_agent: e.user_agent?.slice(0, 300) ?? null,
    request_id: e.request_id ?? null,
    metadata: e.metadata ?? {},
    prev_hash: org.audit_head,
  };
  const hash = eventHash(row);
  await q.query(
    `INSERT INTO audit_events (id, org_id, org_seq, at, actor_type, actor_id, action, target_type, target_id, ip, user_agent, request_id, metadata, prev_hash, hash)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
    [row.id, row.org_id, row.org_seq, row.at, row.actor_type, row.actor_id, row.action, row.target_type, row.target_id, row.ip, row.user_agent, row.request_id, JSON.stringify(row.metadata), row.prev_hash, hash],
  );
  await q.query(`UPDATE orgs SET audit_head = $2, audit_seq = $3 WHERE id = $1`, [e.org_id, hash, row.org_seq]);
}

export const toIso = (v: unknown) => (v instanceof Date ? v.toISOString() : v == null ? null : String(v));

/** Walk the org's chain in order and recompute every hash. Older events may be pruned by retention. */
export async function verifyChain(q: Queryable, orgId: string): Promise<{ ok: boolean; checked: number; first_bad_seq: number | null }> {
  let prev: string | null = null;
  let checked = 0;
  let after = 0;
  for (;;) {
    const rows = await q.query<Row & { hash: string; at: Date | string }>(
      `SELECT id, org_id, org_seq, at, actor_type, actor_id, action, target_type, target_id, ip, user_agent, request_id, metadata, prev_hash, hash
       FROM audit_events WHERE org_id = $1 AND org_seq > $2 ORDER BY org_seq LIMIT 1000`,
      [orgId, after],
    );
    if (!rows.length) break;
    for (const r of rows) {
      const row: Row = { ...r, org_seq: Number(r.org_seq), at: toIso(r.at)! };
      const { hash: _h, ...rest } = row as Row & { hash?: string };
      if ((prev !== null && r.prev_hash !== prev) || eventHash(rest as Row) !== r.hash) {
        return { ok: false, checked, first_bad_seq: row.org_seq };
      }
      prev = r.hash;
      checked++;
      after = row.org_seq;
    }
  }
  const [org] = await q.query<{ audit_head: string }>(`SELECT audit_head FROM orgs WHERE id = $1`, [orgId]);
  if (prev !== null && org?.audit_head !== prev) return { ok: false, checked, first_bad_seq: after };
  return { ok: true, checked, first_bad_seq: null };
}
