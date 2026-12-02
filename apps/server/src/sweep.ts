import type { Deps } from "./deps.js";
import { audit } from "./audit.js";
import { parsePolicy } from "./policy.js";

/**
 * Retention job. Safe to run concurrently on every replica (each statement is idempotent) and
 * from a CronJob via `baton-server sweep`.
 *  - crypto-shreds packet content N days after expiry/revocation (metadata + audit trail remain)
 *  - enforces org retention_days on packet content
 *  - prunes audit events older than audit_retention_days
 */
export async function sweep(deps: Pick<Deps, "db" | "log">): Promise<{ purged: number; audit_pruned: number }> {
  const { db, log } = deps;
  const orgs = await db.query<{ id: string; policy: unknown }>(`SELECT id, policy FROM orgs`);
  let purged = 0;
  let pruned = 0;
  for (const org of orgs) {
    const pol = parsePolicy(org.policy);
    const ids = await db.tx(async (q) => {
      const rows = await q.query<{ id: string }>(
        `UPDATE packets SET body = NULL, enc_kid = NULL, purged_at = now()
         WHERE org_id = $1 AND purged_at IS NULL AND (
           (expires_at IS NOT NULL AND expires_at < now() - make_interval(days => $2::int)) OR
           (revoked_at IS NOT NULL AND revoked_at < now() - make_interval(days => $2::int)) OR
           ($3::int IS NOT NULL AND uploaded_at < now() - make_interval(days => $3::int)))
         RETURNING id`,
        [org.id, pol.purge_after_expiry_days, pol.retention_days],
      );
      if (rows.length) await audit(q, { org_id: org.id, actor_type: "system", actor_id: null, action: "retention.purge", metadata: { packets: rows.map((r) => r.id) } });
      return rows;
    });
    purged += ids.length;
    const del = await db.query<{ n: number }>(
      `WITH d AS (DELETE FROM audit_events WHERE org_id = $1 AND at < now() - make_interval(days => $2::int) RETURNING 1) SELECT count(*)::int AS n FROM d`,
      [org.id, pol.audit_retention_days],
    );
    pruned += del[0]?.n ?? 0;
  }
  if (purged || pruned) log.info({ purged, audit_pruned: pruned }, "retention sweep");
  return { purged, audit_pruned: pruned };
}
