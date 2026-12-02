import { Hono } from "hono";
import { z } from "zod";
import { createPublicKey } from "node:crypto";
import { keyIdFor } from "@geeksdobyte/baton-spec";
import { compileRules } from "@geeksdobyte/baton-redact";
import { ALL_SCOPES, HttpError, isAdmin, require_, ROLE_SCOPES, type AppEnv, type Role, type Scope } from "../auth.js";
import { audit, toIso, verifyChain } from "../audit.js";
import { actor, body, iso, type Deps } from "../deps.js";
import { OrgPolicy, parsePolicy } from "../policy.js";
import { encrypt, newApiKey, newId, token } from "../secrets.js";
import { assertSafeWebhookUrl, WEBHOOK_EVENTS } from "../webhooks.js";

const RoleZ = z.enum(["owner", "admin", "member", "viewer", "auditor"]);
const ScopeZ = z.enum(ALL_SCOPES as [Scope, ...Scope[]]);

export function adminRoutes(deps: Deps) {
  const { db } = deps;
  const app = new Hono<AppEnv>();

  app.get("/v1/me", (c) => {
    const p = c.get("principal");
    if (!p) throw new HttpError(401, "unauthenticated", "Authentication required");
    return c.json({ user: p.user, org: p.org, teams: p.teams, scopes: [...p.scopes], via: p.via });
  });

  // ── members ──────────────────────────────────────────────────────────
  app.get("/v1/members", async (c) => {
    const p = require_(c.get("principal"), "admin");
    const rows = await db.query<{ id: string; email: string; name: string | null; role: Role; active: boolean; created_at: Date }>(
      `SELECT id, email, name, role, active, created_at FROM users WHERE org_id = $1 ORDER BY created_at`, [p.org.id]);
    return c.json({ members: rows.map((r) => ({ ...r, created_at: iso(r.created_at) })) });
  });

  app.post("/v1/members", async (c) => {
    const p = require_(c.get("principal"), "admin");
    const m = await body(c, z.object({ email: z.email(), name: z.string().max(200).optional(), role: RoleZ.default("member") }));
    if (m.role === "owner" && p.user.role !== "owner") throw new HttpError(403, "forbidden", "Only owners can add owners");
    const id = newId("usr");
    try {
      await db.tx(async (q) => {
        await q.query(`INSERT INTO users (id, org_id, email, name, role) VALUES ($1,$2,$3,$4,$5)`, [id, p.org.id, m.email.toLowerCase(), m.name ?? null, m.role]);
        await audit(q, { ...actor(c, p), org_id: p.org.id, action: "member.add", target_type: "user", target_id: id, metadata: { email: m.email.toLowerCase(), role: m.role } });
      });
    } catch (e) {
      if (/unique|duplicate/i.test((e as Error).message)) throw new HttpError(409, "conflict", "A member with that email exists");
      throw e;
    }
    return c.json({ id }, 201);
  });

  app.patch("/v1/members/:id", async (c) => {
    const p = require_(c.get("principal"), "admin");
    const m = await body(c, z.object({ role: RoleZ.optional(), active: z.boolean().optional(), name: z.string().max(200).optional() }));
    const [u] = await db.query<{ role: Role }>(`SELECT role FROM users WHERE id = $1 AND org_id = $2`, [c.req.param("id"), p.org.id]);
    if (!u) throw new HttpError(404, "not_found", "Member not found");
    if ((u.role === "owner" || m.role === "owner") && p.user.role !== "owner") throw new HttpError(403, "forbidden", "Only owners can change owners");
    if (c.req.param("id") === p.user.id && (m.active === false || (m.role && m.role !== p.user.role))) throw new HttpError(400, "bad_request", "You cannot demote or deactivate yourself");
    await db.tx(async (q) => {
      await q.query(`UPDATE users SET role = COALESCE($3, role), active = COALESCE($4, active), name = COALESCE($5, name), updated_at = now() WHERE id = $1 AND org_id = $2`,
        [c.req.param("id"), p.org.id, m.role ?? null, m.active ?? null, m.name ?? null]);
      if (m.active === false) await q.query(`UPDATE api_keys SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, [c.req.param("id")]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: m.active === false ? "member.deactivate" : "member.update", target_type: "user", target_id: c.req.param("id"), metadata: { role: m.role ?? null, active: m.active ?? null } });
    });
    return c.json({ ok: true });
  });

  app.delete("/v1/members/:id", async (c) => {
    const p = require_(c.get("principal"), "admin");
    if (c.req.param("id") === p.user.id) throw new HttpError(400, "bad_request", "You cannot remove yourself");
    const [u] = await db.query<{ role: Role }>(`SELECT role FROM users WHERE id = $1 AND org_id = $2`, [c.req.param("id"), p.org.id]);
    if (!u) throw new HttpError(404, "not_found", "Member not found");
    if (u.role === "owner" && p.user.role !== "owner") throw new HttpError(403, "forbidden", "Only owners can remove owners");
    // Deactivate rather than delete: packets and audit events keep referencing the user.
    await db.tx(async (q) => {
      await q.query(`UPDATE users SET active = false, updated_at = now() WHERE id = $1`, [c.req.param("id")]);
      await q.query(`UPDATE api_keys SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, [c.req.param("id")]);
      await q.query(`UPDATE signing_keys SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, [c.req.param("id")]);
      await q.query(`DELETE FROM team_members WHERE user_id = $1`, [c.req.param("id")]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: "member.remove", target_type: "user", target_id: c.req.param("id") });
    });
    return c.json({ ok: true });
  });

  // ── teams ────────────────────────────────────────────────────────────
  app.get("/v1/teams", async (c) => {
    const p = require_(c.get("principal"), "packets:read");
    const rows = await db.query<{ id: string; slug: string; name: string; members: string[] | null }>(
      `SELECT t.id, t.slug, t.name, array_remove(array_agg(m.user_id), NULL) AS members FROM teams t LEFT JOIN team_members m ON m.team_id = t.id WHERE t.org_id = $1 GROUP BY t.id ORDER BY t.slug`, [p.org.id]);
    return c.json({ teams: rows.map((r) => ({ ...r, members: r.members ?? [] })) });
  });
  app.post("/v1/teams", async (c) => {
    const p = require_(c.get("principal"), "admin");
    const t = await body(c, z.object({ slug: z.string().regex(/^[a-z0-9][a-z0-9-]{0,62}$/), name: z.string().max(200).optional() }));
    const id = newId("team");
    try {
      await db.tx(async (q) => {
        await q.query(`INSERT INTO teams (id, org_id, slug, name) VALUES ($1,$2,$3,$4)`, [id, p.org.id, t.slug, t.name ?? t.slug]);
        await audit(q, { ...actor(c, p), org_id: p.org.id, action: "team.create", target_type: "team", target_id: id, metadata: { slug: t.slug } });
      });
    } catch (e) {
      if (/unique|duplicate/i.test((e as Error).message)) throw new HttpError(409, "conflict", "Team slug already exists");
      throw e;
    }
    return c.json({ id }, 201);
  });
  app.post("/v1/teams/:id/members", async (c) => {
    const p = require_(c.get("principal"), "admin");
    const { user_id } = await body(c, z.object({ user_id: z.string() }));
    const [ok] = await db.query(`SELECT 1 FROM teams t, users u WHERE t.id = $1 AND u.id = $2 AND t.org_id = $3 AND u.org_id = $3`, [c.req.param("id"), user_id, p.org.id]);
    if (!ok) throw new HttpError(404, "not_found", "Team or user not found");
    await db.tx(async (q) => {
      await q.query(`INSERT INTO team_members (team_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, [c.req.param("id"), user_id]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: "team.add_member", target_type: "team", target_id: c.req.param("id"), metadata: { user_id } });
    });
    return c.json({ ok: true });
  });
  app.delete("/v1/teams/:id/members/:userId", async (c) => {
    const p = require_(c.get("principal"), "admin");
    await db.tx(async (q) => {
      await q.query(`DELETE FROM team_members m USING teams t WHERE m.team_id = t.id AND t.org_id = $1 AND m.team_id = $2 AND m.user_id = $3`, [p.org.id, c.req.param("id"), c.req.param("userId")]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: "team.remove_member", target_type: "team", target_id: c.req.param("id"), metadata: { user_id: c.req.param("userId") } });
    });
    return c.json({ ok: true });
  });

  // ── API keys ─────────────────────────────────────────────────────────
  app.get("/v1/api-keys", async (c) => {
    const p = c.get("principal");
    if (!p) throw new HttpError(401, "unauthenticated", "Authentication required");
    const all = isAdmin(p) && p.scopes.has("admin");
    const rows = await db.query<Record<string, unknown>>(
      `SELECT id, name, prefix, scopes, user_id, created_at, last_used_at, expires_at, revoked_at FROM api_keys WHERE org_id = $1 ${all ? "" : "AND user_id = $2"} ORDER BY created_at DESC`,
      all ? [p.org.id] : [p.org.id, p.user.id]);
    return c.json({ keys: rows.map((r) => ({ ...r, created_at: iso(r.created_at), last_used_at: iso(r.last_used_at), expires_at: iso(r.expires_at), revoked_at: iso(r.revoked_at) })) });
  });

  app.post("/v1/api-keys", async (c) => {
    const p = c.get("principal");
    if (!p) throw new HttpError(401, "unauthenticated", "Authentication required");
    const req = await body(c, z.object({ name: z.string().min(1).max(100), scopes: z.array(ScopeZ).min(1).default(["packets:read", "packets:write"]), expires_in_days: z.number().int().min(1).max(3650).optional(), user_id: z.string().optional() }));
    const forOther = req.user_id && req.user_id !== p.user.id;
    if (forOther) require_(p, "admin");
    const [target] = await db.query<{ id: string; role: Role; active: boolean; external_id: string | null }>(`SELECT id, role, active, external_id FROM users WHERE id = $1 AND org_id = $2`, [req.user_id ?? p.user.id, p.org.id]);
    if (!target || !target.active) throw new HttpError(404, "not_found", "User not found or inactive");
    const [org] = await db.query<{ policy: unknown }>(`SELECT policy FROM orgs WHERE id = $1`, [p.org.id]);
    if (parsePolicy(org?.policy).sso.require_sso_for_humans && !forOther && target.external_id && !isAdmin(p)) {
      throw new HttpError(403, "forbidden", "Org policy requires SSO for humans; ask an admin for a service-account key");
    }
    const allowed = new Set(ROLE_SCOPES[target.role]);
    const denied = req.scopes.filter((s) => !allowed.has(s) || (!forOther && !p.scopes.has(s)));
    if (denied.length) throw new HttpError(403, "forbidden", `Scopes not allowed: ${denied.join(", ")}`);
    const k = newApiKey();
    const id = newId("key");
    const expires = req.expires_in_days ? new Date(Date.now() + req.expires_in_days * 86_400_000).toISOString() : null;
    await db.tx(async (q) => {
      await q.query(`INSERT INTO api_keys (id, org_id, user_id, name, prefix, hash, scopes, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [id, p.org.id, target.id, req.name, k.prefix, k.hash, req.scopes, expires]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: "api_key.create", target_type: "api_key", target_id: id, metadata: { for_user: target.id, scopes: req.scopes, expires_at: expires } });
    });
    return c.json({ id, key: k.key, prefix: k.prefix, scopes: req.scopes, expires_at: expires }, 201);
  });

  app.delete("/v1/api-keys/:id", async (c) => {
    const p = c.get("principal");
    if (!p) throw new HttpError(401, "unauthenticated", "Authentication required");
    const [k] = await db.query<{ user_id: string }>(`SELECT user_id FROM api_keys WHERE id = $1 AND org_id = $2`, [c.req.param("id"), p.org.id]);
    if (!k || (k.user_id !== p.user.id && !(isAdmin(p) && p.scopes.has("admin")))) throw new HttpError(404, "not_found", "API key not found");
    await db.tx(async (q) => {
      await q.query(`UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, [c.req.param("id")]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: "api_key.revoke", target_type: "api_key", target_id: c.req.param("id") });
    });
    return c.json({ ok: true });
  });

  // ── signing keys ─────────────────────────────────────────────────────
  app.get("/v1/signing-keys", async (c) => {
    const p = require_(c.get("principal"), "packets:read");
    const rows = await db.query<Record<string, unknown>>(`SELECT id, key_id, user_id, public_key, label, created_at, revoked_at FROM signing_keys WHERE org_id = $1 ORDER BY created_at DESC`, [p.org.id]);
    return c.json({ keys: rows.map((r) => ({ ...r, created_at: iso(r.created_at), revoked_at: iso(r.revoked_at) })) });
  });
  app.post("/v1/signing-keys", async (c) => {
    const p = require_(c.get("principal"), "packets:write");
    const req = await body(c, z.object({ public_key: z.string().max(200), label: z.string().max(100).optional() }));
    try {
      const k = createPublicKey({ key: Buffer.from(req.public_key, "base64"), format: "der", type: "spki" });
      if (k.asymmetricKeyType !== "ed25519") throw new Error();
    } catch {
      throw new HttpError(400, "bad_request", "public_key must be a base64 SPKI ed25519 key");
    }
    const key_id = keyIdFor(req.public_key);
    const id = newId("sk");
    try {
      await db.tx(async (q) => {
        await q.query(`INSERT INTO signing_keys (id, org_id, user_id, key_id, public_key, label) VALUES ($1,$2,$3,$4,$5,$6)`, [id, p.org.id, p.user.id, key_id, req.public_key, req.label ?? null]);
        await audit(q, { ...actor(c, p), org_id: p.org.id, action: "signing_key.register", target_type: "signing_key", target_id: id, metadata: { key_id } });
      });
    } catch (e) {
      if (/unique|duplicate/i.test((e as Error).message)) throw new HttpError(409, "conflict", "Key already registered in this org");
      throw e;
    }
    return c.json({ id, key_id }, 201);
  });
  app.delete("/v1/signing-keys/:id", async (c) => {
    const p = require_(c.get("principal"), "packets:write");
    const [k] = await db.query<{ user_id: string }>(`SELECT user_id FROM signing_keys WHERE id = $1 AND org_id = $2`, [c.req.param("id"), p.org.id]);
    if (!k || (k.user_id !== p.user.id && !isAdmin(p))) throw new HttpError(404, "not_found", "Signing key not found");
    await db.tx(async (q) => {
      await q.query(`UPDATE signing_keys SET revoked_at = now() WHERE id = $1`, [c.req.param("id")]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: "signing_key.revoke", target_type: "signing_key", target_id: c.req.param("id") });
    });
    return c.json({ ok: true });
  });

  // ── policy ───────────────────────────────────────────────────────────
  app.get("/v1/org/policy", async (c) => {
    const p = require_(c.get("principal"), "packets:read");
    const [org] = await db.query<{ policy: unknown }>(`SELECT policy FROM orgs WHERE id = $1`, [p.org.id]);
    return c.json({ policy: parsePolicy(org?.policy) });
  });
  app.put("/v1/org/policy", async (c) => {
    const p = require_(c.get("principal"), "admin");
    const policy = await body(c, OrgPolicy);
    try {
      compileRules(policy.redaction);
      policy.redaction.allowlist.forEach((a) => new RegExp(a));
    } catch (e) {
      throw new HttpError(400, "bad_request", `Invalid redaction pattern: ${(e as Error).message}`);
    }
    if (policy.default_expiry_days > policy.max_expiry_days) throw new HttpError(400, "bad_request", "default_expiry_days exceeds max_expiry_days");
    const [before] = await db.query<{ policy: unknown }>(`SELECT policy FROM orgs WHERE id = $1`, [p.org.id]);
    await db.tx(async (q) => {
      await q.query(`UPDATE orgs SET policy = $2 WHERE id = $1`, [p.org.id, JSON.stringify(policy)]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: "policy.update", target_type: "org", target_id: p.org.id, metadata: { before: parsePolicy(before?.policy), after: policy } });
    });
    return c.json({ policy });
  });

  // ── webhooks ─────────────────────────────────────────────────────────
  app.get("/v1/webhooks", async (c) => {
    const p = require_(c.get("principal"), "admin");
    const rows = await db.query<Record<string, unknown>>(`SELECT id, url, events, format, created_at, disabled_at FROM webhooks WHERE org_id = $1 ORDER BY created_at`, [p.org.id]);
    return c.json({ webhooks: rows.map((r) => ({ ...r, created_at: iso(r.created_at), disabled_at: iso(r.disabled_at) })) });
  });
  app.post("/v1/webhooks", async (c) => {
    const p = require_(c.get("principal"), "admin");
    const w = await body(c, z.object({ url: z.string().url().max(2000), events: z.array(z.enum(WEBHOOK_EVENTS)).min(1), format: z.enum(["json", "slack"]).default("json") }));
    try {
      await assertSafeWebhookUrl(w.url, deps.cfg.BATON_ALLOW_PRIVATE_WEBHOOKS);
    } catch (e) {
      throw new HttpError(400, "bad_request", `Webhook URL rejected: ${(e as Error).message}`);
    }
    const id = newId("wh");
    const secret = `whsec_${token(24)}`;
    const enc = encrypt(deps.ring, secret, `webhook:${id}`);
    await db.tx(async (q) => {
      await q.query(`INSERT INTO webhooks (id, org_id, url, events, format, secret_enc, enc_kid, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [id, p.org.id, w.url, w.events, w.format, enc.data, enc.kid, p.user.id]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: "webhook.create", target_type: "webhook", target_id: id, metadata: { host: new URL(w.url).host, events: w.events } });
    });
    return c.json({ id, secret }, 201);
  });
  app.delete("/v1/webhooks/:id", async (c) => {
    const p = require_(c.get("principal"), "admin");
    await db.tx(async (q) => {
      await q.query(`UPDATE webhooks SET disabled_at = now() WHERE id = $1 AND org_id = $2`, [c.req.param("id"), p.org.id]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: "webhook.delete", target_type: "webhook", target_id: c.req.param("id") });
    });
    return c.json({ ok: true });
  });

  // ── audit ────────────────────────────────────────────────────────────
  app.get("/v1/audit", async (c) => {
    const p = require_(c.get("principal"), "audit:read");
    const q = c.req.query();
    const where = [`org_id = $1`];
    const args: unknown[] = [p.org.id];
    const add = (sql: string, v: unknown) => {
      args.push(v);
      where.push(sql.replace("?", `$${args.length}`));
    };
    if (q.since) add(`at >= ?::timestamptz`, q.since);
    if (q.until) add(`at < ?::timestamptz`, q.until);
    if (q.action) add(`action = ?`, q.action);
    if (q.actor_id) add(`actor_id = ?`, q.actor_id);
    if (q.target_id) add(`target_id = ?`, q.target_id);
    if (q.after_seq) add(`org_seq > ?`, Number(q.after_seq));
    const limit = Math.min(Math.max(Number(q.limit ?? 100) || 100, 1), 1000);
    args.push(limit);
    const rows = await db.query<Record<string, unknown> & { org_seq: number }>(
      `SELECT org_seq, id, at, actor_type, actor_id, action, target_type, target_id, ip, user_agent, request_id, metadata, prev_hash, hash
       FROM audit_events WHERE ${where.join(" AND ")} ORDER BY org_seq LIMIT $${args.length}`, args);
    const events = rows.map(({ org_seq, ...r }) => ({ seq: Number(org_seq), ...r, at: toIso(r.at) }));
    return c.json({ events, next_after_seq: rows.length === limit ? Number(rows[rows.length - 1]!.org_seq) : null });
  });
  app.get("/v1/audit/verify", async (c) => {
    const p = require_(c.get("principal"), "audit:read");
    return c.json(await verifyChain(db, p.org.id));
  });

  return app;
}
