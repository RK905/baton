import { Hono, type Context } from "hono";
import { HttpError, require_, type AppEnv, type Principal, type Role } from "../auth.js";
import { audit } from "../audit.js";
import { actor, iso, type Deps } from "../deps.js";
import { newId } from "../secrets.js";
import { parsePolicy } from "../policy.js";

/**
 * SCIM 2.0 (RFC 7643/7644) Users endpoint for Okta, Entra ID, OneLogin, JumpCloud.
 * Authenticate the IdP with an API key that has the `scim` scope.
 * Deprovisioning (active=false or DELETE) deactivates the user and revokes their keys immediately.
 */
const SCHEMA_USER = "urn:ietf:params:scim:schemas:core:2.0:User";
const SCHEMA_LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const SCHEMA_ERR = "urn:ietf:params:scim:api:messages:2.0:Error";
const SCHEMA_PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

interface UserRow { id: string; email: string; name: string | null; active: boolean; external_id: string | null; role: Role; created_at: Date; updated_at: Date }

export function scimRoutes(deps: Deps) {
  const { db, cfg } = deps;
  const app = new Hono<AppEnv>();

  const toScim = (u: UserRow) => ({
    schemas: [SCHEMA_USER],
    id: u.id,
    externalId: u.external_id ?? undefined,
    userName: u.email,
    name: u.name ? { formatted: u.name } : undefined,
    displayName: u.name ?? undefined,
    emails: [{ value: u.email, primary: true, type: "work" }],
    active: u.active,
    meta: { resourceType: "User", created: iso(u.created_at), lastModified: iso(u.updated_at), location: `${cfg.publicUrl}/scim/v2/Users/${u.id}` },
  });
  const err = (c: Context<AppEnv>, status: 400 | 404 | 409, detail: string) => c.json({ schemas: [SCHEMA_ERR], status: String(status), detail }, status, { "content-type": "application/scim+json" });
  const auth = (c: Context<AppEnv>): Principal => require_(c.get("principal"), "scim");
  const get = (orgId: string, id: string) => db.query<UserRow>(`SELECT id, email, name, active, external_id, role, created_at, updated_at FROM users WHERE org_id = $1 AND id = $2`, [orgId, id]).then((r) => r[0]);

  async function setActive(c: Context<AppEnv>, p: Principal, id: string, active: boolean, extra: { name?: string | null; email?: string | null; external_id?: string | null } = {}) {
    const u = await get(p.org.id, id);
    if (!active && u?.role === "owner") throw new HttpError(400, "bad_request", "Owners cannot be deprovisioned via SCIM");
    await db.tx(async (q) => {
      await q.query(`UPDATE users SET active = $3, name = COALESCE($4, name), email = COALESCE($5, email), external_id = COALESCE($6, external_id), updated_at = now() WHERE org_id = $1 AND id = $2`,
        [p.org.id, id, active, extra.name ?? null, extra.email?.toLowerCase() ?? null, extra.external_id ?? null]);
      if (!active) {
        await q.query(`UPDATE api_keys SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, [id]);
        await q.query(`UPDATE signing_keys SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, [id]);
      }
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: active ? "scim.user.update" : "scim.user.deactivate", target_type: "user", target_id: id });
    });
  }

  app.get("/scim/v2/ServiceProviderConfig", (c) =>
    c.json({ schemas: ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"], patch: { supported: true }, bulk: { supported: false }, filter: { supported: true, maxResults: 200 }, changePassword: { supported: false }, sort: { supported: false }, etag: { supported: false }, authenticationSchemes: [{ type: "oauthbearertoken", name: "Bearer", description: "Baton API key with the scim scope" }] }));

  app.get("/scim/v2/Users", async (c) => {
    const p = auth(c);
    const filter = c.req.query("filter") ?? "";
    const start = Math.max(Number(c.req.query("startIndex") ?? 1) || 1, 1);
    const count = Math.min(Math.max(Number(c.req.query("count") ?? 100) || 100, 0), 200);
    const m = filter.match(/^\s*(userName|externalId|emails\.value)\s+eq\s+"([^"]*)"\s*$/i);
    if (filter && !m) return err(c, 400, "Only 'userName eq', 'externalId eq' and 'emails.value eq' filters are supported");
    const col = m ? (m[1]!.toLowerCase() === "externalid" ? "external_id" : "lower(email)") : null;
    const args: unknown[] = [p.org.id];
    let where = "org_id = $1";
    if (col) {
      args.push(col === "external_id" ? m![2] : m![2]!.toLowerCase());
      where += ` AND ${col} = $2`;
    }
    const [{ n }] = (await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM users WHERE ${where}`, args)) as [{ n: number }];
    const rows = await db.query<UserRow>(`SELECT id, email, name, active, external_id, role, created_at, updated_at FROM users WHERE ${where} ORDER BY created_at OFFSET ${start - 1} LIMIT ${count}`, args);
    return c.json({ schemas: [SCHEMA_LIST], totalResults: n, startIndex: start, itemsPerPage: rows.length, Resources: rows.map(toScim) }, 200, { "content-type": "application/scim+json" });
  });

  app.get("/scim/v2/Users/:id", async (c) => {
    const p = auth(c);
    const u = await get(p.org.id, c.req.param("id"));
    return u ? c.json(toScim(u), 200, { "content-type": "application/scim+json" }) : err(c, 404, "User not found");
  });

  app.post("/scim/v2/Users", async (c) => {
    const p = auth(c);
    const b = (await c.req.json().catch(() => ({}))) as { userName?: string; externalId?: string; active?: boolean; name?: { formatted?: string; givenName?: string; familyName?: string }; displayName?: string; emails?: { value: string; primary?: boolean }[] };
    const email = (b.emails?.find((e) => e.primary)?.value ?? b.emails?.[0]?.value ?? b.userName ?? "").toLowerCase();
    if (!/^[^@\s]+@[^@\s]+$/.test(email)) return err(c, 400, "userName or emails[].value must be an email address");
    const name = b.displayName ?? b.name?.formatted ?? ([b.name?.givenName, b.name?.familyName].filter(Boolean).join(" ") || null);
    const [org] = await db.query<{ policy: unknown }>(`SELECT policy FROM orgs WHERE id = $1`, [p.org.id]);
    const role = parsePolicy(org?.policy).sso.default_role;
    const [existing] = await db.query<{ id: string }>(`SELECT id FROM users WHERE org_id = $1 AND lower(email) = $2`, [p.org.id, email]);
    if (existing) return err(c, 409, "User already exists");
    const id = newId("usr");
    await db.tx(async (q) => {
      await q.query(`INSERT INTO users (id, org_id, email, name, role, active, external_id) VALUES ($1,$2,$3,$4,$5,$6,$7)`, [id, p.org.id, email, name, role, b.active ?? true, b.externalId ?? null]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: "scim.user.create", target_type: "user", target_id: id, metadata: { email, role } });
    });
    return c.json(toScim((await get(p.org.id, id))!), 201, { "content-type": "application/scim+json" });
  });

  app.put("/scim/v2/Users/:id", async (c) => {
    const p = auth(c);
    const u = await get(p.org.id, c.req.param("id"));
    if (!u) return err(c, 404, "User not found");
    const b = (await c.req.json().catch(() => ({}))) as { active?: boolean; userName?: string; externalId?: string; displayName?: string; name?: { formatted?: string } };
    await setActive(c, p, u.id, b.active ?? true, { name: b.displayName ?? b.name?.formatted ?? null, email: b.userName ?? null, external_id: b.externalId ?? null });
    return c.json(toScim((await get(p.org.id, u.id))!), 200, { "content-type": "application/scim+json" });
  });

  app.patch("/scim/v2/Users/:id", async (c) => {
    const p = auth(c);
    const u = await get(p.org.id, c.req.param("id"));
    if (!u) return err(c, 404, "User not found");
    const b = (await c.req.json().catch(() => ({}))) as { schemas?: string[]; Operations?: { op: string; path?: string; value?: unknown }[] };
    if (!b.schemas?.includes(SCHEMA_PATCH)) return err(c, 400, "Expected a PatchOp request");
    let active = u.active;
    let name: string | null = null;
    for (const op of b.Operations ?? []) {
      const kind = op.op.toLowerCase();
      if (kind !== "replace" && kind !== "add") continue;
      const v = op.value;
      if (op.path === "active") active = v === true || v === "true" || v === "True";
      else if (op.path === "displayName" || op.path === "name.formatted") name = String(v);
      else if (!op.path && v && typeof v === "object") {
        const o = v as Record<string, unknown>;
        if ("active" in o) active = o.active === true || o.active === "true" || o.active === "True";
        if (typeof o.displayName === "string") name = o.displayName;
      }
    }
    await setActive(c, p, u.id, active, { name });
    return c.json(toScim((await get(p.org.id, u.id))!), 200, { "content-type": "application/scim+json" });
  });

  app.delete("/scim/v2/Users/:id", async (c) => {
    const p = auth(c);
    const u = await get(p.org.id, c.req.param("id"));
    if (!u) return err(c, 404, "User not found");
    if (u.role === "owner") throw new HttpError(400, "bad_request", "Owners cannot be deprovisioned via SCIM");
    await setActive(c, p, u.id, false);
    return c.body(null, 204);
  });

  return app;
}
