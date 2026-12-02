import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";
import type { Context, MiddlewareHandler } from "hono";
import type { Config } from "./config.js";
import type { Db } from "./db.js";
import { newId, sha256 } from "./secrets.js";
import { parsePolicy } from "./policy.js";
import { audit } from "./audit.js";

export type Role = "owner" | "admin" | "member" | "viewer" | "auditor";
export type Scope = "packets:read" | "packets:write" | "admin" | "audit:read" | "scim";
export const ALL_SCOPES: Scope[] = ["packets:read", "packets:write", "admin", "audit:read", "scim"];

/** What each role may ever do. API keys can only narrow this, never widen it. */
export const ROLE_SCOPES: Record<Role, Scope[]> = {
  owner: ALL_SCOPES,
  admin: ALL_SCOPES,
  member: ["packets:read", "packets:write"],
  viewer: ["packets:read"],
  auditor: ["audit:read"],
};

export interface Principal {
  org: { id: string; slug: string; name: string };
  user: { id: string; email: string; name: string | null; role: Role };
  scopes: Set<Scope>;
  via: "api_key" | "oidc";
  apiKeyId?: string;
  teams: string[];
}

export interface AppEnv {
  Variables: { principal?: Principal; requestId: string; ip: string | null };
}

export class HttpError extends Error {
  constructor(public status: number, public code: string, message: string, public details?: unknown) {
    super(message);
  }
}

export const isAdmin = (p: Principal) => p.user.role === "owner" || p.user.role === "admin";

export function require_(p: Principal | undefined, scope: Scope): Principal {
  if (!p) throw new HttpError(401, "unauthenticated", "Authentication required");
  if (!p.scopes.has(scope)) throw new HttpError(403, "forbidden", `Missing scope ${scope}`);
  return p;
}

async function teamsOf(db: Db, userId: string): Promise<string[]> {
  return (await db.query<{ slug: string }>(`SELECT t.slug FROM team_members m JOIN teams t ON t.id = m.team_id WHERE m.user_id = $1`, [userId])).map((r) => r.slug);
}

export function authMiddleware(db: Db, cfg: Config): MiddlewareHandler<AppEnv> {
  // Resolve jwks_uri via OIDC discovery on first use (Okta, Entra ID, Google, Auth0, Keycloak all differ).
  let jwksP: Promise<ReturnType<typeof createRemoteJWKSet>> | null = null;
  const jwks = () => {
    if (!cfg.BATON_OIDC_ISSUER) return null;
    jwksP ??= (async () => {
      const issuer = cfg.BATON_OIDC_ISSUER!.replace(/\/$/, "");
      if (cfg.BATON_OIDC_JWKS_URL) return createRemoteJWKSet(new URL(cfg.BATON_OIDC_JWKS_URL));
      const res = await fetch(`${issuer}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(5000) });
      if (!res.ok) throw new Error(`OIDC discovery failed: ${res.status}`);
      const doc = (await res.json()) as { jwks_uri?: string };
      if (!doc.jwks_uri) throw new Error("OIDC discovery document has no jwks_uri");
      return createRemoteJWKSet(new URL(doc.jwks_uri));
    })().catch((e) => {
      jwksP = null;
      throw e;
    });
    return jwksP;
  };
  const lastTouch = new Map<string, number>();

  return async (c, next) => {
    const h = c.req.header("authorization");
    if (!h) return next();
    const m = h.match(/^Bearer\s+(.+)$/i);
    if (!m) throw new HttpError(401, "unauthenticated", "Use Authorization: Bearer <token>");
    const tok = m[1]!.trim();

    if (tok.startsWith("bk_")) {
      const [row] = await db.query<{
        key_id: string; scopes: Scope[]; expires_at: Date | null; revoked_at: Date | null;
        user_id: string; email: string; name: string | null; role: Role; active: boolean;
        org_id: string; slug: string; org_name: string;
      }>(
        `SELECT k.id AS key_id, k.scopes, k.expires_at, k.revoked_at, u.id AS user_id, u.email, u.name, u.role, u.active,
                o.id AS org_id, o.slug, o.name AS org_name
         FROM api_keys k JOIN users u ON u.id = k.user_id JOIN orgs o ON o.id = k.org_id WHERE k.hash = $1`,
        [sha256(tok)],
      );
      if (!row || row.revoked_at || !row.active || (row.expires_at && new Date(row.expires_at) < new Date())) {
        throw new HttpError(401, "unauthenticated", "Invalid, expired or revoked API key");
      }
      const allowed = new Set(ROLE_SCOPES[row.role]);
      const now = Date.now();
      if ((lastTouch.get(row.key_id) ?? 0) < now - 60_000) {
        lastTouch.set(row.key_id, now);
        db.query(`UPDATE api_keys SET last_used_at = now() WHERE id = $1`, [row.key_id]).catch(() => {});
      }
      c.set("principal", {
        org: { id: row.org_id, slug: row.slug, name: row.org_name },
        user: { id: row.user_id, email: row.email, name: row.name, role: row.role },
        scopes: new Set(row.scopes.filter((s) => allowed.has(s))),
        via: "api_key",
        apiKeyId: row.key_id,
        teams: await teamsOf(db, row.user_id),
      });
      return next();
    }

    const keySet = jwks();
    if (!keySet || !cfg.BATON_OIDC_ORG) throw new HttpError(401, "unauthenticated", "Unrecognized token (OIDC is not configured)");
    let claims: JWTPayload;
    try {
      ({ payload: claims } = await jwtVerify(tok, await keySet, { issuer: cfg.BATON_OIDC_ISSUER, audience: cfg.BATON_OIDC_AUDIENCE }));
    } catch (e) {
      throw new HttpError(401, "unauthenticated", `Invalid identity token: ${(e as Error).message}`);
    }
    const p = await oidcPrincipal(db, cfg, claims, c);
    c.set("principal", p);
    return next();
  };
}

async function oidcPrincipal(db: Db, cfg: Config, claims: JWTPayload, c: Context<AppEnv>): Promise<Principal> {
  const email = String(claims.email ?? "").toLowerCase();
  const sub = String(claims.sub ?? "");
  if (!sub || !email) throw new HttpError(401, "unauthenticated", "Identity token must carry sub and email");
  if (claims.email_verified === false) throw new HttpError(401, "unauthenticated", "Email is not verified at the identity provider");
  const [org] = await db.query<{ id: string; slug: string; name: string; policy: unknown }>(`SELECT id, slug, name, policy FROM orgs WHERE slug = $1`, [cfg.BATON_OIDC_ORG]);
  if (!org) throw new HttpError(401, "unauthenticated", "OIDC org is not provisioned");
  const policy = parsePolicy(org.policy);
  const groups = new Set(([] as unknown[]).concat(claims[cfg.BATON_OIDC_GROUPS_CLAIM] ?? []).map(String));
  const inAny = (csv: string) => csv.split(",").map((s) => s.trim()).filter(Boolean).some((g) => groups.has(g));
  const mapped: Role | null = inAny(cfg.BATON_OIDC_ADMIN_GROUPS) ? "admin" : inAny(cfg.BATON_OIDC_AUDITOR_GROUPS) ? "auditor" : null;

  let [u] = await db.query<{ id: string; email: string; name: string | null; role: Role; active: boolean; external_id: string | null }>(
    `SELECT id, email, name, role, active, external_id FROM users WHERE org_id = $1 AND (external_id = $2 OR lower(email) = $3) ORDER BY (external_id = $2) DESC LIMIT 1`,
    [org.id, sub, email],
  );
  if (!u) {
    if (!policy.sso.jit_provisioning) throw new HttpError(403, "forbidden", "User is not provisioned (JIT provisioning disabled)");
    const id = newId("usr");
    const role = mapped ?? policy.sso.default_role;
    await db.tx(async (q) => {
      await q.query(`INSERT INTO users (id, org_id, email, name, role, external_id) VALUES ($1,$2,$3,$4,$5,$6)`, [id, org.id, email, (claims.name as string) ?? null, role, sub]);
      await audit(q, { org_id: org.id, actor_type: "system", actor_id: null, action: "user.jit_provisioned", target_type: "user", target_id: id, ip: c.get("ip"), request_id: c.get("requestId"), metadata: { email, role } });
    });
    u = { id, email, name: (claims.name as string) ?? null, role, active: true, external_id: sub };
  } else if (!u.external_id || (mapped && mapped !== u.role && u.role !== "owner")) {
    await db.query(`UPDATE users SET external_id = COALESCE(external_id, $2), role = $3, updated_at = now() WHERE id = $1`, [u.id, sub, mapped && u.role !== "owner" ? mapped : u.role]);
    if (mapped && u.role !== "owner") u.role = mapped;
  }
  if (!u.active) throw new HttpError(403, "forbidden", "User is deactivated");
  return {
    org: { id: org.id, slug: org.slug, name: org.name },
    user: { id: u.id, email: u.email, name: u.name, role: u.role },
    scopes: new Set(ROLE_SCOPES[u.role].filter((s) => s !== "scim")),
    via: "oidc",
    teams: await teamsOf(db, u.id),
  };
}
