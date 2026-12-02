import { Hono, type Context } from "hono";
import { z } from "zod";
import { parsePacket, PacketValidationError, verifyIntegrity, type Packet } from "@geeksdobyte/baton-spec";
import { scanPacket } from "@geeksdobyte/baton-redact";
import { queryPacket } from "@geeksdobyte/baton-core";
import { HttpError, isAdmin, require_, type AppEnv, type Principal } from "../auth.js";
import { audit } from "../audit.js";
import type { Queryable } from "../db.js";
import { actor, body, iso, type Deps } from "../deps.js";
import { parsePolicy } from "../policy.js";
import { decrypt, encrypt, newId, sha256, token } from "../secrets.js";

export interface PacketRow {
  org_id: string;
  id: string;
  author_id: string;
  author_email: string;
  title: string;
  status: string;
  classification: string;
  agent: string | null;
  recipients: string[];
  repos: string[];
  tags: string[];
  parent_id: string | null;
  content_hash: string;
  signer_key_id: string | null;
  signer_trusted: boolean;
  body: string | null;
  enc_kid: string | null;
  created_at: Date | string;
  expires_at: Date | string | null;
  revoked_at: Date | string | null;
  purged_at: Date | string | null;
}

export const PACKET_COLS = `p.org_id, p.id, p.author_id, u.email AS author_email, p.title, p.status, p.classification, p.agent, p.recipients, p.repos, p.tags,
  p.parent_id, p.content_hash, p.signer_key_id, p.signer_trusted, p.body, p.enc_kid, p.created_at, p.expires_at, p.revoked_at, p.purged_at`;

export function summary(r: PacketRow) {
  return {
    id: r.id,
    title: r.title,
    status: r.status,
    classification: r.classification,
    author: { id: r.author_id, email: r.author_email },
    agent: r.agent,
    recipients: r.recipients,
    repos: r.repos,
    tags: r.tags,
    parent_id: r.parent_id,
    signed_by: r.signer_key_id,
    signer_trusted: r.signer_trusted,
    created_at: iso(r.created_at),
    expires_at: iso(r.expires_at),
    revoked_at: iso(r.revoked_at),
  };
}

/** Identities a principal answers to when matching packet recipients. */
export const identities = (p: Principal) => [p.user.email.toLowerCase(), `user:${p.user.id}`, ...p.teams.map((t) => `team:${t}`)];

/**
 * public/internal → any org member with packets:read.
 * confidential/restricted → author, explicit recipients (email or team), and org admins.
 */
export function canRead(p: Principal, r: PacketRow): boolean {
  if (!p.scopes.has("packets:read") || p.org.id !== r.org_id) return false;
  if (r.classification === "public" || r.classification === "internal") return true;
  if (r.author_id === p.user.id || isAdmin(p)) return true;
  const mine = new Set(identities(p));
  return r.recipients.some((x) => mine.has(x.toLowerCase()));
}

export function assertAvailable(r: PacketRow) {
  if (r.revoked_at) throw new HttpError(410, "revoked", "This packet was revoked by its author or an admin");
  if (r.purged_at || !r.body) throw new HttpError(410, "purged", "This packet's content was deleted by retention policy");
  if (r.expires_at && new Date(r.expires_at as string) < new Date()) throw new HttpError(410, "expired", "This packet has expired");
}

export function openBody(deps: Deps, r: PacketRow): Packet {
  return JSON.parse(decrypt(deps.ring, r.enc_kid!, r.body!, `packet:${r.org_id}:${r.id}`)) as Packet;
}

export async function loadPacket(q: Queryable, orgId: string, id: string): Promise<PacketRow | undefined> {
  const [r] = await q.query<PacketRow>(`SELECT ${PACKET_COLS} FROM packets p JOIN users u ON u.id = p.author_id WHERE p.org_id = $1 AND p.id = $2`, [orgId, id]);
  return r;
}

const Upload = z.object({ packet: z.unknown(), expires_in_days: z.number().int().min(1).max(3650).optional() });
const LinkReq = z.object({
  expires_in_hours: z.number().int().min(1).max(24 * 365).optional(),
  anonymous: z.boolean().default(false),
  max_views: z.number().int().min(1).max(100_000).optional(),
});

export function packetRoutes(deps: Deps) {
  const { db, cfg } = deps;
  const app = new Hono<AppEnv>();
  const url = (id: string) => `${cfg.publicUrl}/p/${id}`;

  app.post("/v1/packets", async (c) => {
    const p = require_(c.get("principal"), "packets:write");
    const req = await body(c, Upload);
    let packet: Packet;
    try {
      packet = parsePacket(req.packet);
    } catch (e) {
      if (e instanceof PacketValidationError) throw new HttpError(422, "invalid_packet", "Packet failed validation", e.issues);
      throw e;
    }
    const [org] = await db.query<{ policy: unknown }>(`SELECT policy FROM orgs WHERE id = $1`, [p.org.id]);
    const policy = parsePolicy(org?.policy);

    const integrity = verifyIntegrity(packet);
    if (!integrity.ok) throw new HttpError(422, "integrity_failed", integrity.reason);
    if (policy.require_signature && !integrity.signed) throw new HttpError(422, "signature_required", "Org policy requires signed packets (run `baton init`)");
    let signerTrusted = false;
    if (integrity.signed) {
      const [k] = await db.query<{ user_id: string }>(`SELECT user_id FROM signing_keys WHERE org_id = $1 AND key_id = $2 AND revoked_at IS NULL`, [p.org.id, integrity.keyId]);
      signerTrusted = k?.user_id === p.user.id;
    }
    if (policy.require_known_signer && !signerTrusted) throw new HttpError(422, "unknown_signer", "Org policy requires a signing key registered to you (`baton keys register`)");
    if (!policy.allowed_classifications.includes(packet.manifest.classification)) {
      throw new HttpError(422, "classification_not_allowed", `Classification "${packet.manifest.classification}" is not allowed by org policy`);
    }

    // Defense in depth: the client already redacted, but the server re-scans with the org's rules.
    const scan = scanPacket(packet, policy.redaction);
    if (scan.blocked) {
      throw new HttpError(422, "redaction_blocked", "Packet contains content blocked by org redaction policy", {
        findings: scan.findings.map(({ rule, severity, path }) => ({ rule, severity, path })),
      });
    }

    const now = Date.now();
    const maxExp = now + policy.max_expiry_days * 86_400_000;
    const asked = packet.manifest.expires_at ? Date.parse(packet.manifest.expires_at) : req.expires_in_days ? now + req.expires_in_days * 86_400_000 : now + policy.default_expiry_days * 86_400_000;
    if (asked <= now) throw new HttpError(422, "expired", "Packet is already expired");
    const expiresAt = new Date(Math.min(asked, maxExp)).toISOString();

    const json = JSON.stringify(packet);
    const enc = encrypt(deps.ring, json, `packet:${p.org.id}:${packet.manifest.id}`);
    const m = packet.manifest;
    try {
      await db.tx(async (q) => {
        await q.query(
          `INSERT INTO packets (org_id, id, author_id, title, status, classification, agent, recipients, repos, tags, parent_id, content_hash,
             signer_key_id, signer_trusted, body, enc_kid, size_bytes, created_at, expires_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
          [p.org.id, m.id, p.user.id, m.title, m.status, m.classification, m.author.agent ?? null, m.recipients.map((r) => r.toLowerCase()), m.scope.repos, m.scope.tags,
            m.parent ?? null, integrity.hash, integrity.signed ? integrity.keyId : null, signerTrusted, enc.data, enc.kid, Buffer.byteLength(json), m.created_at, expiresAt],
        );
        await audit(q, { ...actor(c, p), org_id: p.org.id, action: "packet.create", target_type: "packet", target_id: m.id,
          metadata: { ...actor(c, p).metadata, hash: integrity.hash, signed: integrity.signed, signer_trusted: signerTrusted, classification: m.classification, recipients: m.recipients.length, redaction_findings: m.redaction?.findings ?? null } });
      });
    } catch (e) {
      if (/duplicate key|unique/i.test(String((e as Error).message))) throw new HttpError(409, "conflict", `Packet ${m.id} already exists`);
      throw e;
    }
    const confidential = m.classification === "confidential" || m.classification === "restricted";
    deps.hooks.emit(p.org.id, {
      event: "packet.created", org: p.org.slug, at: new Date().toISOString(),
      packet: { id: m.id, title: confidential ? null : m.title, status: m.status, classification: m.classification, author: p.user.email, url: url(m.id), recipients: confidential ? [] : m.recipients },
    });
    return c.json({ id: m.id, hash: integrity.hash, signed: integrity.signed, signer_trusted: signerTrusted, redaction: { findings: m.redaction?.findings ?? 0, by_rule: m.redaction?.by_rule ?? {} }, expires_at: expiresAt, url: url(m.id) }, 201);
  });

  app.get("/v1/packets", async (c) => {
    const p = require_(c.get("principal"), "packets:read");
    const q = c.req.query();
    const limit = Math.min(Math.max(Number(q.limit ?? 50) || 50, 1), 200);
    const where = [`p.org_id = $1`, `p.purged_at IS NULL`];
    const args: unknown[] = [p.org.id];
    const add = (sql: string, v: unknown) => {
      args.push(v);
      where.push(sql.replaceAll("?", `$${args.length}`));
    };
    if (!isAdmin(p)) {
      args.push(identities(p), p.user.id);
      where.push(`(p.classification IN ('public','internal') OR p.author_id = $${args.length} OR p.recipients && $${args.length - 1}::text[])`);
    }
    if (q.to === "me") add(`p.recipients && ?::text[]`, identities(p));
    if (q.author === "me") add(`p.author_id = ?`, p.user.id);
    if (q.repo) add(`? = ANY(p.repos)`, q.repo);
    if (q.tag) add(`? = ANY(p.tags)`, q.tag);
    if (q.status) add(`p.status = ?`, q.status);
    if (q.q) add(`p.title ILIKE ?`, `%${q.q.replace(/[%_\\]/g, (m) => `\\${m}`)}%`);
    if (q.cursor) {
      const [ts, id] = Buffer.from(q.cursor, "base64url").toString().split("|");
      args.push(ts, id);
      where.push(`(p.uploaded_at, p.id) < ($${args.length - 1}::timestamptz, $${args.length})`);
    }
    args.push(limit + 1);
    const rows = await db.query<PacketRow & { uploaded_at: Date | string }>(
      `SELECT ${PACKET_COLS}, p.uploaded_at FROM packets p JOIN users u ON u.id = p.author_id WHERE ${where.join(" AND ")}
       ORDER BY p.uploaded_at DESC, p.id DESC LIMIT $${args.length}`,
      args,
    );
    const page = rows.slice(0, limit);
    const last = page[page.length - 1];
    return c.json({
      packets: page.map(summary),
      next_cursor: rows.length > limit && last ? Buffer.from(`${iso(last.uploaded_at)}|${last.id}`).toString("base64url") : null,
    });
  });

  async function readable(c: Context<AppEnv>, id: string): Promise<{ p: Principal; row: PacketRow }> {
    const p = require_(c.get("principal"), "packets:read");
    const row = await loadPacket(db, p.org.id, id);
    // Same 404 for "doesn't exist" and "not allowed" so ids can't be probed.
    if (!row || !canRead(p, row)) throw new HttpError(404, "not_found", "Packet not found");
    return { p, row };
  }

  app.get("/v1/packets/:id", async (c) => {
    const { p, row } = await readable(c, c.req.param("id"));
    assertAvailable(row);
    const packet = openBody(deps, row);
    await db.tx((q) => audit(q, { ...actor(c, p), org_id: p.org.id, action: "packet.read", target_type: "packet", target_id: row.id }));
    return c.json({ packet, meta: summary(row) });
  });

  app.get("/v1/packets/:id/lineage", async (c) => {
    const { p, row } = await readable(c, c.req.param("id"));
    const chain = [summary(row)];
    let cur = row.parent_id;
    const seen = new Set([row.id]);
    while (cur && !seen.has(cur) && chain.length < 100) {
      seen.add(cur);
      const parent = await loadPacket(db, p.org.id, cur);
      if (!parent || !canRead(p, parent)) break;
      chain.push(summary(parent));
      cur = parent.parent_id;
    }
    const children = await db.query<PacketRow>(`SELECT ${PACKET_COLS} FROM packets p JOIN users u ON u.id = p.author_id WHERE p.org_id = $1 AND p.parent_id = $2`, [p.org.id, row.id]);
    return c.json({ lineage: chain, children: children.filter((x) => canRead(p, x)).map(summary) });
  });

  app.post("/v1/packets/:id/query", async (c) => {
    const { p, row } = await readable(c, c.req.param("id"));
    assertAvailable(row);
    const { question, limit } = await body(c, z.object({ question: z.string().min(1).max(1000), limit: z.number().int().min(1).max(25).optional() }));
    const packet = openBody(deps, row);
    if (!packet.manifest.permissions.can_query) throw new HttpError(403, "forbidden", "This packet does not permit querying");
    await db.tx((q) => audit(q, { ...actor(c, p), org_id: p.org.id, action: "packet.query", target_type: "packet", target_id: row.id }));
    return c.json({ hits: queryPacket(packet, question, limit) });
  });

  app.post("/v1/packets/:id/revoke", async (c) => {
    const { p, row } = await readable(c, c.req.param("id"));
    if (row.author_id !== p.user.id && !isAdmin(p)) throw new HttpError(403, "forbidden", "Only the author or an admin can revoke");
    if (!p.scopes.has("packets:write")) throw new HttpError(403, "forbidden", "Missing scope packets:write");
    const { reason } = await body(c, z.object({ reason: z.string().max(500).optional() })).catch(() => ({ reason: undefined }));
    await db.tx(async (q) => {
      await q.query(`UPDATE packets SET revoked_at = now(), revoked_reason = $3 WHERE org_id = $1 AND id = $2 AND revoked_at IS NULL`, [p.org.id, row.id, reason ?? null]);
      await q.query(`UPDATE share_links SET revoked_at = now() WHERE org_id = $1 AND packet_id = $2 AND revoked_at IS NULL`, [p.org.id, row.id]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: "packet.revoke", target_type: "packet", target_id: row.id, metadata: { reason: reason ?? null } });
    });
    deps.hooks.emit(p.org.id, { event: "packet.revoked", org: p.org.slug, at: new Date().toISOString(), packet: { id: row.id, title: row.classification === "public" || row.classification === "internal" ? row.title : null, status: row.status, classification: row.classification, author: row.author_email, url: url(row.id), recipients: [] } });
    return c.json({ ok: true });
  });

  /** Hard delete (right-to-erasure / incident cleanup). Admin only; the audit trail keeps the fact that it existed. */
  app.delete("/v1/packets/:id", async (c) => {
    const p = require_(c.get("principal"), "admin");
    const row = await loadPacket(db, p.org.id, c.req.param("id"));
    if (!row) throw new HttpError(404, "not_found", "Packet not found");
    await db.tx(async (q) => {
      await q.query(`DELETE FROM packets WHERE org_id = $1 AND id = $2`, [p.org.id, row.id]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: "packet.delete", target_type: "packet", target_id: row.id, metadata: { hash: row.content_hash } });
    });
    deps.hooks.emit(p.org.id, { event: "packet.deleted", org: p.org.slug, at: new Date().toISOString(), packet: { id: row.id, title: null, status: row.status, classification: row.classification, author: row.author_email, url: url(row.id), recipients: [] } });
    return c.json({ ok: true });
  });

  // ── share links ────────────────────────────────────────────────────
  app.post("/v1/packets/:id/links", async (c) => {
    const { p, row } = await readable(c, c.req.param("id"));
    assertAvailable(row);
    if (!p.scopes.has("packets:write")) throw new HttpError(403, "forbidden", "Missing scope packets:write");
    const req = await body(c, LinkReq).catch(() => LinkReq.parse({}));
    const [org] = await db.query<{ policy: unknown }>(`SELECT policy FROM orgs WHERE id = $1`, [p.org.id]);
    const policy = parsePolicy(org?.policy);
    if (req.anonymous) {
      if (!policy.allow_anonymous_links) throw new HttpError(403, "forbidden", "Org policy does not allow anonymous links");
      if (row.classification !== "public" && row.classification !== "internal") throw new HttpError(403, "forbidden", "Confidential packets cannot have anonymous links");
    }
    const packet = openBody(deps, row);
    if (row.author_id !== p.user.id && !isAdmin(p) && !packet.manifest.permissions.can_reshare) {
      throw new HttpError(403, "forbidden", "The author did not allow resharing this packet");
    }
    const hours = Math.min(req.expires_in_hours ?? 72, policy.max_link_hours);
    let expires = Date.now() + hours * 3_600_000;
    if (row.expires_at) expires = Math.min(expires, new Date(row.expires_at as string).getTime());
    const t = token(32);
    const id = newId("lnk");
    await db.tx(async (q) => {
      await q.query(`INSERT INTO share_links (id, org_id, packet_id, token_hash, created_by, anonymous, expires_at, max_views) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [id, p.org.id, row.id, sha256(t), p.user.id, req.anonymous, new Date(expires).toISOString(), req.max_views ?? null]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: "link.create", target_type: "packet", target_id: row.id, metadata: { link_id: id, anonymous: req.anonymous, expires_at: new Date(expires).toISOString(), max_views: req.max_views ?? null } });
    });
    deps.hooks.emit(p.org.id, { event: "link.created", org: p.org.slug, at: new Date().toISOString(), packet: { id: row.id, title: row.classification === "public" || row.classification === "internal" ? row.title : null, status: row.status, classification: row.classification, author: p.user.email, url: `${cfg.publicUrl}/s/${t}`, recipients: [] } });
    return c.json({ id, url: `${cfg.publicUrl}/s/${t}`, token: t, expires_at: new Date(expires).toISOString(), anonymous: req.anonymous, max_views: req.max_views ?? null }, 201);
  });

  app.delete("/v1/links/:id", async (c) => {
    const p = require_(c.get("principal"), "packets:write");
    const [l] = await db.query<{ created_by: string; packet_id: string }>(`SELECT created_by, packet_id FROM share_links WHERE id = $1 AND org_id = $2`, [c.req.param("id"), p.org.id]);
    if (!l) throw new HttpError(404, "not_found", "Link not found");
    if (l.created_by !== p.user.id && !isAdmin(p)) throw new HttpError(403, "forbidden", "Only the link creator or an admin can revoke it");
    await db.tx(async (q) => {
      await q.query(`UPDATE share_links SET revoked_at = now() WHERE id = $1`, [c.req.param("id")]);
      await audit(q, { ...actor(c, p), org_id: p.org.id, action: "link.revoke", target_type: "packet", target_id: l.packet_id, metadata: { link_id: c.req.param("id") } });
    });
    return c.json({ ok: true });
  });

  return app;
}

/** Resolve a share-link token to a packet, enforcing link + packet + org rules. Counts a view. */
export async function openShareLink(deps: Deps, c: Context<AppEnv>, t: string): Promise<{ packet: Packet; row: PacketRow }> {
  const { db } = deps;
  const notFound = new HttpError(404, "not_found", "This link is invalid, expired or revoked");
  if (!/^[A-Za-z0-9_-]{20,100}$/.test(t)) throw notFound;
  return db.tx(async (q) => {
    const [l] = await q.query<{ id: string; org_id: string; packet_id: string; anonymous: boolean; expires_at: Date | string; max_views: number | null; views: number; revoked_at: unknown }>(
      `SELECT id, org_id, packet_id, anonymous, expires_at, max_views, views, revoked_at FROM share_links WHERE token_hash = $1 FOR UPDATE`, [sha256(t)]);
    if (!l || l.revoked_at || new Date(l.expires_at as string) < new Date() || (l.max_views !== null && l.views >= l.max_views)) throw notFound;
    const row = await loadPacket(q, l.org_id, l.packet_id);
    if (!row) throw notFound;
    const p = c.get("principal");
    if (!l.anonymous) {
      if (!p) throw new HttpError(401, "unauthenticated", "Sign in to open this link (it is restricted to the author's organization)");
      if (!canRead(p, row)) throw notFound;
    } else {
      const [org] = await q.query<{ policy: unknown }>(`SELECT policy FROM orgs WHERE id = $1`, [l.org_id]);
      if (!parsePolicy(org?.policy).allow_anonymous_links) throw notFound; // policy tightened after link creation
    }
    assertAvailable(row);
    await q.query(`UPDATE share_links SET views = views + 1 WHERE id = $1`, [l.id]);
    await audit(q, { ...actor(c, p && p.org.id === l.org_id ? p : undefined), org_id: l.org_id, action: "link.open", target_type: "packet", target_id: row.id, metadata: { link_id: l.id, anonymous: l.anonymous } });
    return { packet: openBody(deps, row), row };
  });
}
