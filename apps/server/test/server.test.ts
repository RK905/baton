import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import pino from "pino";
import { buildPacket } from "@geeksdobyte/baton-core";
import { generateSigningKey, signPacket, type Packet } from "@geeksdobyte/baton-spec";
import { createApp } from "../src/app.js";
import { bootstrapOrg } from "../src/bootstrap.js";
import { loadConfig } from "../src/config.js";
import { connect, migrate, type Db } from "../src/db.js";
import { sweep } from "../src/sweep.js";

let db: Db;
let app: ReturnType<typeof createApp>["app"];
let owner: string; // acme owner key
let other: string; // globex owner key
const alice = generateSigningKey();

type Json = Record<string, any>;
async function call(method: string, path: string, key?: string, body?: unknown): Promise<{ status: number; json: Json; text: string }> {
  const res = await app.request(path, {
    method,
    headers: { ...(key ? { authorization: `Bearer ${key}` } : {}), ...(body !== undefined ? { "content-type": "application/json" } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json: Json = {};
  try {
    json = JSON.parse(text);
  } catch {}
  return { status: res.status, json, text };
}

const mk = (over: Partial<Parameters<typeof buildPacket>[0]> = {}): Packet =>
  buildPacket({
    title: "Orders queue AccessDenied",
    summary: "Stage producer cannot SendMessage; root cause is the queue policy.",
    facts: [{ claim: "Policy principal is the dev account", source: { type: "command", value: "aws sqs get-queue-attributes" }, confidence: "verified" }],
    decisions: [{ decision: "Fix queue policy", rationale: "Role already allows SendMessage", alternatives: ["Widen IAM role"], fact_ids: ["f1"] }],
    open_items: [{ text: "Fix inventory-events queue" }],
    scope: { repos: ["orders-service"], tags: ["sqs"] },
    ...over,
  });

beforeAll(async () => {
  db = await connect("memory://");
  await migrate(db);
  const cfg = loadConfig({ BATON_ENCRYPTION_KEYS: `k1:${randomBytes(32).toString("base64")}`, BATON_PUBLIC_URL: "https://baton.test", BATON_RATE_LIMIT_RPM: "0", BATON_SWEEP_INTERVAL_MIN: "0" });
  ({ app } = createApp({ db, cfg, log: pino({ level: "silent" }) }));
  owner = (await bootstrapOrg(db, { slug: "acme", name: "Acme", email: "owner@acme.test" })).api_key;
  other = (await bootstrapOrg(db, { slug: "globex", name: "Globex", email: "owner@globex.test" })).api_key;
});
afterAll(() => db?.close());

describe("auth", () => {
  it("rejects missing, malformed and unknown credentials", async () => {
    expect((await call("GET", "/v1/me")).status).toBe(401);
    expect((await call("GET", "/v1/me", "bk_nope_nope")).status).toBe(401);
    const me = await call("GET", "/v1/me", owner);
    expect(me.json).toMatchObject({ user: { email: "owner@acme.test", role: "owner" }, org: { slug: "acme" } });
  });
  it("serves health and security headers", async () => {
    const res = await app.request("/healthz");
    expect(res.status).toBe(200);
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("x-request-id")).toBeTruthy();
  });
});

describe("members, roles and API keys", () => {
  let memberKey: string, viewerKey: string, auditorKey: string, bobKey: string, memberId: string;
  beforeAll(async () => {
    memberId = (await call("POST", "/v1/members", owner, { email: "alice@acme.test", role: "member" })).json.id;
    const bob = (await call("POST", "/v1/members", owner, { email: "bob@acme.test", role: "member" })).json.id;
    const viewer = (await call("POST", "/v1/members", owner, { email: "vic@acme.test", role: "viewer" })).json.id;
    const auditor = (await call("POST", "/v1/members", owner, { email: "audrey@acme.test", role: "auditor" })).json.id;
    memberKey = (await call("POST", "/v1/api-keys", owner, { name: "alice", user_id: memberId })).json.key;
    bobKey = (await call("POST", "/v1/api-keys", owner, { name: "bob", user_id: bob })).json.key;
    viewerKey = (await call("POST", "/v1/api-keys", owner, { name: "vic", user_id: viewer, scopes: ["packets:read"] })).json.key;
    auditorKey = (await call("POST", "/v1/api-keys", owner, { name: "audrey", user_id: auditor, scopes: ["audit:read"] })).json.key;
    const team = (await call("POST", "/v1/teams", owner, { slug: "platform" })).json.id;
    await call("POST", `/v1/teams/${team}/members`, owner, { user_id: bob });
    await call("POST", "/v1/signing-keys", memberKey, { public_key: alice.publicKey, label: "alice laptop" });
    Object.assign(globalThis, { keys: { memberKey, viewerKey, auditorKey, bobKey, memberId } });
  });

  it("does not let a role mint scopes it lacks", async () => {
    const r = await call("POST", "/v1/api-keys", memberKey, { name: "x", scopes: ["admin"] });
    expect(r.status).toBe(403);
    expect((await call("GET", "/v1/members", memberKey)).status).toBe(403);
  });

  it("enforces viewer and auditor boundaries", async () => {
    expect((await call("POST", "/v1/packets", viewerKey, { packet: mk() })).status).toBe(403);
    expect((await call("GET", "/v1/packets", auditorKey)).status).toBe(403);
    expect((await call("GET", "/v1/audit", auditorKey)).status).toBe(200);
  });

  it("deactivation revokes keys immediately", async () => {
    const id = (await call("POST", "/v1/members", owner, { email: "temp@acme.test" })).json.id;
    const key = (await call("POST", "/v1/api-keys", owner, { name: "temp", user_id: id })).json.key;
    expect((await call("GET", "/v1/me", key)).status).toBe(200);
    await call("PATCH", `/v1/members/${id}`, owner, { active: false });
    expect((await call("GET", "/v1/me", key)).status).toBe(401);
  });
});

describe("packets", () => {
  const k = () => (globalThis as any).keys as Record<string, string>;

  it("uploads a signed packet, trusts the registered signer, reads it back decrypted", async () => {
    const p = signPacket(mk(), alice.privateKeyPem);
    const up = await call("POST", "/v1/packets", k().memberKey, { packet: p });
    expect(up.status).toBe(201);
    expect(up.json).toMatchObject({ id: p.manifest.id, signed: true, signer_trusted: true, url: `https://baton.test/p/${p.manifest.id}` });
    const got = await call("GET", `/v1/packets/${p.manifest.id}`, k().viewerKey);
    expect(got.status).toBe(200);
    expect(got.json.packet).toEqual(p);
    const [row] = await db.query<{ body: string }>(`SELECT body FROM packets WHERE id = $1`, [p.manifest.id]);
    expect(row!.body).not.toContain("SendMessage"); // encrypted at rest
  });

  it("rejects tampered packets", async () => {
    const p = signPacket(mk(), alice.privateKeyPem);
    const r = await call("POST", "/v1/packets", k().memberKey, { packet: { ...p, summary: "tampered" } });
    expect(r.status).toBe(422);
    expect(r.json.error.code).toBe("integrity_failed");
  });

  it("re-scans server side and blocks secrets", async () => {
    const r = await call("POST", "/v1/packets", k().memberKey, { packet: mk({ summary: "deploy with ghp_" + "Q".repeat(36) }) });
    expect(r.status).toBe(422);
    expect(r.json.error.code).toBe("redaction_blocked");
    expect(r.text).not.toContain("Q".repeat(36));
  });

  it("restricts confidential packets to author, recipients (incl. teams) and admins", async () => {
    const p = mk({ classification: "confidential", recipients: ["team:platform"] });
    expect((await call("POST", "/v1/packets", k().memberKey, { packet: p })).status).toBe(201);
    expect((await call("GET", `/v1/packets/${p.manifest.id}`, k().viewerKey)).status).toBe(404);
    expect((await call("GET", `/v1/packets/${p.manifest.id}`, k().bobKey)).status).toBe(200);
    expect((await call("GET", `/v1/packets/${p.manifest.id}`, owner)).status).toBe(200);
    const list = await call("GET", "/v1/packets", k().viewerKey);
    expect(list.json.packets.map((x: Json) => x.id)).not.toContain(p.manifest.id);
    const toMe = await call("GET", "/v1/packets?to=me", k().bobKey);
    expect(toMe.json.packets.map((x: Json) => x.id)).toEqual([p.manifest.id]);
  });

  it("isolates tenants", async () => {
    const p = mk();
    await call("POST", "/v1/packets", k().memberKey, { packet: p });
    expect((await call("GET", `/v1/packets/${p.manifest.id}`, other)).status).toBe(404);
    expect((await call("GET", "/v1/packets", other)).json.packets).toEqual([]);
    // Same packet id in another org does not collide or leak.
    expect((await call("POST", "/v1/packets", other, { packet: p })).status).toBe(201);
  });

  it("supports query, lineage, pagination and filters", async () => {
    const parent = mk({ title: "Parent" });
    await call("POST", "/v1/packets", k().memberKey, { packet: parent });
    const child = mk({ title: "Child", parent: parent.manifest.id });
    await call("POST", "/v1/packets", k().memberKey, { packet: child });
    const lin = await call("GET", `/v1/packets/${child.manifest.id}/lineage`, k().memberKey);
    expect(lin.json.lineage.map((x: Json) => x.title)).toEqual(["Child", "Parent"]);
    const q = await call("POST", `/v1/packets/${child.manifest.id}/query`, k().memberKey, { question: "why not widen the IAM role" });
    expect(q.json.hits[0]).toMatchObject({ kind: "decision", id: "d1" });
    const page1 = await call("GET", "/v1/packets?limit=2&repo=orders-service", owner);
    expect(page1.json.packets).toHaveLength(2);
    const page2 = await call("GET", `/v1/packets?limit=2&repo=orders-service&cursor=${page1.json.next_cursor}`, owner);
    expect(page2.json.packets[0].id).not.toBe(page1.json.packets[1].id);
    expect((await call("GET", "/v1/packets?q=Chi", owner)).json.packets.map((x: Json) => x.title)).toEqual(["Child"]);
  });

  it("clamps expiry to org policy", async () => {
    const p = mk({ expires_in_days: 3000 });
    const r = await call("POST", "/v1/packets", k().memberKey, { packet: p });
    const days = (Date.parse(r.json.expires_at) - Date.now()) / 86_400_000;
    expect(days).toBeLessThanOrEqual(90.01);
  });

  it("enforces require_signature / require_known_signer policies", async () => {
    const pol = (await call("GET", "/v1/org/policy", owner)).json.policy;
    await call("PUT", "/v1/org/policy", owner, { ...pol, require_signature: true, require_known_signer: true });
    expect((await call("POST", "/v1/packets", k().memberKey, { packet: mk() })).json.error.code).toBe("signature_required");
    const stranger = generateSigningKey();
    expect((await call("POST", "/v1/packets", k().memberKey, { packet: signPacket(mk(), stranger.privateKeyPem) })).json.error.code).toBe("unknown_signer");
    expect((await call("POST", "/v1/packets", k().memberKey, { packet: signPacket(mk(), alice.privateKeyPem) })).status).toBe(201);
    await call("PUT", "/v1/org/policy", owner, pol);
  });

  it("rejects invalid policy regexes", async () => {
    const pol = (await call("GET", "/v1/org/policy", owner)).json.policy;
    const r = await call("PUT", "/v1/org/policy", owner, { ...pol, redaction: { ...pol.redaction, custom_rules: [{ id: "bad", pattern: "(", severity: "high" }] } });
    expect(r.status).toBe(400);
  });
});

describe("share links", () => {
  const k = () => (globalThis as any).keys as Record<string, string>;

  it("org-only links require sign-in; anonymous links need policy; views are capped; revoke kills links", async () => {
    const p = mk();
    await call("POST", "/v1/packets", k().memberKey, { packet: p });
    const link = (await call("POST", `/v1/packets/${p.manifest.id}/links`, k().memberKey, { max_views: 2 })).json;
    expect(link.url).toMatch(/^https:\/\/baton\.test\/s\//);
    expect((await call("GET", `/v1/shared/${link.token}`)).status).toBe(401);
    expect((await call("GET", `/v1/shared/${link.token}`, other)).status).toBe(404);
    expect((await call("GET", `/v1/shared/${link.token}`, k().viewerKey)).status).toBe(200);
    const html = await call("GET", `/s/${link.token}`, k().viewerKey);
    expect(html.text).toContain("Orders queue AccessDenied");
    expect((await call("GET", `/v1/shared/${link.token}`, k().viewerKey)).status).toBe(404); // max_views reached

    expect((await call("POST", `/v1/packets/${p.manifest.id}/links`, k().memberKey, { anonymous: true })).status).toBe(403);
    const pol = (await call("GET", "/v1/org/policy", owner)).json.policy;
    await call("PUT", "/v1/org/policy", owner, { ...pol, allow_anonymous_links: true });
    const anon = (await call("POST", `/v1/packets/${p.manifest.id}/links`, k().memberKey, { anonymous: true })).json;
    expect((await call("GET", `/v1/shared/${anon.token}`)).status).toBe(200);
    await call("POST", `/v1/packets/${p.manifest.id}/revoke`, k().memberKey, { reason: "wrong recipient" });
    expect((await call("GET", `/v1/shared/${anon.token}`)).status).toBe(404);
    expect((await call("GET", `/v1/packets/${p.manifest.id}`, k().memberKey)).status).toBe(410);
    await call("PUT", "/v1/org/policy", owner, pol);
  });

  it("escapes packet content in the HTML viewer", async () => {
    const p = mk({ title: "<script>alert(1)</script>", summary: "<img src=x onerror=alert(1)>" });
    await call("POST", "/v1/packets", k().memberKey, { packet: p });
    const link = (await call("POST", `/v1/packets/${p.manifest.id}/links`, k().memberKey, {})).json;
    const res = await app.request(`/s/${link.token}`, { headers: { authorization: `Bearer ${k().memberKey}` } });
    const html = await res.text();
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("<img src=x");
    expect(res.headers.get("content-security-policy")).toContain("default-src 'none'");
  });
});

describe("audit log", () => {
  it("records actions in a verifiable hash chain and detects tampering", async () => {
    const ev = await call("GET", "/v1/audit?limit=1000", owner);
    const actions = new Set(ev.json.events.map((e: Json) => e.action));
    for (const a of ["org.bootstrap", "member.add", "api_key.create", "packet.create", "packet.read", "link.create", "link.open", "packet.revoke", "policy.update", "member.deactivate"]) expect(actions).toContain(a);
    expect((await call("GET", "/v1/audit/verify", owner)).json).toMatchObject({ ok: true });
    // Audit rows are append-only at the database level.
    await expect(db.query(`UPDATE audit_events SET action = 'x' WHERE org_seq = 2`)).rejects.toThrow(/append-only/);
    // Simulate an attacker with raw DB access who disables the trigger and edits history.
    await db.query(`ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update`);
    const [org] = await db.query<{ id: string }>(`SELECT id FROM orgs WHERE slug = 'acme'`);
    await db.query(`UPDATE audit_events SET actor_id = 'usr_attacker' WHERE org_id = $1 AND org_seq = 3`, [org!.id]);
    await db.query(`ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update`);
    expect((await call("GET", "/v1/audit/verify", owner)).json).toMatchObject({ ok: false, first_bad_seq: 3 });
  });
});

describe("SCIM", () => {
  it("provisions, filters and deprovisions users", async () => {
    const scim = (await call("POST", "/v1/api-keys", owner, { name: "okta", scopes: ["scim"] })).json.key;
    const created = await call("POST", "/scim/v2/Users", scim, { schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"], userName: "carol@acme.test", externalId: "00u1", name: { givenName: "Carol", familyName: "C" }, active: true });
    expect(created.status).toBe(201);
    const found = await call("GET", `/scim/v2/Users?filter=${encodeURIComponent('userName eq "carol@acme.test"')}`, scim);
    expect(found.json.totalResults).toBe(1);
    const carolKey = (await call("POST", "/v1/api-keys", owner, { name: "carol", user_id: created.json.id })).json.key;
    expect((await call("GET", "/v1/me", carolKey)).status).toBe(200);
    await call("PATCH", `/scim/v2/Users/${created.json.id}`, scim, { schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], Operations: [{ op: "replace", value: { active: false } }] });
    expect((await call("GET", "/v1/me", carolKey)).status).toBe(401);
    expect((await call("GET", "/scim/v2/Users", owner)).status).toBe(200); // owner key carries scim scope
    expect((await call("GET", "/scim/v2/Users", (globalThis as any).keys.memberKey)).status).toBe(403);
  });
});

describe("retention", () => {
  it("crypto-shreds expired packet content but keeps metadata and audit", async () => {
    const p = mk();
    await call("POST", "/v1/packets", (globalThis as any).keys.memberKey, { packet: p });
    await db.query(`UPDATE packets SET expires_at = now() - interval '30 days' WHERE id = $1`, [p.manifest.id]);
    const r = await sweep({ db, log: pino({ level: "silent" }) });
    expect(r.purged).toBeGreaterThanOrEqual(1);
    const [row] = await db.query<{ body: string | null; purged_at: unknown }>(`SELECT body, purged_at FROM packets WHERE id = $1`, [p.manifest.id]);
    expect(row).toMatchObject({ body: null });
    expect(row!.purged_at).toBeTruthy();
  });
});
