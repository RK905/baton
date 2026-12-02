import type { Packet } from "@geeksdobyte/baton-spec";

export type Role = "owner" | "admin" | "member" | "viewer" | "auditor";
export type Scope = "packets:read" | "packets:write" | "admin" | "audit:read" | "scim";

export interface PacketSummary {
  id: string;
  title: string;
  status: Packet["manifest"]["status"];
  classification: Packet["manifest"]["classification"];
  author: { id: string; email: string };
  agent: string | null;
  recipients: string[];
  repos: string[];
  tags: string[];
  parent_id: string | null;
  signed_by: string | null;
  signer_trusted: boolean;
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
}

export interface UploadResult {
  id: string;
  hash: string;
  signed: boolean;
  signer_trusted: boolean;
  redaction: { findings: number; by_rule: Record<string, number> };
  expires_at: string | null;
  url: string;
}

export interface ShareLink {
  id: string;
  url: string;
  token: string;
  expires_at: string;
  anonymous: boolean;
  max_views: number | null;
}

export interface AuditEvent {
  seq: number;
  id: string;
  at: string;
  actor_id: string | null;
  actor_type: "user" | "api_key" | "link" | "system";
  action: string;
  target_type: string | null;
  target_id: string | null;
  ip: string | null;
  user_agent: string | null;
  request_id: string | null;
  metadata: Record<string, unknown>;
  prev_hash: string;
  hash: string;
}

export interface QueryHit {
  kind: "fact" | "decision" | "pitfall" | "open_item" | "summary";
  id: string;
  text: string;
  score: number;
}

function toQuery(q: Record<string, unknown>): URLSearchParams {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) if (v !== undefined) qs.set(k, String(v));
  return qs;
}

export class BatonApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly details?: unknown,
  ) {
    super(message);
    this.name = "BatonApiError";
  }
}

export interface BatonClientOptions {
  /** Base URL of the Baton server, e.g. https://baton.example.com */
  baseUrl: string;
  /** API key (bk_…) or an OIDC access token from your identity provider. */
  token?: string;
  fetch?: typeof fetch;
  userAgent?: string;
  timeoutMs?: number;
}

/** Recognizes share links like https://host/s/<token>. */
export function parseShareUrl(ref: string): { baseUrl: string; token: string } | null {
  let u: URL;
  try {
    u = new URL(ref);
  } catch {
    return null;
  }
  const path = u.pathname.replace(/\/$/, "");
  const at = path.lastIndexOf("/s/");
  if (at < 0) return null;
  const token = path.slice(at + 3);
  if (!/^[A-Za-z0-9_-]{20,200}$/.test(token)) return null;
  return { baseUrl: `${u.origin}${path.slice(0, at)}`, token };
}

/** Recognizes packet API URLs like https://host/v1/packets/hp_… or viewer URLs https://host/p/hp_… */
export function parsePacketUrl(ref: string): { baseUrl: string; id: string } | null {
  let u: URL;
  try {
    u = new URL(ref);
  } catch {
    return null;
  }
  const path = u.pathname.replace(/\/$/, "");
  const id = path.slice(path.lastIndexOf("/") + 1);
  if (!/^hp_[0-9A-Z]{26}$/.test(id)) return null;
  const rest = path.slice(0, path.length - id.length - 1);
  const base = rest.endsWith("/v1/packets") ? rest.slice(0, -"/v1/packets".length) : rest.endsWith("/p") ? rest.slice(0, -2) : null;
  return base === null ? null : { baseUrl: `${u.origin}${base}`, id };
}

export class BatonClient {
  private readonly base: string;
  private readonly f: typeof fetch;

  constructor(private readonly opts: BatonClientOptions) {
    let base = opts.baseUrl;
    while (base.endsWith("/")) base = base.slice(0, -1);
    this.base = base;
    this.f = opts.fetch ?? fetch;
  }

  private async req<T>(method: string, path: string, body?: unknown, auth = true): Promise<T> {
    const headers: Record<string, string> = {
      accept: "application/json",
      "user-agent": this.opts.userAgent ?? "baton-sdk/0.1",
    };
    if (body !== undefined) headers["content-type"] = "application/json";
    if (auth && this.opts.token) headers.authorization = `Bearer ${this.opts.token}`;
    const res = await this.f(`${this.base}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(this.opts.timeoutMs ?? 30_000),
    });
    const text = await res.text();
    let json: unknown = undefined;
    try {
      json = text ? JSON.parse(text) : undefined;
    } catch {
      /* non-JSON error body */
    }
    if (!res.ok) {
      const e = (json as { error?: { code?: string; message?: string; details?: unknown } } | undefined)?.error;
      throw new BatonApiError(res.status, e?.code ?? "http_error", e?.message ?? `${method} ${path} → ${res.status}`, e?.details);
    }
    return json as T;
  }

  me() {
    return this.req<{ user: { id: string; email: string; name: string | null; role: Role }; org: { id: string; slug: string; name: string }; scopes: Scope[] }>("GET", "/v1/me");
  }

  // ── packets ──────────────────────────────────────────────────────────
  uploadPacket(packet: Packet, opts: { expires_in_days?: number } = {}) {
    return this.req<UploadResult>("POST", "/v1/packets", { packet, ...opts });
  }
  getPacket(id: string) {
    return this.req<{ packet: Packet; meta: PacketSummary }>("GET", `/v1/packets/${encodeURIComponent(id)}`);
  }
  listPackets(q: { repo?: string; tag?: string; status?: string; to?: "me"; author?: "me"; q?: string; limit?: number; cursor?: string } = {}) {
    const qs = toQuery(q);
    return this.req<{ packets: PacketSummary[]; next_cursor: string | null }>("GET", `/v1/packets${qs.size ? `?${qs}` : ""}`);
  }
  lineage(id: string) {
    return this.req<{ lineage: PacketSummary[] }>("GET", `/v1/packets/${encodeURIComponent(id)}/lineage`);
  }
  queryPacket(id: string, question: string) {
    return this.req<{ hits: QueryHit[] }>("POST", `/v1/packets/${encodeURIComponent(id)}/query`, { question });
  }
  revokePacket(id: string, reason?: string) {
    return this.req<{ ok: true }>("POST", `/v1/packets/${encodeURIComponent(id)}/revoke`, { reason });
  }
  deletePacket(id: string) {
    return this.req<{ ok: true }>("DELETE", `/v1/packets/${encodeURIComponent(id)}`);
  }

  // ── share links ──────────────────────────────────────────────────────
  createLink(id: string, opts: { expires_in_hours?: number; anonymous?: boolean; max_views?: number } = {}) {
    return this.req<ShareLink>("POST", `/v1/packets/${encodeURIComponent(id)}/links`, opts);
  }
  revokeLink(linkId: string) {
    return this.req<{ ok: true }>("DELETE", `/v1/links/${encodeURIComponent(linkId)}`);
  }
  /** Opens a share link. Sends credentials when configured (required for non-anonymous links). */
  openLink(token: string) {
    return this.req<{ packet: Packet; meta: PacketSummary }>("GET", `/v1/shared/${encodeURIComponent(token)}`, undefined, true);
  }

  // ── keys ─────────────────────────────────────────────────────────────
  listSigningKeys() {
    return this.req<{ keys: { id: string; key_id: string; user_id: string; label: string | null; created_at: string; revoked_at: string | null }[] }>("GET", "/v1/signing-keys");
  }
  registerSigningKey(publicKey: string, label?: string) {
    return this.req<{ id: string; key_id: string }>("POST", "/v1/signing-keys", { public_key: publicKey, label });
  }
  revokeSigningKey(id: string) {
    return this.req<{ ok: true }>("DELETE", `/v1/signing-keys/${encodeURIComponent(id)}`);
  }
  listApiKeys() {
    return this.req<{ keys: { id: string; name: string; prefix: string; scopes: Scope[]; user_id: string; created_at: string; last_used_at: string | null; expires_at: string | null; revoked_at: string | null }[] }>("GET", "/v1/api-keys");
  }
  createApiKey(opts: { name: string; scopes?: Scope[]; expires_in_days?: number; user_id?: string }) {
    return this.req<{ id: string; key: string; prefix: string; scopes: Scope[]; expires_at: string | null }>("POST", "/v1/api-keys", opts);
  }
  revokeApiKey(id: string) {
    return this.req<{ ok: true }>("DELETE", `/v1/api-keys/${encodeURIComponent(id)}`);
  }

  // ── org admin ────────────────────────────────────────────────────────
  listMembers() {
    return this.req<{ members: { id: string; email: string; name: string | null; role: Role; active: boolean; created_at: string }[] }>("GET", "/v1/members");
  }
  addMember(m: { email: string; name?: string; role?: Role }) {
    return this.req<{ id: string }>("POST", "/v1/members", m);
  }
  updateMember(id: string, m: { role?: Role; active?: boolean }) {
    return this.req<{ ok: true }>("PATCH", `/v1/members/${encodeURIComponent(id)}`, m);
  }
  removeMember(id: string) {
    return this.req<{ ok: true }>("DELETE", `/v1/members/${encodeURIComponent(id)}`);
  }
  listTeams() {
    return this.req<{ teams: { id: string; slug: string; name: string; members: string[] }[] }>("GET", "/v1/teams");
  }
  createTeam(t: { slug: string; name?: string }) {
    return this.req<{ id: string }>("POST", "/v1/teams", t);
  }
  addTeamMember(teamId: string, userId: string) {
    return this.req<{ ok: true }>("POST", `/v1/teams/${encodeURIComponent(teamId)}/members`, { user_id: userId });
  }
  getPolicy() {
    return this.req<{ policy: Record<string, unknown> }>("GET", "/v1/org/policy");
  }
  updatePolicy(policy: Record<string, unknown>) {
    return this.req<{ policy: Record<string, unknown> }>("PUT", "/v1/org/policy", policy);
  }
  listWebhooks() {
    return this.req<{ webhooks: { id: string; url: string; events: string[]; format: string; created_at: string }[] }>("GET", "/v1/webhooks");
  }
  createWebhook(w: { url: string; events: string[]; format?: "json" | "slack" }) {
    return this.req<{ id: string; secret: string }>("POST", "/v1/webhooks", w);
  }
  deleteWebhook(id: string) {
    return this.req<{ ok: true }>("DELETE", `/v1/webhooks/${encodeURIComponent(id)}`);
  }

  // ── audit ────────────────────────────────────────────────────────────
  audit(q: { since?: string; until?: string; action?: string; actor_id?: string; target_id?: string; limit?: number; after_seq?: number } = {}) {
    const qs = toQuery(q);
    return this.req<{ events: AuditEvent[]; next_after_seq: number | null }>("GET", `/v1/audit${qs.size ? `?${qs}` : ""}`);
  }
  verifyAudit() {
    return this.req<{ ok: boolean; checked: number; first_bad_seq: number | null }>("GET", "/v1/audit/verify");
  }
}
