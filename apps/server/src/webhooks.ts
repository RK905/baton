import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import type { Logger } from "pino";
import type { Db } from "./db.js";
import { decrypt, hmac, type KeyRing } from "./secrets.js";

export const WEBHOOK_EVENTS = ["packet.created", "packet.revoked", "packet.deleted", "link.created"] as const;
export type WebhookEvent = (typeof WEBHOOK_EVENTS)[number];

export interface WebhookPayload {
  event: WebhookEvent;
  org: string;
  at: string;
  packet: { id: string; title: string | null; status: string; classification: string; author: string; url: string; recipients: string[] };
}

function privateAddress(ip: string): boolean {
  if (isIP(ip) === 6) {
    const v = ip.toLowerCase();
    if (v.startsWith("::ffff:")) return privateAddress(v.slice(7));
    return v === "::1" || v === "::" || v.startsWith("fc") || v.startsWith("fd") || v.startsWith("fe80");
  }
  const [a, b] = ip.split(".").map(Number) as [number, number];
  return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
}

/** SSRF guard: https only and no private/link-local/metadata destinations unless explicitly allowed. */
export async function assertSafeWebhookUrl(raw: string, allowPrivate: boolean): Promise<void> {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error("invalid URL");
  }
  if (u.protocol !== "https:" && !(allowPrivate && u.protocol === "http:")) throw new Error("webhook URL must be https");
  if (u.username || u.password) throw new Error("webhook URL must not embed credentials");
  if (allowPrivate) return;
  const host = u.hostname.replace(/^\[|\]$/g, "");
  const addrs = isIP(host) ? [host] : (await lookup(host, { all: true })).map((a) => a.address);
  if (!addrs.length || addrs.some(privateAddress)) throw new Error("webhook URL resolves to a private or reserved address");
}

function slackBody(p: WebhookPayload) {
  const verb = { "packet.created": "shared a handoff", "packet.revoked": "revoked a handoff", "packet.deleted": "deleted a handoff", "link.created": "created a share link for" }[p.event];
  const title = p.packet.title ?? `a ${p.packet.classification} packet`;
  return { text: `*${p.packet.author}* ${verb}: <${p.packet.url}|${title}> (${p.packet.status})${p.packet.recipients.length ? ` → ${p.packet.recipients.join(", ")}` : ""}` };
}

export class WebhookDispatcher {
  constructor(private db: Db, private ring: KeyRing, private log: Logger, private allowPrivate: boolean) {}

  /** Fire-and-forget after commit; never blocks or fails the request that triggered it. */
  emit(orgId: string, payload: WebhookPayload): void {
    void this.deliverAll(orgId, payload).catch((e) => this.log.warn({ err: e }, "webhook dispatch failed"));
  }

  private async deliverAll(orgId: string, payload: WebhookPayload) {
    const hooks = await this.db.query<{ id: string; url: string; format: string; secret_enc: string; enc_kid: string }>(
      `SELECT id, url, format, secret_enc, enc_kid FROM webhooks WHERE org_id = $1 AND disabled_at IS NULL AND $2 = ANY(events)`,
      [orgId, payload.event],
    );
    await Promise.all(hooks.map((h) => this.deliver(h, payload)));
  }

  private async deliver(h: { id: string; url: string; format: string; secret_enc: string; enc_kid: string }, payload: WebhookPayload) {
    const secret = decrypt(this.ring, h.enc_kid, h.secret_enc, `webhook:${h.id}`);
    const body = JSON.stringify(h.format === "slack" ? slackBody(payload) : payload);
    for (let attempt = 0; attempt < 4; attempt++) {
      try {
        await assertSafeWebhookUrl(h.url, this.allowPrivate);
        const t = Math.floor(Date.now() / 1000);
        const res = await fetch(h.url, {
          method: "POST",
          redirect: "error",
          headers: { "content-type": "application/json", "user-agent": "baton-webhooks/0.1", "baton-event": payload.event, "baton-signature": `t=${t},v1=${hmac(secret, `${t}.${body}`)}` },
          body,
          signal: AbortSignal.timeout(5000),
        });
        if (res.ok) return;
        if (res.status < 500 && res.status !== 429) {
          this.log.warn({ webhook: h.id, status: res.status }, "webhook rejected");
          return;
        }
      } catch (e) {
        this.log.warn({ webhook: h.id, attempt, err: (e as Error).message }, "webhook delivery error");
      }
      await new Promise((r) => setTimeout(r, 500 * 4 ** attempt));
    }
  }
}
