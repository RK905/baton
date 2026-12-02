import type { Context } from "hono";
import type { Logger } from "pino";
import type { AppEnv, Principal } from "./auth.js";
import type { Config } from "./config.js";
import type { Db } from "./db.js";
import type { KeyRing } from "./secrets.js";
import type { WebhookDispatcher } from "./webhooks.js";
import type { AuditInput } from "./audit.js";
import { HttpError } from "./auth.js";
import type { z } from "zod";

export interface Deps {
  db: Db;
  cfg: Config;
  ring: KeyRing;
  log: Logger;
  hooks: WebhookDispatcher;
}

/** Common audit fields for the current request. */
export function actor(c: Context<AppEnv>, p?: Principal): Omit<AuditInput, "action" | "org_id"> {
  return {
    actor_type: p ? (p.via === "api_key" ? "api_key" : "user") : "link",
    actor_id: p ? p.user.id : null,
    ip: c.get("ip"),
    user_agent: c.req.header("user-agent") ?? null,
    request_id: c.get("requestId"),
    metadata: p?.apiKeyId ? { api_key_id: p.apiKeyId } : {},
  };
}

export async function body<S extends z.ZodType>(c: Context<AppEnv>, schema: S): Promise<z.infer<S>> {
  let raw: unknown;
  try {
    raw = await c.req.json();
  } catch {
    throw new HttpError(400, "bad_request", "Body must be JSON");
  }
  const r = schema.safeParse(raw);
  if (!r.success) throw new HttpError(400, "bad_request", "Invalid request body", r.error.issues.map((i) => ({ path: i.path.join("."), message: i.message })));
  return r.data;
}

export const iso = (v: unknown): string | null => (v instanceof Date ? v.toISOString() : v == null ? null : new Date(String(v)).toISOString());
