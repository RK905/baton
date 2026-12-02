import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { requestId } from "hono/request-id";
import { secureHeaders } from "hono/secure-headers";
import { getConnInfo } from "@hono/node-server/conninfo";
import pino, { type Logger } from "pino";
import { authMiddleware, HttpError, type AppEnv } from "./auth.js";
import type { Config } from "./config.js";
import type { Db } from "./db.js";
import type { Deps } from "./deps.js";
import { rateLimit } from "./ratelimit.js";
import { adminRoutes } from "./routes/admin.js";
import { packetRoutes } from "./routes/packets.js";
import { scimRoutes } from "./routes/scim.js";
import { viewerRoutes } from "./routes/viewer.js";
import { loadKeyRing } from "./secrets.js";
import { WebhookDispatcher } from "./webhooks.js";

export const VERSION = "0.1.0";

export function createLogger(level = "info"): Logger {
  return pino({
    level,
    base: { service: "baton-server", version: VERSION },
    redact: { paths: ["req.headers.authorization", "req.headers.cookie", "*.api_key", "*.key", "*.secret", "*.token"], censor: "[redacted]" },
  });
}

/** Strip bearer-like path segments (share-link tokens) before logging. */
const safePath = (p: string) => p.replace(/\/(s|shared)\/[A-Za-z0-9_-]+/, "/$1/[token]");

export function createApp(opts: { db: Db; cfg: Config; log?: Logger }) {
  const log = opts.log ?? createLogger(opts.cfg.LOG_LEVEL);
  const ring = loadKeyRing(opts.cfg.BATON_ENCRYPTION_KEYS, opts.cfg.production, (m) => log.warn(m));
  const hooks = new WebhookDispatcher(opts.db, ring, log, opts.cfg.BATON_ALLOW_PRIVATE_WEBHOOKS);
  const deps: Deps = { db: opts.db, cfg: opts.cfg, ring, log, hooks };
  const metrics = { requests: new Map<string, number>(), started: Date.now() };

  const app = new Hono<AppEnv>();
  app.use("*", requestId({ headerName: "x-request-id" }));
  app.use("*", async (c, next) => {
    const fwd = opts.cfg.BATON_TRUST_PROXY ? c.req.header("x-forwarded-for")?.split(",")[0]?.trim() : undefined;
    let ip: string | null = fwd ?? null;
    if (!ip) {
      try {
        ip = getConnInfo(c).remote.address ?? null;
      } catch {
        ip = null;
      }
    }
    c.set("ip", ip);
    const t0 = performance.now();
    await next();
    const ms = Math.round(performance.now() - t0);
    const key = `${c.req.method} ${c.res.status}`;
    metrics.requests.set(key, (metrics.requests.get(key) ?? 0) + 1);
    if (c.req.path !== "/healthz" && c.req.path !== "/readyz" && c.req.path !== "/metrics") {
      log.info({ req_id: c.get("requestId"), method: c.req.method, path: safePath(c.req.path), status: c.res.status, ms, ip, org: c.get("principal")?.org.slug, user: c.get("principal")?.user.id }, "request");
    }
  });
  app.use("*", secureHeaders({ strictTransportSecurity: opts.cfg.production ? "max-age=63072000; includeSubDomains" : false, crossOriginResourcePolicy: "same-origin", referrerPolicy: "no-referrer" }));
  app.use("*", bodyLimit({ maxSize: opts.cfg.BATON_MAX_BODY_BYTES, onError: () => { throw new HttpError(413, "payload_too_large", "Request body too large"); } }));

  app.get("/healthz", (c) => c.json({ ok: true, version: VERSION }));
  app.get("/readyz", async (c) => {
    try {
      await opts.db.query("SELECT 1");
      return c.json({ ok: true });
    } catch {
      return c.json({ ok: false }, 503);
    }
  });
  if (opts.cfg.BATON_METRICS) {
    app.get("/metrics", (c) => {
      const lines = ["# TYPE baton_http_requests_total counter"];
      for (const [k, v] of metrics.requests) {
        const [method, status] = k.split(" ");
        lines.push(`baton_http_requests_total{method="${method}",status="${status}"} ${v}`);
      }
      lines.push("# TYPE baton_uptime_seconds gauge", `baton_uptime_seconds ${Math.round((Date.now() - metrics.started) / 1000)}`);
      return c.text(lines.join("\n") + "\n");
    });
  }

  app.use("*", authMiddleware(opts.db, opts.cfg));
  app.use("/v1/*", rateLimit(opts.cfg.BATON_RATE_LIMIT_RPM));
  app.use("/s/*", rateLimit(Math.max(30, Math.floor(opts.cfg.BATON_RATE_LIMIT_RPM / 10))));
  app.use("/scim/*", rateLimit(opts.cfg.BATON_RATE_LIMIT_RPM));

  app.route("/", packetRoutes(deps));
  app.route("/", adminRoutes(deps));
  app.route("/", scimRoutes(deps));
  app.route("/", viewerRoutes(deps));

  app.notFound((c) => c.json({ error: { code: "not_found", message: "Not found" } }, 404));
  app.onError((err, c) => {
    if (err instanceof HttpError) {
      return c.json({ error: { code: err.code, message: err.message, details: err.details }, request_id: c.get("requestId") }, err.status as 400);
    }
    log.error({ err, req_id: c.get("requestId") }, "unhandled error");
    return c.json({ error: { code: "internal", message: "Internal server error" }, request_id: c.get("requestId") }, 500);
  });

  return { app, deps };
}
