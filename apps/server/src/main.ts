#!/usr/bin/env node
import { serve } from "@hono/node-server";
import { parseArgs } from "node:util";
import { createApp, createLogger, VERSION } from "./app.js";
import { bootstrapOrg } from "./bootstrap.js";
import { loadConfig } from "./config.js";
import { connect, migrate } from "./db.js";
import { sweep } from "./sweep.js";

const cmd = process.argv[2] ?? "serve";
const cfg = loadConfig();
const log = createLogger(cfg.LOG_LEVEL);

async function main() {
  const db = await connect(cfg.DATABASE_URL, { poolMax: cfg.DATABASE_POOL_MAX, ssl: cfg.DATABASE_SSL });
  switch (cmd) {
    case "migrate": {
      log.info({ applied: await migrate(db) }, "migrations complete");
      return db.close();
    }
    case "bootstrap": {
      const { values } = parseArgs({ args: process.argv.slice(3), options: { slug: { type: "string" }, name: { type: "string" }, email: { type: "string" }, "owner-name": { type: "string" } } });
      if (!values.slug || !values.email) throw new Error("usage: baton-server bootstrap --slug acme --name 'Acme Inc' --email admin@acme.com");
      await migrate(db);
      const r = await bootstrapOrg(db, { slug: values.slug, name: values.name ?? values.slug, email: values.email, ownerName: values["owner-name"] });
      process.stdout.write(JSON.stringify(r, null, 2) + "\n");
      process.stderr.write("Store this API key now — it will not be shown again.\n");
      return db.close();
    }
    case "sweep": {
      log.info(await sweep({ db, log }), "sweep complete");
      return db.close();
    }
    case "serve": {
      await migrate(db);
      const { app, deps } = createApp({ db, cfg, log });
      const server = serve({ fetch: app.fetch, port: cfg.PORT, hostname: cfg.HOST }, (i) => log.info({ port: i.port, db: db.kind, version: VERSION }, "baton-server listening"));
      const timer = cfg.BATON_SWEEP_INTERVAL_MIN > 0 ? setInterval(() => sweep(deps).catch((e) => log.error({ err: e }, "sweep failed")), cfg.BATON_SWEEP_INTERVAL_MIN * 60_000) : null;
      timer?.unref();
      const stop = (sig: string) => {
        log.info({ sig }, "shutting down");
        if (timer) clearInterval(timer);
        server.close(() => void db.close().finally(() => process.exit(0)));
        setTimeout(() => process.exit(1), 10_000).unref();
      };
      process.on("SIGTERM", () => stop("SIGTERM"));
      process.on("SIGINT", () => stop("SIGINT"));
      return;
    }
    case "version":
      console.log(VERSION);
      return db.close();
    default:
      throw new Error(`unknown command "${cmd}" (serve | migrate | bootstrap | sweep | version)`);
  }
}

/** Startup errors can echo connection strings or key material from the environment; never log them raw. */
function scrub(message: string): string {
  return message
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/@]+@/gi, "$1[redacted]@")
    .replace(/[A-Za-z0-9+/_-]{32,}={0,2}/g, "[redacted]");
}

main().catch((e: unknown) => {
  const err = e as { name?: string; code?: string; message?: string };
  log.fatal({ name: err?.name, code: err?.code }, scrub(String(err?.message ?? "startup failed")));
  process.exit(1);
});
