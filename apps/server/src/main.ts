#!/usr/bin/env node
import { serve } from "@hono/node-server";
import { parseArgs } from "node:util";
import { createApp, createLogger, VERSION } from "./app.js";
import { bootstrapOrg } from "./bootstrap.js";
import { ConfigError, loadConfig } from "./config.js";
import { connect, migrate } from "./db.js";
import { sweep } from "./sweep.js";

const cmd = process.argv[2] ?? "serve";
const log = createLogger(process.env.LOG_LEVEL ?? "info");

async function main() {
  const cfg = loadConfig();
  const db = await connect(cfg.DATABASE_URL, { poolMax: cfg.DATABASE_POOL_MAX, ssl: cfg.DATABASE_SSL });
  switch (cmd) {
    case "migrate": {
      log.info({ applied: await migrate(db) }, "migrations complete");
      return db.close();
    }
    case "bootstrap": {
      const { values } = parseArgs({ args: process.argv.slice(3), options: { slug: { type: "string" }, name: { type: "string" }, email: { type: "string" }, "owner-name": { type: "string" } } });
      if (!values.slug || !values.email) throw new StartupError("usage: baton-server bootstrap --slug acme --name 'Acme Inc' --email admin@acme.com");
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
      throw new StartupError(`unknown command "${cmd}" (serve | migrate | bootstrap | sweep | version)`);
  }
}

/**
 * Startup errors can echo connection strings or key material from the environment, so only messages we wrote
 * ourselves (usage/config errors) are logged verbatim; anything else is reported by name and code.
 */
class StartupError extends Error {}

main().catch((e: unknown) => {
  const err = e as { name?: string; code?: string };
  if (e instanceof StartupError || e instanceof ConfigError) log.fatal(e.message);
  else log.fatal({ name: err?.name, code: err?.code }, "startup failed — check DATABASE_URL reachability and configuration");
  process.exit(1);
});
