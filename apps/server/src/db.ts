import pg from "pg";

export interface Queryable {
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
}

export interface Db extends Queryable {
  tx<T>(fn: (q: Queryable) => Promise<T>): Promise<T>;
  close(): Promise<void>;
  kind: "postgres" | "pglite";
}

class PgDb implements Db {
  kind = "postgres" as const;
  constructor(private pool: pg.Pool) {}
  async query<T>(sql: string, params: unknown[] = []) {
    return (await this.pool.query(sql, params)).rows as T[];
  }
  async tx<T>(fn: (q: Queryable) => Promise<T>) {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const r = await fn({ query: async <R>(s: string, p: unknown[] = []) => (await client.query(s, p)).rows as R[] });
      await client.query("COMMIT");
      return r;
    } catch (e) {
      await client.query("ROLLBACK").catch(() => {});
      throw e;
    } finally {
      client.release();
    }
  }
  close() {
    return this.pool.end();
  }
}

type PGliteT = import("@electric-sql/pglite").PGlite;

class LiteDb implements Db {
  kind = "pglite" as const;
  private chain: Promise<unknown> = Promise.resolve();
  constructor(private db: PGliteT) {}
  async query<T>(sql: string, params: unknown[] = []) {
    return (await this.db.query<T>(sql, params)).rows;
  }
  // PGlite is single-connection; serialize transactions so they never interleave.
  tx<T>(fn: (q: Queryable) => Promise<T>): Promise<T> {
    const run = () => this.db.transaction(async (t) => fn({ query: async <R>(s: string, p: unknown[] = []) => (await t.query<R>(s, p)).rows }));
    const next = this.chain.then(run, run);
    this.chain = next.catch(() => {});
    return next;
  }
  close() {
    return this.db.close();
  }
}

// int8 → number (safe for counters/sequences well below 2^53)
pg.types.setTypeParser(20, (v) => Number(v));

export async function connect(url: string, opts: { poolMax?: number; ssl?: boolean } = {}): Promise<Db> {
  if (url.startsWith("postgres://") || url.startsWith("postgresql://")) {
    const pool = new pg.Pool({ connectionString: url, max: opts.poolMax ?? 10, ssl: opts.ssl ? { rejectUnauthorized: true } : undefined });
    return new PgDb(pool);
  }
  const { PGlite } = await import("@electric-sql/pglite");
  const dir = url.startsWith("pglite://") ? url.slice("pglite://".length) : undefined;
  const db = await PGlite.create(dir && dir !== "memory" ? dir : undefined);
  return new LiteDb(db);
}

const MIGRATIONS: string[] = [
  /* 1: initial schema */ `
  CREATE TABLE orgs (
    id text PRIMARY KEY,
    slug text NOT NULL UNIQUE,
    name text NOT NULL,
    policy jsonb NOT NULL DEFAULT '{}'::jsonb,
    audit_head text NOT NULL DEFAULT 'sha256:genesis',
    audit_seq bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now()
  );
  CREATE TABLE users (
    id text PRIMARY KEY,
    org_id text NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    email text NOT NULL,
    name text,
    role text NOT NULL CHECK (role IN ('owner','admin','member','viewer','auditor')),
    active boolean NOT NULL DEFAULT true,
    external_id text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
  );
  CREATE UNIQUE INDEX users_org_email ON users (org_id, lower(email));
  CREATE UNIQUE INDEX users_org_external ON users (org_id, external_id) WHERE external_id IS NOT NULL;
  CREATE TABLE teams (
    id text PRIMARY KEY,
    org_id text NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    slug text NOT NULL,
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, slug)
  );
  CREATE TABLE team_members (
    team_id text NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (team_id, user_id)
  );
  CREATE TABLE api_keys (
    id text PRIMARY KEY,
    org_id text NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name text NOT NULL,
    prefix text NOT NULL,
    hash text NOT NULL UNIQUE,
    scopes text[] NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    expires_at timestamptz,
    revoked_at timestamptz
  );
  CREATE TABLE signing_keys (
    id text PRIMARY KEY,
    org_id text NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_id text NOT NULL,
    public_key text NOT NULL,
    label text,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    UNIQUE (org_id, key_id)
  );
  CREATE TABLE packets (
    org_id text NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    id text NOT NULL,
    author_id text NOT NULL REFERENCES users(id),
    title text NOT NULL,
    status text NOT NULL,
    classification text NOT NULL,
    agent text,
    recipients text[] NOT NULL DEFAULT '{}',
    repos text[] NOT NULL DEFAULT '{}',
    tags text[] NOT NULL DEFAULT '{}',
    parent_id text,
    content_hash text NOT NULL,
    signer_key_id text,
    signer_trusted boolean NOT NULL DEFAULT false,
    body text,
    enc_kid text,
    size_bytes integer NOT NULL,
    created_at timestamptz NOT NULL,
    uploaded_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    revoked_at timestamptz,
    revoked_reason text,
    purged_at timestamptz,
    PRIMARY KEY (org_id, id)
  );
  CREATE INDEX packets_org_uploaded ON packets (org_id, uploaded_at DESC, id DESC);
  CREATE INDEX packets_recipients ON packets USING gin (recipients);
  CREATE INDEX packets_repos ON packets USING gin (repos);
  CREATE INDEX packets_tags ON packets USING gin (tags);
  CREATE INDEX packets_parent ON packets (org_id, parent_id);
  CREATE INDEX packets_expiry ON packets (expires_at) WHERE purged_at IS NULL;
  CREATE TABLE share_links (
    id text PRIMARY KEY,
    org_id text NOT NULL,
    packet_id text NOT NULL,
    token_hash text NOT NULL UNIQUE,
    created_by text NOT NULL REFERENCES users(id),
    anonymous boolean NOT NULL DEFAULT false,
    expires_at timestamptz NOT NULL,
    max_views integer,
    views integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    FOREIGN KEY (org_id, packet_id) REFERENCES packets(org_id, id) ON DELETE CASCADE
  );
  CREATE TABLE audit_events (
    seq bigserial PRIMARY KEY,
    id text NOT NULL UNIQUE,
    org_id text NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    org_seq bigint NOT NULL,
    at timestamptz NOT NULL,
    actor_type text NOT NULL,
    actor_id text,
    action text NOT NULL,
    target_type text,
    target_id text,
    ip text,
    user_agent text,
    request_id text,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    prev_hash text NOT NULL,
    hash text NOT NULL,
    UNIQUE (org_id, org_seq)
  );
  CREATE INDEX audit_org_at ON audit_events (org_id, at);
  CREATE INDEX audit_target ON audit_events (org_id, target_id);
  CREATE TABLE webhooks (
    id text PRIMARY KEY,
    org_id text NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    url text NOT NULL,
    events text[] NOT NULL,
    format text NOT NULL DEFAULT 'json',
    secret_enc text NOT NULL,
    enc_kid text NOT NULL,
    created_by text REFERENCES users(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    disabled_at timestamptz
  );
  -- Audit rows are append-only: block UPDATE at the database level (DELETE is allowed only for retention).
  CREATE FUNCTION audit_no_update() RETURNS trigger LANGUAGE plpgsql AS $$
  BEGIN RAISE EXCEPTION 'audit_events is append-only'; END $$;
  CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events FOR EACH ROW EXECUTE FUNCTION audit_no_update();
  `,
];

export async function migrate(db: Db): Promise<number> {
  await db.query(`CREATE TABLE IF NOT EXISTS schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`);
  const done = new Set((await db.query<{ version: number }>(`SELECT version FROM schema_migrations`)).map((r) => Number(r.version)));
  let applied = 0;
  for (let i = 0; i < MIGRATIONS.length; i++) {
    const v = i + 1;
    if (done.has(v)) continue;
    await db.tx(async (q) => {
      // Serialize concurrent migrators across replicas.
      await q.query(`SELECT pg_advisory_xact_lock(727274)`);
      const again = await q.query(`SELECT 1 FROM schema_migrations WHERE version = $1`, [v]);
      if (again.length) return;
      for (const stmt of splitSql(MIGRATIONS[i]!)) await q.query(stmt);
      await q.query(`INSERT INTO schema_migrations (version) VALUES ($1)`, [v]);
      applied++;
    });
  }
  return applied;
}

/** Split on semicolons outside $$-quoted bodies (enough for our own migrations). */
function splitSql(sql: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inDollar = false;
  for (let i = 0; i < sql.length; i++) {
    if (sql.startsWith("$$", i)) {
      inDollar = !inDollar;
      cur += "$$";
      i++;
      continue;
    }
    const ch = sql[i]!;
    if (ch === ";" && !inDollar) {
      if (cur.trim()) out.push(cur.trim());
      cur = "";
    } else cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out.map((s) => s.replace(/^\s*--.*$/gm, "").trim()).filter(Boolean);
}
