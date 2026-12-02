import { z } from "zod";

const bool = z
  .string()
  .optional()
  .transform((v) => v === "1" || v?.toLowerCase() === "true");

const Env = z.object({
  NODE_ENV: z.string().default("development"),
  PORT: z.coerce.number().int().default(8080),
  HOST: z.string().default("0.0.0.0"),
  LOG_LEVEL: z.string().default("info"),
  /** postgres://… for production; pglite://<dir> or memory:// for local/dev/tests. */
  DATABASE_URL: z.string().default("memory://"),
  DATABASE_POOL_MAX: z.coerce.number().int().default(10),
  DATABASE_SSL: bool,
  BATON_PUBLIC_URL: z.string().url().default("http://localhost:8080"),
  /** Comma-separated "kid:base64key" (32-byte AES keys). First is primary; others decrypt only (rotation). */
  BATON_ENCRYPTION_KEYS: z.string().optional(),
  BATON_OIDC_ISSUER: z.string().url().optional(),
  BATON_OIDC_AUDIENCE: z.string().optional(),
  /** Optional override; by default discovered from <issuer>/.well-known/openid-configuration. */
  BATON_OIDC_JWKS_URL: z.string().url().optional(),
  /** Org slug that OIDC users belong to (single-IdP deployments). */
  BATON_OIDC_ORG: z.string().optional(),
  /** Claim holding the user's groups, and the groups that map to admin / auditor roles. */
  BATON_OIDC_GROUPS_CLAIM: z.string().default("groups"),
  BATON_OIDC_ADMIN_GROUPS: z.string().default(""),
  BATON_OIDC_AUDITOR_GROUPS: z.string().default(""),
  BATON_RATE_LIMIT_RPM: z.coerce.number().int().default(600),
  BATON_TRUST_PROXY: bool,
  BATON_SWEEP_INTERVAL_MIN: z.coerce.number().default(60),
  BATON_ALLOW_PRIVATE_WEBHOOKS: bool,
  BATON_METRICS: z.string().default("true").transform((v) => v !== "false" && v !== "0"),
  BATON_MAX_BODY_BYTES: z.coerce.number().int().default(3 * 1024 * 1024),
});

/** Configuration problems; messages never contain configured values, so they are safe to log. */
export class ConfigError extends Error {}

export type Config = z.infer<typeof Env> & { production: boolean; publicUrl: string };

export function loadConfig(env: Record<string, string | undefined> = process.env): Config {
  const parsed = Env.safeParse(env);
  if (!parsed.success) {
    throw new ConfigError(`Invalid configuration: ${parsed.error.issues.map((i) => `${i.path.join(".")} (${i.code})`).join(", ")}`);
  }
  const c = parsed.data;
  const production = c.NODE_ENV === "production";
  if (production) {
    if (!c.BATON_ENCRYPTION_KEYS) throw new ConfigError("BATON_ENCRYPTION_KEYS is required in production");
    if (!c.DATABASE_URL.startsWith("postgres")) throw new ConfigError("DATABASE_URL must be a postgres:// URL in production");
    if (!c.BATON_PUBLIC_URL.startsWith("https://")) throw new ConfigError("BATON_PUBLIC_URL must be https:// in production");
  }
  return { ...c, production, publicUrl: c.BATON_PUBLIC_URL.replace(/\/+$/, "") };
}
