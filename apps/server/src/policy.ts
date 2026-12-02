import { z } from "zod";

const Severity = z.enum(["high", "medium", "low"]);

export const OrgPolicy = z.object({
  require_signature: z.boolean().default(false),
  /** Uploads must be signed by a key registered to the uploading user. */
  require_known_signer: z.boolean().default(false),
  default_expiry_days: z.number().int().min(1).max(3650).default(30),
  max_expiry_days: z.number().int().min(1).max(3650).default(90),
  allowed_classifications: z.array(z.enum(["public", "internal", "confidential", "restricted"])).default(["public", "internal", "confidential", "restricted"]),
  allow_anonymous_links: z.boolean().default(false),
  max_link_hours: z.number().int().min(1).max(24 * 365).default(24 * 14),
  redaction: z
    .object({
      block_severity: z.enum(["high", "medium", "low", "none"]).default("high"),
      custom_rules: z.array(z.object({ id: z.string().max(64), pattern: z.string().max(1000), flags: z.string().max(8).optional(), severity: Severity, description: z.string().max(200).optional() })).max(200).default([]),
      disabled_rules: z.array(z.string()).default([]),
      allowlist: z.array(z.string().max(500)).max(200).default([]),
      entropy: z.boolean().default(true),
    })
    .default({ block_severity: "high", custom_rules: [], disabled_rules: [], allowlist: [], entropy: true }),
  /** Delete packet content this many days after upload (null = keep until expiry). */
  retention_days: z.number().int().min(1).nullable().default(null),
  /** Purge packet content this many days after it expires or is revoked. */
  purge_after_expiry_days: z.number().int().min(0).default(7),
  audit_retention_days: z.number().int().min(30).default(400),
  sso: z
    .object({
      jit_provisioning: z.boolean().default(true),
      default_role: z.enum(["member", "viewer"]).default("member"),
      /** When true, API keys can only be created for non-human service accounts by admins. */
      require_sso_for_humans: z.boolean().default(false),
    })
    .default({ jit_provisioning: true, default_role: "member", require_sso_for_humans: false }),
});
export type OrgPolicy = z.infer<typeof OrgPolicy>;

export const parsePolicy = (v: unknown): OrgPolicy => OrgPolicy.parse(v ?? {});
