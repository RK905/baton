import type { Db } from "./db.js";
import { audit } from "./audit.js";
import { ALL_SCOPES } from "./auth.js";
import { newApiKey, newId } from "./secrets.js";
import { OrgPolicy } from "./policy.js";

/** Create an org with its first owner and an owner API key. Returns the key once; only its hash is stored. */
export async function bootstrapOrg(db: Db, o: { slug: string; name: string; email: string; ownerName?: string }) {
  if (!/^[a-z0-9][a-z0-9-]{1,62}$/.test(o.slug)) throw new Error("org slug must be lowercase letters, digits and dashes");
  const orgId = newId("org");
  const userId = newId("usr");
  const keyId = newId("key");
  const k = newApiKey();
  await db.tx(async (q) => {
    await q.query(`INSERT INTO orgs (id, slug, name, policy) VALUES ($1,$2,$3,$4)`, [orgId, o.slug, o.name, JSON.stringify(OrgPolicy.parse({}))]);
    await q.query(`INSERT INTO users (id, org_id, email, name, role) VALUES ($1,$2,$3,$4,'owner')`, [userId, orgId, o.email.toLowerCase(), o.ownerName ?? null]);
    await q.query(`INSERT INTO api_keys (id, org_id, user_id, name, prefix, hash, scopes) VALUES ($1,$2,$3,$4,$5,$6,$7)`, [keyId, orgId, userId, "bootstrap", k.prefix, k.hash, ALL_SCOPES]);
    await audit(q, { org_id: orgId, actor_type: "system", actor_id: null, action: "org.bootstrap", target_type: "org", target_id: orgId, metadata: { owner: o.email.toLowerCase() } });
  });
  return { org_id: orgId, user_id: userId, api_key: k.key };
}
