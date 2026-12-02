# Team server API (v1)

All endpoints take/return JSON. Authenticate with `Authorization: Bearer <token>` where token is an API key
(`bk_…`) or an OIDC access/ID token from your IdP. Errors: `{ "error": { "code", "message", "details"? }, "request_id" }`.

| Method & path | Scope | Description |
|---|---|---|
| `GET /v1/me` | any | Current user, org, teams, effective scopes |
| `POST /v1/packets` | `packets:write` | Upload `{packet, expires_in_days?}`. Validates schema, hash/signature, org policy, server-side redaction re-scan; clamps expiry. `201 {id, hash, signed, signer_trusted, expires_at, url}` |
| `GET /v1/packets` | `packets:read` | List visible packets. Query: `to=me`, `author=me`, `repo`, `tag`, `status`, `q` (title), `limit` ≤ 200, `cursor` |
| `GET /v1/packets/:id` | `packets:read` | `{packet, meta}`; audited. `410` if revoked/expired/purged |
| `GET /v1/packets/:id/lineage` | `packets:read` | Ancestors (via `parent`) and children |
| `POST /v1/packets/:id/query` | `packets:read` | `{question, limit?}` → ranked fact/decision/pitfall hits |
| `POST /v1/packets/:id/revoke` | `packets:write` | Author or admin. Kills all links |
| `DELETE /v1/packets/:id` | `admin` | Hard delete (erasure); audit keeps the record |
| `POST /v1/packets/:id/links` | `packets:write` | `{expires_in_hours?, anonymous?, max_views?}` → `{id, url, token, expires_at}` |
| `DELETE /v1/links/:id` | `packets:write` | Revoke a link |
| `GET /v1/shared/:token` | link (+ auth unless anonymous) | Open a share link (JSON). `GET /s/:token` renders HTML |
| `GET/POST /v1/signing-keys`, `DELETE /v1/signing-keys/:id` | read / write | Org signing-key registry |
| `GET/POST /v1/api-keys`, `DELETE /v1/api-keys/:id` | self, or `admin` for others | Keys are shown once on creation |
| `GET/POST /v1/members`, `PATCH/DELETE /v1/members/:id` | `admin` | Deactivation revokes keys immediately |
| `GET/POST /v1/teams`, `POST /v1/teams/:id/members`, `DELETE /v1/teams/:id/members/:userId` | read / `admin` | |
| `GET/PUT /v1/org/policy` | read / `admin` | Org policy (see below); changes audited with before/after |
| `GET/POST /v1/webhooks`, `DELETE /v1/webhooks/:id` | `admin` | Events: `packet.created`, `packet.revoked`, `packet.deleted`, `link.created`; format `json` or `slack` |
| `GET /v1/audit` | `audit:read` | Filters: `since`, `until`, `action`, `actor_id`, `target_id`, `after_seq`, `limit` ≤ 1000 |
| `GET /v1/audit/verify` | `audit:read` | Recompute the org's hash chain → `{ok, checked, first_bad_seq}` |
| `/scim/v2/Users…` | `scim` | See [SSO & SCIM](sso-scim.md) |
| `GET /healthz`, `/readyz`, `/metrics` | none | Ops |

## Roles

| Role | Scopes |
|---|---|
| owner, admin | all (`packets:read`, `packets:write`, `admin`, `audit:read`, `scim`) |
| member | `packets:read`, `packets:write` |
| viewer | `packets:read` |
| auditor | `audit:read` |

An API key's scopes are intersected with its user's role at request time, so demoting a user immediately narrows
every key they hold.

## Org policy

```json
{
  "require_signature": false,
  "require_known_signer": false,
  "default_expiry_days": 30,
  "max_expiry_days": 90,
  "allowed_classifications": ["public", "internal", "confidential", "restricted"],
  "allow_anonymous_links": false,
  "max_link_hours": 336,
  "redaction": { "block_severity": "high", "custom_rules": [{ "id": "aws-account", "pattern": "\\b\\d{12}\\b", "severity": "medium" }], "disabled_rules": [], "allowlist": [], "entropy": true },
  "retention_days": null,
  "purge_after_expiry_days": 7,
  "audit_retention_days": 400,
  "sso": { "jit_provisioning": true, "default_role": "member", "require_sso_for_humans": false }
}
```

## Webhook signatures

Header `baton-signature: t=<unix>,v1=<hex>` where `v1 = HMAC-SHA256(secret, "<t>.<raw body>")`. Reject if `t` is
older than 5 minutes. Confidential/restricted packets are delivered without title or recipients.
