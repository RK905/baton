# SSO (OIDC) and SCIM provisioning

## OIDC

Baton validates bearer tokens issued by your IdP (signature via the issuer's discovered JWKS, `iss`, `aud`, expiry).
Required claims: `sub`, `email` (and `email_verified` must not be `false`).

```bash
BATON_OIDC_ISSUER=https://acme.okta.com/oauth2/default   # Entra: https://login.microsoftonline.com/<tenant>/v2.0
BATON_OIDC_AUDIENCE=api://baton
BATON_OIDC_ORG=acme
BATON_OIDC_GROUPS_CLAIM=groups
BATON_OIDC_ADMIN_GROUPS=baton-admins
BATON_OIDC_AUDITOR_GROUPS=security-audit
```

- First login JIT-provisions the user with `policy.sso.default_role` (or the mapped group role) unless
  `sso.jit_provisioning` is false. Group mapping is re-evaluated on every login (owners are never demoted by mapping).
- Deactivated users are rejected even with a valid IdP token.
- `sso.require_sso_for_humans: true` stops SSO users from minting personal API keys; admins can still issue
  service-account keys for CI and agents.

Agents and the CLI accept any bearer token, so you can use your IdP's device-code flow to obtain a token and export it
as `BATON_API_KEY`.

## SCIM 2.0

1. Create a SCIM token: `baton admin create-api-key okta-scim --scopes scim` (as an admin).
2. In your IdP's SCIM app: base URL `https://baton.acme.com/scim/v2`, auth "HTTP header / Bearer", token from step 1.
3. Enable *Create users*, *Update user attributes*, *Deactivate users*.

Supported: `GET /Users` (filters `userName eq`, `externalId eq`, `emails.value eq`; pagination), `GET /Users/:id`,
`POST /Users`, `PUT /Users/:id`, `PATCH /Users/:id` (`active`, `displayName`), `DELETE /Users/:id`,
`GET /ServiceProviderConfig`. Deprovisioning deactivates the user and **immediately revokes their API and signing
keys**; their packets and the audit trail are retained. Owners cannot be deprovisioned via SCIM.
Groups → teams sync is on the roadmap; manage teams via the API meanwhile.
