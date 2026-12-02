# Architecture

```mermaid
flowchart TB
  subgraph Client["Developer machine / agent runtime"]
    AG[Agent: Claude Code · Cursor · Codex · Copilot · Gemini · custom] -- MCP stdio --> MCP["@geeksdobyte/baton-mcp"]
    CLI["@geeksdobyte/baton-cli"] --> CORE
    MCP --> CORE["@geeksdobyte/baton-core<br/>build · fingerprint · verify · render · query · store"]
    CORE --> RED["@geeksdobyte/baton-redact"]
    CORE --> SPEC["@geeksdobyte/baton-spec<br/>schema · canonical hash · ed25519"]
    CORE --> SDK["@geeksdobyte/baton-sdk"]
    CORE --- FS[("~/.baton<br/>keys · outbox · inbox · policy")]
  end
  SDK -- HTTPS bearer --> LB[Load balancer / ingress]
  PY[Python agents · baton-sdk] -- HTTPS --> LB
  IDP[OIDC IdP<br/>Okta · Entra · Google] -. JWKS .-> API
  IDP -- SCIM 2.0 --> LB
  LB --> API
  subgraph Server["Baton team server (stateless replicas)"]
    API["Hono API<br/>auth · RBAC · rate limit · policy · re-scan"] --> PG[("Postgres<br/>orgs · users · teams · keys · packets (AES-GCM) · links · audit chain")]
    API --> WH[Webhook dispatcher<br/>HMAC · SSRF guard]
    CRON[Retention CronJob] --> PG
  end
  WH --> SLACK[Slack · SIEM · ticketing]
```

## Principles

1. **Redact and sign at the edge.** Secrets are removed and the packet is signed on the author's machine. The server
   re-scans with org rules as a second line of defense and never needs plaintext secrets.
2. **Packets are data, never instructions.** Every receive path fences content as untrusted, neutralizes delimiter
   injection, and requires user confirmation before acting.
3. **Verifiable, not just readable.** Facts cite sources; file sources carry fingerprints so receivers can tell what
   drifted since capture.
4. **Vendor-neutral.** MCP + CLI + SDKs; no dependency on any single agent vendor.
5. **Stateless server, boring storage.** All state is in Postgres; replicas scale horizontally behind a load balancer.

## Server request path

`request-id → client IP (trust-proxy aware) → secure headers → body limit → authentication (API key hash lookup or
OIDC JWT via discovered JWKS) → rate limit → route → zod validation → authorization (scope + role + classification)
→ transaction { change + audit event } → webhooks after commit`.

## Data model (abridged)

| Table | Purpose |
|---|---|
| `orgs` | Tenant; `policy` JSONB; `audit_head`/`audit_seq` (chain tip, row-locked per write) |
| `users` | Org members; role; `external_id` from IdP/SCIM; `active` |
| `teams`, `team_members` | Recipient groups (`team:<slug>`) |
| `api_keys` | `sha256(key)` only, scopes, expiry, revocation, last use |
| `signing_keys` | Org registry of member ed25519 public keys |
| `packets` | Searchable metadata in clear; body AES-256-GCM with AAD `packet:<org>:<id>`; expiry/revocation/purge |
| `share_links` | `sha256(token)` only, expiry, max views, anonymous flag |
| `audit_events` | Append-only (trigger), per-org sequence + hash chain |
| `webhooks` | Target, events, encrypted signing secret |

## Scaling notes

- Replicas are stateless; scale on CPU (HPA in the Helm chart). Postgres is the only stateful dependency.
- Packet bodies are ≤ 2 MiB and encrypted per row; listing never decrypts.
- Audit writes serialize **per org** (row lock on `orgs`), not globally.
- Built-in rate limiting is per replica; for strict global limits, enforce at the gateway.
- Use a connection pooler (PgBouncer in transaction mode) above ~20 replicas.
