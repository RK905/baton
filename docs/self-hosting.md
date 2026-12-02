# Self-hosting the Baton team server

## Requirements
- Postgres 14+ (managed is fine: RDS, Cloud SQL, Azure Database, Neon, Supabase)
- A 32-byte encryption key from your secret manager / KMS
- TLS termination in front (ingress, ALB, Cloudflare)

## Docker Compose (evaluation)

```bash
echo "BATON_ENCRYPTION_KEYS=k1:$(openssl rand -base64 32)" > .env
docker compose up -d
docker compose run --rm baton bootstrap --slug acme --name "Acme" --email you@acme.com
```

## Kubernetes (Helm)

```bash
kubectl create secret generic baton-secrets \
  --from-literal=DATABASE_URL='postgres://baton:…@db:5432/baton' \
  --from-literal=BATON_ENCRYPTION_KEYS="k1:$(openssl rand -base64 32)"
helm install baton deploy/helm/baton --set publicUrl=https://baton.acme.com --set ingress.enabled=true --set ingress.host=baton.acme.com
kubectl run baton-bootstrap --rm -it --restart=Never --image=ghcr.io/rk905/baton-server:0.1.0 \
  --overrides='{"spec":{"containers":[{"name":"b","image":"ghcr.io/rk905/baton-server:0.1.0","args":["bootstrap","--slug","acme","--email","you@acme.com"],"envFrom":[{"secretRef":{"name":"baton-secrets"}}]}]}}'
```

The chart runs migrations as a pre-upgrade hook, retention as a CronJob, and pods as non-root with a read-only root
filesystem, all capabilities dropped and a RuntimeDefault seccomp profile.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | `memory://` | `postgres://…` in production; `pglite://<dir>` for single-node dev |
| `DATABASE_SSL` | `false` | Verify TLS to Postgres |
| `DATABASE_POOL_MAX` | `10` | Connections per replica |
| `BATON_PUBLIC_URL` | `http://localhost:8080` | Base URL for links (must be https in production) |
| `BATON_ENCRYPTION_KEYS` | — (required in prod) | `kid:base64key[,kid2:key2…]`; first is used for new writes |
| `BATON_OIDC_ISSUER` / `_AUDIENCE` / `_ORG` | — | Enable SSO; see [SSO & SCIM](sso-scim.md) |
| `BATON_OIDC_JWKS_URL` | discovered | Override JWKS location |
| `BATON_OIDC_GROUPS_CLAIM` | `groups` | Claim with group names |
| `BATON_OIDC_ADMIN_GROUPS` / `_AUDITOR_GROUPS` | — | Comma-separated group → role mapping |
| `BATON_RATE_LIMIT_RPM` | `600` | Per key/user/IP per replica; `0` disables |
| `BATON_TRUST_PROXY` | `false` | Use `X-Forwarded-For` for client IPs (only behind a trusted proxy) |
| `BATON_SWEEP_INTERVAL_MIN` | `60` | In-process retention sweep; `0` when using the CronJob |
| `BATON_ALLOW_PRIVATE_WEBHOOKS` | `false` | Allow webhooks to private IPs / http (internal-only deployments) |
| `BATON_METRICS` | `true` | Expose `/metrics` (restrict at the ingress) |
| `BATON_MAX_BODY_BYTES` | `3145728` | Request body limit |
| `LOG_LEVEL` | `info` | pino level |

Commands: `baton-server serve | migrate | bootstrap | sweep | version`.

## Key rotation

1. Add a new key first in the list: `BATON_ENCRYPTION_KEYS=k2:<new>,k1:<old>` and roll out. New writes use `k2`;
   existing rows still decrypt with `k1`.
2. Re-encryption of old rows is optional (rows are crypto-shredded by retention anyway). Remove `k1` only after all
   rows with `enc_kid = 'k1'` are purged or re-written.

API keys: create a replacement, deploy it, revoke the old one (`DELETE /v1/api-keys/:id`). Signing keys: register the
new public key, then revoke the old.

## Backups and DR

Back up Postgres with your standard tooling (PITR recommended). Backups contain ciphertext bodies; store encryption
keys separately so a backup leak alone does not expose packet content. Test restores quarterly and record them as
SOC 2 evidence.

## Observability

- `/healthz` (liveness), `/readyz` (DB reachable), `/metrics` (Prometheus text).
- JSON logs to stdout with `req_id`, `org`, `user`, status and latency; authorization headers and share-link tokens
  are scrubbed.
- Ship audit events to your SIEM with `baton admin audit --all` (NDJSON) on a schedule, or poll `GET /v1/audit?after_seq=`.
