# SOC 2 control mapping

This maps Baton team-server features to the AICPA Trust Services Criteria (2017, revised points of focus 2022) so you
can reference them in your system description and control matrix. **Baton supports SOC 2 controls; it does not make
a deployment compliant by itself.** Organizational controls (HR, vendor management, change management, incident
response, risk assessment) remain yours.

Legend: **P** = provided by Baton, **S** = Baton supports; you operate it, **C** = customer responsibility.

## Common Criteria (Security)

| TSC | Control objective | Baton feature | Evidence you can collect | Type |
|---|---|---|---|---|
| CC6.1 | Logical access restricted to authorized users | API keys (hashed, scoped, expiring), OIDC SSO, RBAC roles, scope∩role enforcement, org isolation, classification ACLs | `GET /v1/members`, `GET /v1/api-keys`, policy export, test results | P |
| CC6.1 | Encryption of data at rest | AES-256-GCM per-packet envelope encryption with key ids and rotation; secrets for webhooks encrypted | Config, key-rotation runbook, DB column inspection | P/S |
| CC6.2 | Registration and authorization of new users | Admin-only member creation, SCIM provisioning, JIT with default least-privilege role | Audit events `member.add`, `scim.user.create`, `user.jit_provisioned` | P |
| CC6.3 | Role-based access; removal on termination | Roles, group→role mapping, SCIM deprovision and member deactivation revoke all keys in the same transaction | Audit `scim.user.deactivate`, `member.deactivate`; key list shows `revoked_at` | P |
| CC6.6 | Protection against threats from outside system boundaries | TLS (at ingress), rate limiting, body limits, strict security headers/CSP, SSRF guard on webhooks, NetworkPolicy in Helm | Helm values, header scans, pen-test reports | P/S |
| CC6.7 | Restrict transmission of confidential information | Edge redaction before upload, server re-scan, confidential classification, org-only links, anonymous links policy-gated, link expiry/max views, revocation | Policy export, `link.*` audit events | P |
| CC6.8 | Prevent unauthorized or malicious software | Signed packets, integrity verification, prompt-injection fencing on receive, CodeQL, Dependabot, SBOM/provenance | CI logs, attestations | P/S |
| CC7.1 | Detect configuration changes / vulnerabilities | `policy.update` audited with before/after; Dependabot; CodeQL | Audit export, GitHub security tab | P/S |
| CC7.2 | Monitor system components for anomalies | Structured logs (request id, actor, org, status, latency), `/metrics`, audit stream to SIEM | SIEM dashboards/alerts | S |
| CC7.3–7.4 | Evaluate and respond to security events | Packet revoke, link revoke, key revoke, member deactivate, hard delete — all immediate and audited | Incident tickets referencing audit events | S |
| CC7.5 | Recover from incidents | Stateless replicas, Postgres PITR backups, documented restore | Restore test records | C/S |
| CC8.1 | Change management | Versioned migrations with advisory locks, PR template with security checklist, CI gates | PR history, CI runs | S |
| CC4.1 / CC7.2 | Monitoring of controls | Tamper-evident audit chain + `/v1/audit/verify` | Scheduled verify job output | P |
| CC2.1 | Information to support internal control | Complete audit trail: who created/read/queried/shared/revoked what, from where (IP, UA, request id) | Audit export | P |

## Confidentiality (C1)

| TSC | Objective | Baton feature | Type |
|---|---|---|---|
| C1.1 | Identify and maintain confidential information | Packet classification, recipients/teams ACL, redaction reports in manifest | P |
| C1.2 | Dispose of confidential information | Expiry, `purge_after_expiry_days`, `retention_days` crypto-shredding, admin hard delete (erasure), audit retention | P |

## Availability (A1) — if in scope

| TSC | Objective | Baton feature | Type |
|---|---|---|---|
| A1.1 | Capacity management | HPA, PDB, stateless scaling, metrics | S |
| A1.2 | Backup and recovery | Postgres-only state; ciphertext backups with separately stored keys | C/S |

## Privacy notes (if Privacy TSC or GDPR applies)
- Packets SHOULD NOT contain personal data; email/phone/card/SSN detectors flag it.
- Right to erasure: `DELETE /v1/packets/:id` (admin) removes content; the audit log retains only identifiers.
- Data minimization: listing endpoints never decrypt bodies; webhooks omit titles of confidential packets.

## Suggested recurring evidence jobs
- Daily: `baton admin audit-verify` (alert on failure) and `baton admin audit --since <yesterday>` → SIEM/WORM bucket.
- Quarterly: access review from `baton admin members` + `baton admin api-keys`; restore test; key-rotation drill.
