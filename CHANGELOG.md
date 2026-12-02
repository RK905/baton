# Changelog

## 0.1.0 — 2026-12-01
Initial open-source release. Published to npm as `@geeksdobyte/baton-{spec,redact,sdk,core,mcp,cli}`.
- Packet spec `baton/1.0` (zod + JSON Schema), canonical hashing, Ed25519 signatures
- Local redaction engine (secrets, PII, entropy, org custom rules)
- MCP server (8 tools, 2 prompts, packet resources) and `baton` CLI
- Claude Code plugin + configs for Claude Desktop, Cursor, VS Code Copilot, Windsurf, Codex CLI, Gemini CLI, Zed
- Team server: multi-tenant orgs, RBAC, teams, API keys, OIDC SSO with JIT + group mapping, SCIM 2.0, classification
  ACLs, share links, encryption at rest, hash-chained audit log, retention, webhooks, rate limiting, metrics
- TypeScript and Python SDKs; Docker image, Compose file and Helm chart
