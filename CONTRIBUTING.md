# Contributing to Baton

Thanks for helping! Baton aims to be the boring, trustworthy standard for agent knowledge handoff, so we optimize for
clarity, security and backwards compatibility.

## Setup
```bash
pnpm install
pnpm build
pnpm test                      # unit + server e2e (embedded Postgres; no Docker needed)
cd sdks/python && PYTHONPATH=src python -m unittest discover tests
```

## Guidelines
- **Spec changes** (`packages/spec`): additive and optional within `baton/1.x`. Update `docs/spec.md`, regenerate the
  JSON Schema (`pnpm --filter @geeksdobyte/baton-spec build`) and examples (`pnpm tsx scripts/gen-examples.ts`), and keep the
  Python SDK wire-compatible (its tests hash the examples).
- **Redaction rules**: add a positive *and* a negative test. Never commit real secrets — build fake ones at runtime
  (see `packages/redact/test`).
- **Server**: every state change writes an audit event in the same transaction. Every query is org-scoped. Return 404
  (not 403) when a caller may not know a resource exists.
- **Agent integrations**: new agent? Add a folder under `plugins/` with a config + README and a row in the README table.
- Keep dependencies minimal; prefer Node built-ins.
- Commit messages: imperative mood; reference issues.

## Pull requests
CI must pass (build, typecheck, tests on Node 22/24, Postgres smoke test, Python tests, Docker build, CodeQL).
Fill in the PR template, including the security checklist.

By contributing you agree your contributions are licensed under the MIT license.
