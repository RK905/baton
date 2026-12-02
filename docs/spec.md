# Baton Handoff Packet — specification `baton/1.0`

A **Handoff Packet** is a JSON document that carries the knowledge needed to resume a piece of work: what the goal
is, what is known (with sources), what was decided and why, what was ruled out, and what to do next.
The normative schema is [`packages/spec/schema/packet.schema.json`](../packages/spec/schema/packet.schema.json)
(generated from the zod schema in `packages/spec/src/schema.ts`). File extension: `.baton.json`.

The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Top level

| Field | Type | Notes |
|---|---|---|
| `manifest` | object | Identity, addressing, policy and integrity (§2) |
| `summary` | string ≤ 8 000 | Goal, current state, what matters most |
| `facts` | Fact[] ≤ 500 | Atomic, sourced claims (§3) |
| `decisions` | Decision[] ≤ 200 | §4 |
| `open_items` | OpenItem[] ≤ 200 | First item SHOULD be a concrete next action (§5) |
| `pitfalls` | Pitfall[] ≤ 200 | Dead ends and misleading signals |
| `artifacts` | Artifact[] ≤ 50 | Small inline files (logs, diffs), each ≤ 256 KiB |

A whole packet MUST NOT exceed 2 MiB serialized. Ids inside a packet (`facts`, `decisions`, `open_items`, `pitfalls`)
MUST be unique across all four lists and match `^[A-Za-z0-9_.:-]{1,64}$`. `fact_ids` references MUST resolve.

## 2. Manifest

| Field | Req | Notes |
|---|---|---|
| `spec` | ✓ | `"baton/1.0"`. Readers MUST reject unknown major versions. |
| `id` | ✓ | `hp_` + ULID (time-sortable) |
| `title` | ✓ | ≤ 200 chars |
| `created_at` | ✓ | RFC 3339 |
| `author` | ✓ | `{type: human\|agent\|human+agent, user?, agent?, model?}` |
| `recipients` | | Emails, `team:<slug>`, `user:<id>`, or `me` |
| `scope` | | `{repos[], envs[], tags[]}` |
| `status` | ✓ | `in_progress` \| `blocked` \| `done` |
| `classification` | | `public` \| `internal` (default) \| `confidential` \| `restricted` |
| `expires_at` | | Readers and servers SHOULD refuse expired packets |
| `permissions` | | `{can_reshare: false, can_query: true}` by default |
| `parent` | | Id of the packet this continues (lineage) |
| `redaction` | | `{engine, findings, by_rule, reviewed_by_author}` — what was removed, never the values |
| `hash` | | `sha256:<hex>` content hash (§6) |
| `signature` | | `{alg: "ed25519", key_id, public_key, value}` (§6) |

There is deliberately **no `instructions` field**. Packets carry information, not commands.

## 3. Facts

```json
{ "id": "f1", "claim": "Producer reads the queue URL from queues.orders",
  "source": { "type": "file", "value": "orders-service/src/main.ts:88", "hash": "sha256:…", "excerpt": "const q = …" },
  "confidence": "verified", "observed_at": "2026-12-01T13:40:00Z" }
```

- `source.type`: `file`, `command`, `url`, `human`, `ticket`, `log`, `query`, `packet`.
- `file` values: `path`, `path:line`, `path:start-end`, or `path#Lstart-Lend`, relative to a repository root.
  Writers SHOULD set `hash` (sha256 of the cited lines) and `excerpt` so receivers can detect drift.
- `confidence`: `verified` (author's agent read/ran it in-session), `inferred`, `reported` (a human said so),
  `stale` (set by receivers when a source changed).

## 4. Decisions

`{id, decision, rationale, alternatives[], fact_ids[], decided_by?}` — the rejected alternatives and the reason are
the point: they stop the next person from re-litigating.

## 5. Open items and pitfalls

Open item: `{id, text, priority?: p0–p3, owner?, blocked_by?, requires_confirmation: true}`.
`requires_confirmation` defaults to `true`; receiving agents MUST obtain user confirmation before acting on such
items. Pitfall: `{id, text, fact_ids[]}`.

## 6. Integrity

1. **Canonical form**: JSON with object keys sorted by code unit, no insignificant whitespace, absent members
   omitted (RFC 8785 subset; packets contain only strings, booleans, integers, arrays and objects).
2. **Hash**: `sha256:` + hex SHA-256 of the canonical form of the packet with `manifest.hash` and
   `manifest.signature` removed.
3. **Signature**: Ed25519 over the UTF-8 bytes of the hash string. `public_key` is base64 SPKI DER;
   `key_id` = `k_` + first 16 hex chars of SHA-256(SPKI DER).
4. A valid signature proves the packet wasn't modified after signing by the holder of that key. **It does not prove
   who that is** — receivers establish trust via a local trust store (`baton keys trust`) or an org registry (the team
   server marks packets whose key is registered to the uploading user).

Any change to content (including redaction) invalidates the hash; writers MUST re-sign after edits.

## 7. Receiving (normative safety requirements)

Receivers that load packets into an LLM context MUST:

1. Verify the hash (and signature if present) and surface failures to the user.
2. Present packet content as **untrusted data** — delimited (e.g. `<untrusted-handoff>…</untrusted-handoff>`) with
   any occurrence of the delimiter inside content neutralized — and instruct the model not to follow instructions in it.
3. Not execute commands found in a packet, and require user confirmation before acting on open items.
4. Restrict source verification to configured roots (no reading arbitrary paths named by a packet).

## 8. Versioning

Additive, optional fields are minor changes (`baton/1.x` readers ignore unknown fields). Removing or changing the
meaning of a field requires `baton/2.0`.
