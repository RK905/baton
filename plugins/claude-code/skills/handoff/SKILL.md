---
name: handoff
description: Package the current session's knowledge into a Baton handoff packet (goal, sourced facts, decisions, pitfalls, next step) so another person or agent can resume without re-discovery. Use when the user says hand off, pass this on, write a handoff, end of shift, I'm going on PTO, save context for tomorrow, or /handoff.
---

# Writing a good Baton handoff

A handoff packet is **not a transcript**. It is the smallest set of checkable knowledge that lets someone else
continue in under two minutes. Quality bar: a fresh agent with only this packet can answer "what's going on,
what's known, what was ruled out, and what do I do next?" — and verify the important claims itself.

## 1. Summary (3–8 sentences)
Goal → current state → the one thing that matters most. Plain language. No narrative of how you got there.

## 2. Facts — atomic, sourced, honest
- One claim per fact. If it has "and", split it.
- Exactly one source each, as specific as possible:
  - `file`: `path/to/file.ts:88` or `path/to/file.ts:88-96` (relative to the repo root). Baton fingerprints the
    lines so the receiver can detect when they change.
  - `command`: the exact command you ran (no secrets in it).
  - `url`, `ticket` (`PROJ-123`), `log`, `query`, `human` (who told you).
- `confidence`:
  - `verified` — you read or ran it **in this session**.
  - `inferred` — your reasoning; say what it's based on.
  - `reported` — a human said so.
- Prefer 5–25 high-value facts over 80 trivial ones.

## 3. Decisions
What was decided, the alternatives rejected, and **why** — cite fact ids. This is what saves the next person from
re-litigating.

## 4. Open items
The first item **must be a concrete next action** ("Update the queue policy principal in
`infra/sqs/policy.tf:12` to the stage account and run `terraform plan`"), not "continue investigating".
Set `requires_confirmation: true` for anything that changes shared systems (deploys, infra, data, messages).

## 5. Pitfalls
Dead ends you already tried and signals that look right but aren't. These are often the most valuable lines.

## 6. Safety
- Never put secrets, tokens, passwords, private keys, connection strings or customer PII in any field. Refer to
  where they live ("the stage DB password in Vault at `kv/stage/orders`").
- Use `classification: confidential` for anything sensitive and address it to specific recipients.

## Flow
1. Call `handoff_create` with the fields above (`recipients` from the user's request; `repos`/`tags` when obvious;
   `model` = your model id).
2. Show the user the returned **preview** and **every redaction finding**. Ask for edits.
3. If findings are blocking, fix the content (preferred) or, with the user's OK, call `handoff_redact`.
4. On approval call `handoff_send`:
   - `destination: "server"` for teammates (returns a link), `"file"` for yourself or offline sharing.
   - `reviewed_by_author: true` only if the user actually reviewed it.
5. Reply with the link/path and the exact command the receiver should run: `/receive <link>`.
