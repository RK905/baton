#!/usr/bin/env node
import { Command, Option } from "commander";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  buildPacket,
  listLocal,
  loadConfig,
  loadOrCreateKey,
  loadPolicy,
  open,
  queryPacket,
  renderMarkdown,
  resolvePacket,
  saveConfig,
  seal,
  serverClient,
  trustKey,
  writePacket,
  type DraftInput,
} from "@geeksdobyte/baton-core";
import { redactPacket, scanPacket, type ScanReport } from "@geeksdobyte/baton-redact";
import { BatonClient, type Role, type Scope } from "@geeksdobyte/baton-sdk";
import { parsePacket, verifyIntegrity, PacketValidationError } from "@geeksdobyte/baton-spec";

const VERSION = "0.1.0";
const program = new Command();
const roots = () => [process.cwd(), ...(process.env.BATON_ROOTS ?? "").split(":").filter(Boolean)];
const out = (v: unknown) => console.log(typeof v === "string" ? v : JSON.stringify(v, null, 2));

function printFindings(r: ScanReport) {
  if (!r.findings.length) return console.error("redaction: no findings");
  console.error(`redaction: ${r.findings.length} finding(s)${r.blocked ? " — BLOCKING" : ""}`);
  for (const f of r.findings) console.error(`  [${f.severity}] ${f.rule} at ${f.path} ${f.preview}`);
}

const collect = (v: string, prev: string[] = []) => [...prev, v];

/** "claim | file:src/a.ts:12" or "claim | command:kubectl get pods" or "claim" (inferred, human). */
function parseFactFlag(s: string, i: number) {
  const [claim, src] = s.split(/\s+\|\s+/, 2);
  if (!src) return { id: `f${i + 1}`, claim: claim!.trim(), source: { type: "human" as const, value: loadConfig().user ?? "author" }, confidence: "reported" as const };
  const m = src.match(/^(file|command|url|human|ticket|log|query|packet):(.*)$/);
  const source = m ? { type: m[1] as "file", value: m[2]!.trim() } : { type: "file" as const, value: src.trim() };
  return { id: `f${i + 1}`, claim: claim!.trim(), source, confidence: "verified" as const };
}

program.name("baton").description("Pass the context, not the chat log. Secure, verifiable handoff packets for AI agents and teams.").version(VERSION);

program
  .command("init")
  .description("Create your signing key and local config (~/.baton)")
  .option("--user <name>", "identity stamped on packets you author (e.g. your email)")
  .action((o) => {
    const k = loadOrCreateKey();
    if (o.user) saveConfig({ user: o.user });
    console.error(k.created ? "Created ed25519 signing key." : "Signing key already exists.");
    out({ key_id: k.keyId, public_key: k.publicKey, user: o.user ?? loadConfig().user ?? null });
  });

program
  .command("create")
  .description("Create a draft packet from a JSON draft file or flags (written to ~/.baton/outbox)")
  .option("-f, --file <path>", "JSON draft (same shape as the MCP handoff_create input); '-' for stdin")
  .option("-t, --title <title>")
  .option("-s, --summary <text>")
  .option("--fact <claim | type:source>", "repeatable", collect)
  .option("--next <text>", "open item; repeatable, first is the next action", collect)
  .option("--pitfall <text>", "repeatable", collect)
  .option("--to <recipient>", "repeatable: email, team:<slug>, or me", collect)
  .option("--repo <repo>", "repeatable", collect)
  .option("--tag <tag>", "repeatable", collect)
  .addOption(new Option("--status <status>").choices(["in_progress", "blocked", "done"]))
  .addOption(new Option("--classification <c>").choices(["public", "internal", "confidential", "restricted"]))
  .option("--parent <id>")
  .option("--expires <days>", "expiry in days", (v) => Number(v))
  .action((o) => {
    let draft: DraftInput;
    if (o.file) {
      draft = JSON.parse(o.file === "-" ? readFileSync(0, "utf8") : readFileSync(o.file, "utf8"));
    } else {
      if (!o.title || !o.summary) throw new Error("--title and --summary are required without --file");
      draft = {
        title: o.title,
        summary: o.summary,
        facts: (o.fact ?? []).map(parseFactFlag),
        open_items: o.next ?? [],
        pitfalls: o.pitfall ?? [],
        recipients: o.to,
        scope: { repos: o.repo, tags: o.tag },
        status: o.status,
        classification: o.classification,
        parent: o.parent,
      };
    }
    const cfg = loadConfig();
    draft.expires_in_days ??= o.expires ?? cfg.default_expiry_days;
    draft.author ??= { type: "human", user: cfg.user, agent: "baton-cli" };
    const p = buildPacket(draft, { cwd: process.cwd() });
    const path = writePacket(p);
    printFindings(scanPacket(p, loadPolicy()));
    console.error(`draft: ${path}`);
    out(p.manifest.id);
  });

program
  .command("show <ref>")
  .description("Render a packet as Markdown (with source re-check)")
  .option("--json", "print raw packet JSON")
  .action(async (ref, o) => {
    const r = await resolvePacket(ref);
    if (o.json) return out(r.packet);
    const x = open(r.packet, roots(), () => r.signerTrustedAs);
    out(renderMarkdown(x.packet, x.checks));
  });

program
  .command("scan <ref>")
  .description("Scan a packet for secrets/PII (exit 2 if blocking)")
  .action(async (ref) => {
    const r = await resolvePacket(ref);
    const rep = scanPacket(r.packet, loadPolicy());
    printFindings(rep);
    process.exitCode = rep.blocked ? 2 : 0;
  });

program
  .command("redact <ref>")
  .description("Mask all findings in a local draft")
  .action(async (ref) => {
    const r = await resolvePacket(ref);
    const { packet, report } = redactPacket(r.packet, loadPolicy());
    printFindings(report);
    out(writePacket(packet));
  });

program
  .command("send <ref>")
  .description("Redact, hash, sign and deliver a packet")
  .addOption(new Option("--to <dest>", "destination").choices(["file", "server"]).default("file"))
  .option("-o, --out <path>", "output path for --to file")
  .option("--redact", "auto-mask findings instead of refusing")
  .option("--no-link", "do not create a share link (server)")
  .option("--link-hours <n>", "share link lifetime", (v) => Number(v))
  .option("--anonymous", "share link works without signing in (if org policy allows)")
  .action(async (ref, o) => {
    const r = await resolvePacket(ref);
    const policy = loadPolicy();
    const pre = scanPacket(r.packet, policy);
    if (pre.blocked && !o.redact) {
      printFindings(pre);
      console.error("Refusing to send. Fix the draft or re-run with --redact.");
      process.exitCode = 2;
      return;
    }
    const sealed = seal(r.packet, policy, { autoRedact: true });
    writePacket(sealed.packet);
    if (sealed.report.findings.length) printFindings(sealed.report);
    if (o.to === "file") {
      const path = resolve(o.out ?? `${sealed.packet.manifest.id}.baton.json`);
      writeFileSync(path, JSON.stringify(sealed.packet, null, 2) + "\n", { mode: 0o600 });
      return out({ id: sealed.packet.manifest.id, path, hash: sealed.packet.manifest.hash, signed_by: sealed.packet.manifest.signature?.key_id });
    }
    const c = serverClient();
    const up = await c.uploadPacket(sealed.packet);
    const link = o.link ? await c.createLink(up.id, { expires_in_hours: o.linkHours, anonymous: o.anonymous }) : null;
    out({ ...up, link: link?.url ?? null });
  });

program
  .command("receive <ref>")
  .description("Fetch + verify a packet and print it for an agent (fenced as untrusted data)")
  .option("--human", "print plain Markdown instead of the agent-fenced form")
  .action(async (ref, o) => {
    const r = await resolvePacket(ref);
    if (r.origin !== "local") writePacket(r.packet, "inbox");
    const x = open(r.packet, roots(), () => r.signerTrustedAs);
    out(o.human ? renderMarkdown(x.packet, x.checks) : x.forAgent);
    if (!x.integrity.ok) process.exitCode = 3;
  });

program
  .command("verify <ref>")
  .description("Verify hash/signature and re-check sources (exit 3 integrity failure, 4 stale with --strict)")
  .option("--strict", "fail when any source changed or is missing")
  .option("--require-signature", "fail when the packet is unsigned")
  .action(async (ref, o) => {
    const r = await resolvePacket(ref);
    const x = open(r.packet, roots(), () => r.signerTrustedAs);
    out({ id: r.packet.manifest.id, integrity: x.integrity, signer_trusted_as: x.trustedAs ?? null, sources: x.checks });
    if (!x.integrity.ok) process.exitCode = 3;
    else if (o.requireSignature && !x.integrity.signed) process.exitCode = 3;
    else if (o.strict && x.checks.some((c) => c.status === "changed" || c.status === "missing")) process.exitCode = 4;
  });

program
  .command("validate <file>")
  .description("Validate a packet file against the spec (for CI)")
  .action((file) => {
    try {
      const p = parsePacket(JSON.parse(readFileSync(file, "utf8")));
      const i = verifyIntegrity(p);
      if (!i.ok) throw new Error(i.reason);
      out({ ok: true, id: p.manifest.id, signed: i.signed });
    } catch (e) {
      console.error(e instanceof PacketValidationError || e instanceof Error ? e.message : String(e));
      process.exitCode = 1;
    }
  });

program
  .command("query <ref> <question...>")
  .description("Find the facts/decisions/pitfalls that answer a question")
  .action(async (ref, q: string[]) => {
    const r = await resolvePacket(ref);
    out(queryPacket(r.packet, q.join(" ")));
  });

program
  .command("ls")
  .description("List packets")
  .option("--server", "list packets on the server instead of local ones")
  .option("--to-me", "server: only packets addressed to me or my teams")
  .option("--repo <repo>")
  .option("--tag <tag>")
  .option("-q, --query <text>")
  .action(async (o) => {
    if (!o.server) {
      for (const e of listLocal()) console.log(`${e.id}  ${e.box.padEnd(6)}  ${e.status.padEnd(11)}  ${e.title}`);
      return;
    }
    const { packets } = await serverClient().listPackets({ to: o.toMe ? "me" : undefined, repo: o.repo, tag: o.tag, q: o.query });
    for (const p of packets) console.log(`${p.id}  ${p.status.padEnd(11)}  ${p.author.email.padEnd(28)}  ${p.title}${p.revoked_at ? "  (revoked)" : ""}`);
  });

program
  .command("login")
  .description("Configure the team server and API key")
  .requiredOption("--server <url>")
  .option("--api-key <key>", "or set BATON_API_KEY (preferred: keeps the key out of shell history)")
  .option("--register-key", "register your signing public key with the org")
  .action(async (o) => {
    const key = o.apiKey ?? process.env.BATON_API_KEY;
    if (!key) throw new Error("Provide --api-key or BATON_API_KEY");
    const c = new BatonClient({ baseUrl: o.server, token: key });
    const me = await c.me();
    saveConfig({ server: o.server, ...(o.apiKey ? { api_key: o.apiKey } : {}), user: me.user.email });
    if (o.registerKey) {
      const k = loadOrCreateKey();
      await c.registerSigningKey(k.publicKey, `baton-cli ${new Date().toISOString().slice(0, 10)}`).catch((e) => console.error(`key registration: ${e.message}`));
    }
    out({ ok: true, org: me.org.slug, user: me.user.email, role: me.user.role, scopes: me.scopes });
  });

program
  .command("link <id>")
  .description("Create a share link for a server packet")
  .option("--hours <n>", "lifetime", (v) => Number(v))
  .option("--anonymous", "no sign-in required (if org policy allows)")
  .option("--max-views <n>", "", (v) => Number(v))
  .action(async (id, o) => out(await serverClient().createLink(id, { expires_in_hours: o.hours, anonymous: o.anonymous, max_views: o.maxViews })));

program
  .command("revoke <id>")
  .description("Revoke a server packet (links stop working)")
  .option("--reason <text>")
  .action(async (id, o) => out(await serverClient().revokePacket(id, o.reason)));

const keys = program.command("keys").description("Signing keys and local trust store");
keys.command("show").action(() => {
  const k = loadOrCreateKey();
  out({ key_id: k.keyId, public_key: k.publicKey });
});
keys
  .command("trust <publicKey>")
  .requiredOption("--label <who>", "who this key belongs to")
  .action((pk, o) => out({ trusted: trustKey(pk, o.label), label: o.label }));
keys.command("register").description("Register your public key with the org server").option("--label <label>").action(async (o) => {
  const k = loadOrCreateKey();
  out(await serverClient().registerSigningKey(k.publicKey, o.label));
});

// ── org administration (requires admin/auditor scopes) ──────────────────
const admin = program.command("admin").description("Org administration on the team server");
admin.command("members").action(async () => out((await serverClient().listMembers()).members));
admin
  .command("add-member <email>")
  .addOption(new Option("--role <role>").choices(["owner", "admin", "member", "viewer", "auditor"]).default("member"))
  .option("--name <name>")
  .action(async (email, o) => out(await serverClient().addMember({ email, role: o.role as Role, name: o.name })));
admin
  .command("set-role <userId> <role>")
  .action(async (id, role) => out(await serverClient().updateMember(id, { role: role as Role })));
admin.command("deactivate <userId>").description("Disable a member and revoke their API keys").action(async (id) => out(await serverClient().updateMember(id, { active: false })));
admin.command("teams").action(async () => out((await serverClient().listTeams()).teams));
admin.command("create-team <slug>").option("--name <name>").action(async (slug, o) => out(await serverClient().createTeam({ slug, name: o.name })));
admin.command("add-to-team <teamId> <userId>").action(async (t, u) => out(await serverClient().addTeamMember(t, u)));
admin.command("policy").description("Show org policy").action(async () => out((await serverClient().getPolicy()).policy));
admin.command("set-policy <file>").description("Replace org policy from a JSON file").action(async (f) => out(await serverClient().updatePolicy(JSON.parse(readFileSync(f, "utf8")))));
admin
  .command("create-api-key <name>")
  .option("--scopes <list>", "comma-separated: packets:read,packets:write,admin,audit:read,scim", "packets:read,packets:write")
  .option("--days <n>", "expiry in days", (v) => Number(v))
  .option("--user <id>", "issue for another user (admin)")
  .action(async (name, o) => out(await serverClient().createApiKey({ name, scopes: o.scopes.split(",") as Scope[], expires_in_days: o.days, user_id: o.user })));
admin.command("api-keys").action(async () => out((await serverClient().listApiKeys()).keys));
admin.command("revoke-api-key <id>").action(async (id) => out(await serverClient().revokeApiKey(id)));
admin
  .command("audit")
  .description("Print audit events as NDJSON (pipe into your SIEM)")
  .option("--since <iso>")
  .option("--action <action>")
  .option("--all", "page through everything")
  .action(async (o) => {
    let after: number | undefined;
    do {
      const r = await serverClient().audit({ since: o.since, action: o.action, after_seq: after, limit: 500 });
      for (const e of r.events) console.log(JSON.stringify(e));
      after = r.next_after_seq ?? undefined;
    } while (o.all && after !== undefined);
  });
admin.command("audit-verify").description("Verify the tamper-evident audit hash chain").action(async () => {
  const r = await serverClient().verifyAudit();
  out(r);
  if (!r.ok) process.exitCode = 5;
});

program.parseAsync().catch((e) => {
  console.error(`baton: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
});
