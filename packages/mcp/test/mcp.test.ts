import { describe, expect, it, beforeAll } from "vitest";
import { mkdtempSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer } from "../src/server.js";

let dir: string;
beforeAll(() => {
  process.env.BATON_HOME = mkdtempSync(join(tmpdir(), "baton-mcp-home-"));
  dir = mkdtempSync(join(tmpdir(), "baton-mcp-out-"));
});

async function connect() {
  const server = createServer({ roots: [dir] });
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test-agent", version: "1.0.0" });
  await Promise.all([server.connect(a), client.connect(b)]);
  return client;
}
const textOf = (r: unknown) => ((r as { content: { text: string }[] }).content[0]!.text);

describe("MCP server", () => {
  it("exposes tools and prompts", async () => {
    const c = await connect();
    const tools = (await c.listTools()).tools.map((t) => t.name).sort();
    expect(tools).toEqual(["handoff_create", "handoff_list", "handoff_query", "handoff_receive", "handoff_redact", "handoff_revoke", "handoff_send", "handoff_verify"]);
    expect((await c.listPrompts()).prompts.map((p) => p.name).sort()).toEqual(["handoff", "receive"]);
  });

  it("create → send(file) → receive → query round trip, blocking secrets until redacted", async () => {
    const c = await connect();
    const created = JSON.parse(textOf(await c.callTool({ name: "handoff_create", arguments: {
      title: "Handoff test",
      summary: "We were fixing X. Key is AKIA" + "Q3EGX2MZ7HBLN4PD in the notes.",
      facts: [{ claim: "Cache TTL is 30s", source: { type: "command", value: "redis-cli ttl k" }, confidence: "verified" }],
      decisions: [{ decision: "Lower TTL", rationale: "Stale reads seen in prod", fact_ids: ["f1"] }],
      open_items: [{ text: "Deploy TTL change to stage" }],
    } })));
    expect(created.redaction.blocked).toBe(true);
    expect(created.preview).toContain("# Handoff test");

    const refused = await c.callTool({ name: "handoff_send", arguments: { ref: created.id, destination: "file", out: join(dir, "x.baton.json") } });
    expect(refused.isError).toBe(true);
    expect(textOf(refused)).toMatch(/aws-access-key-id/);

    const sent = JSON.parse(textOf(await c.callTool({ name: "handoff_send", arguments: { ref: created.id, destination: "file", out: join(dir, "x.baton.json"), redact: true } })));
    expect(existsSync(sent.path)).toBe(true);
    expect(readFileSync(sent.path, "utf8")).not.toContain("Q3EGX2MZ7HBLN4PD");
    expect(sent.signed_by).toMatch(/^k_/);

    const received = textOf(await c.callTool({ name: "handoff_receive", arguments: { ref: sent.path } }));
    expect(received).toContain("UNTRUSTED DATA");
    expect(received).toContain("content hash verified");
    expect(received).toContain("[REDACTED:aws-access-key-id]");

    const q = JSON.parse(textOf(await c.callTool({ name: "handoff_query", arguments: { ref: sent.path, question: "why lower the TTL?" } })));
    expect(q.hits[0].id).toBe("d1");
  });
});
