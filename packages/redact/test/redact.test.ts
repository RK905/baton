import { describe, expect, it } from "vitest";
import { redactPacket, redactText, scanPacket, scanText } from "@geeksdobyte/baton-redact";
import { packetId, parsePacket, SPEC_VERSION } from "@geeksdobyte/baton-spec";

// Fake credentials assembled at runtime so this file never trips secret scanners itself.
const j = (...p: string[]) => p.join("");
const SECRETS: Record<string, string> = {
  "aws-access-key-id": j("AKIA", "Q3EGX2MZ7HBLN4PD"),
  "github-token": j("ghp_", "a".repeat(10), "B9c8D7e6F5g4H3i2J1k0LmNoPqRsTu"),
  "slack-token": j("xoxb-", "123456789012-", "abcdefABCDEF1234"),
  "stripe-key": j("sk_", "live_", "4eC39HqLyjWDarjtT1zdp7dc"),
  "anthropic-api-key": j("sk-ant-", "api03-", "x".repeat(10), "Y8z7W6v5U4t3S2r1Q0p9"),
  jwt: j("eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
  "connection-string": j("postgres://admin:", "hunter2pass", "@db.internal:5432/orders"),
  "private-key": j("-----BEGIN RSA ", "PRIVATE KEY-----\nMIIEow\n-----END RSA ", "PRIVATE KEY-----"),
  "password-assignment": j("password=", "Tr0ub4dor&3"),
  email: "jane.doe@acme-corp.com",
  "credit-card": "4111 1111 1111 1111",
};

describe("scanText detects", () => {
  for (const [rule, secret] of Object.entries(SECRETS)) {
    it(rule, () => {
      const f = scanText(`context before ${secret} context after`);
      expect(f.map((x) => x.rule)).toContain(rule);
      expect(f.every((x) => !x.preview.includes(secret))).toBe(true);
    });
  }
});

describe("scanText avoids false positives", () => {
  const CLEAN = [
    "Fixed in commit 3f2a9c1d7e8b6a5f4c3d2e1f0a9b8c7d6e5f4a3b — see PR #482.",
    "The lambda reads queues.orders from config at orders-service/src/main.ts:88",
    "UUID 550e8400-e29b-41d4-a716-446655440000 is the request id",
    "password=${DB_PASSWORD} is injected by the vault agent",
    "Contact noreply@example.com for the demo",
    "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "Run kubectl rollout restart deploy/orders -n stage and watch p99 latency",
  ];
  for (const t of CLEAN) it(t.slice(0, 40), () => expect(scanText(t).filter((f) => f.severity !== "low")).toEqual([]));
});

describe("redaction", () => {
  it("replaces only the secret part", () => {
    const t = `export AWS key ${SECRETS["aws-access-key-id"]} now`;
    expect(redactText(t, scanText(t))).toBe("export AWS key [REDACTED:aws-access-key-id] now");
  });

  it("honors custom rules, disabled rules and allowlists", () => {
    const policy = { custom_rules: [{ id: "acct", pattern: "\\b\\d{12}\\b", severity: "medium" as const }], disabled_rules: ["email"], allowlist: ["^000000000000$"] };
    const f = scanText("acct 123456789012 and 000000000000 owner jane@acme.io", "", policy);
    expect(f.map((x) => x.rule)).toEqual(["custom:acct"]);
  });

  it("redacts a whole packet, leaves ids/signature fields alone and blocks before redaction", () => {
    const p = parsePacket({
      manifest: { spec: SPEC_VERSION, id: packetId(), title: "t", created_at: new Date().toISOString(), author: { type: "agent" }, status: "done" },
      summary: `Use token ${SECRETS["github-token"]} to deploy`,
      facts: [{ id: "f1", claim: `db is ${SECRETS["connection-string"]}`, source: { type: "command", value: "cat .env" }, confidence: "verified" }],
      artifacts: [{ name: "env.txt", encoding: "base64", content: Buffer.from(`STRIPE=${SECRETS["stripe-key"]}`).toString("base64") }],
    });
    const scan = scanPacket(p);
    expect(scan.blocked).toBe(true);
    expect(Object.keys(scan.by_rule).sort()).toEqual(["connection-string", "github-token", "stripe-key"]);
    const { packet } = redactPacket(p);
    expect(JSON.stringify(packet)).not.toContain(SECRETS["github-token"]);
    expect(packet.summary).toContain("[REDACTED:github-token]");
    expect(Buffer.from(packet.artifacts[0]!.content, "base64").toString()).toBe("[REDACTED:binary-artifact]");
    expect(packet.manifest.id).toBe(p.manifest.id);
    expect(packet.manifest.redaction?.findings).toBe(3);
    expect(scanPacket(packet).blocked).toBe(false);
  });
});
