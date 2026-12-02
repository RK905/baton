// Regenerates examples/*.baton.json (signed with a throwaway key). Run: pnpm tsx scripts/gen-examples.ts
import { writeFileSync } from "node:fs";
import { buildPacket } from "../packages/core/src/index.js";
import { generateSigningKey, signPacket } from "../packages/spec/src/index.js";

const key = generateSigningKey();
const at = new Date("2026-12-01T14:03:00Z");

const examples = {
  "teammate-handoff": buildPacket({
    title: "Stage SQS sendMessage denied — root cause + fix",
    summary: "Producer lambdas on stage fail with AccessDenied on sqs:SendMessage. The root cause is the queue resource policy (it names the dev account as principal), not IAM on the lambda role. Two of three queue policies are fixed by hand; inventory-events remains, and the Terraform module may revert the manual fixes.",
    status: "in_progress",
    recipients: ["sam@example.com"],
    scope: { repos: ["orders-service", "infra-terraform"], envs: ["stage"], tags: ["sqs", "iam"] },
    author: { type: "human+agent", user: "alex@example.com", agent: "claude-code", model: "claude-opus-5-5" },
    facts: [
      { claim: "Queue policy for orders-stg-queue allows the dev account principal, not stage", source: { type: "command", value: "aws sqs get-queue-attributes --queue-url $ORDERS_STG_URL --attribute-names Policy" }, confidence: "verified" },
      { claim: "Producer lambda reads the queue URL from config key queues.orders", source: { type: "file", value: "orders-service/lambda/producer/main.ts:88" }, confidence: "verified" },
      { claim: "Lambda execution role already allows sqs:SendMessage on all three queues", source: { type: "command", value: "aws iam simulate-principal-policy --policy-source-arn <role> --action-names sqs:SendMessage" }, confidence: "verified" },
      { claim: "Queue policies are managed by the sqs module and will be re-applied on the next terraform apply", source: { type: "file", value: "infra-terraform/modules/sqs/policy.tf:12" }, confidence: "inferred" },
    ],
    decisions: [{ decision: "Fix the queue resource policy, not the lambda role", rationale: "The role already allows SendMessage; the deny comes from the resource policy principal.", alternatives: ["Widen the lambda IAM role", "Move producers to the dev account"], fact_ids: ["f1", "f3"] }],
    open_items: [
      { text: "Update the inventory-events queue policy principal to the stage account (same change as the other two)", priority: "p1", requires_confirmation: true },
      { text: "Change infra-terraform/modules/sqs/policy.tf so terraform apply does not revert the manual fixes", priority: "p1" },
    ],
    pitfalls: [{ text: "CloudTrail shows the lambda role as the principal, which makes it look like an IAM problem. It isn't — check the queue policy first.", fact_ids: ["f3"] }],
    expires_in_days: 30,
  }, { now: at }),

  "incident-shift-change": buildPacket({
    title: "INC-4821 checkout p99 latency — shift handoff 02:00 UTC",
    summary: "Checkout p99 rose from 400ms to 2.8s at 23:10 UTC. Mitigated to ~900ms by scaling the payments-adapter deployment from 6 to 12 replicas. Root cause not confirmed; leading hypothesis is connection-pool exhaustion toward the card processor after the 22:45 config deploy.",
    status: "blocked",
    classification: "confidential",
    recipients: ["team:sre-oncall"],
    scope: { repos: ["payments-adapter"], envs: ["prod"], tags: ["incident", "latency"] },
    author: { type: "human+agent", user: "priya@example.com", agent: "cursor" },
    facts: [
      { claim: "p99 latency jumped at 23:10 UTC, 25 minutes after config deploy #1182", source: { type: "url", value: "https://grafana.example.com/d/checkout?from=now-6h" }, confidence: "verified" },
      { claim: "Deploy #1182 lowered processor.pool.max from 200 to 50", source: { type: "ticket", value: "DEPLOY-1182" }, confidence: "verified" },
      { claim: "Database CPU and replication lag are normal throughout", source: { type: "query", value: "rds:checkout-prod CPUUtilization, ReplicaLag last 6h" }, confidence: "verified" },
      { claim: "Card processor status page reports no incident", source: { type: "human", value: "processor TAM on bridge call" }, confidence: "reported" },
    ],
    decisions: [{ decision: "Scale out instead of rolling back #1182 overnight", rationale: "#1182 also contains a PCI logging fix that compliance wants kept; scale-out restored acceptable latency.", alternatives: ["Full rollback of #1182"], fact_ids: ["f1", "f2"] }],
    open_items: [
      { text: "With payments lead approval, ship a config-only change restoring processor.pool.max=200 and watch p99 for 30 minutes", priority: "p0", owner: "next on-call", requires_confirmation: true },
      { text: "Scale payments-adapter back to 6 replicas once p99 < 500ms for 1h", priority: "p1", requires_confirmation: true },
      { text: "Write the incident timeline in INC-4821", priority: "p2", requires_confirmation: false },
    ],
    pitfalls: [
      { text: "Restarting pods only helps for ~10 minutes, then latency climbs again — don't burn time on rolling restarts." },
      { text: "The 'db slow query' alert fired at 23:20 but is a symptom (retries), not the cause.", fact_ids: ["f3"] },
    ],
    expires_in_days: 14,
  }, { now: at }),

  "offboarding": buildPacket({
    title: "Offboarding: billing-exporter ownership",
    summary: "billing-exporter turns usage events into nightly invoices for the finance warehouse. It is stable but has two sharp edges: the month-end backfill job and the currency-rounding rule agreed with finance. Ownership moves to the data-platform team.",
    status: "done",
    recipients: ["team:data-platform"],
    scope: { repos: ["billing-exporter"], tags: ["offboarding", "ownership"] },
    author: { type: "human+agent", user: "lee@example.com", agent: "claude-code" },
    facts: [
      { claim: "Nightly export runs at 01:30 UTC via the billing-export CronJob", source: { type: "file", value: "billing-exporter/deploy/cronjob.yaml:9" }, confidence: "verified" },
      { claim: "Amounts are rounded half-even per line item, never per invoice (finance requirement)", source: { type: "ticket", value: "FIN-212" }, confidence: "verified" },
      { claim: "Month-end backfill must run with --no-dedupe or invoices double-count credits", source: { type: "file", value: "billing-exporter/README.md:41" }, confidence: "verified" },
    ],
    decisions: [{ decision: "Keep rounding per line item", rationale: "Matches the ERP's reconciliation; per-invoice rounding caused 1-cent mismatches.", alternatives: ["Round per invoice"], fact_ids: ["f2"] }],
    open_items: [{ text: "Add data-platform on-call to the billing-exporter PagerDuty service", requires_confirmation: false }],
    pitfalls: [{ text: "The staging warehouse has no FX table; currency tests only pass against prod snapshots." }],
  }, { now: at }),
};

for (const [name, p] of Object.entries(examples)) {
  writeFileSync(new URL(`../examples/${name}.baton.json`, import.meta.url), JSON.stringify(signPacket(p, key.privateKeyPem), null, 2) + "\n");
}
console.log(`wrote ${Object.keys(examples).length} examples signed by ${key.keyId}`);
