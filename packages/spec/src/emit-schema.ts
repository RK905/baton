// Writes schema/packet.schema.json so non-TypeScript implementations can validate packets.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { Packet, SPEC_VERSION } from "./schema.js";

const out = join(dirname(fileURLToPath(import.meta.url)), "..", "schema");
mkdirSync(out, { recursive: true });
const schema = {
  $id: "https://github.com/RK905/baton/blob/main/packages/spec/schema/packet.schema.json",
  title: `Baton Handoff Packet (${SPEC_VERSION})`,
  ...z.toJSONSchema(Packet, { io: "input", unrepresentable: "any" }),
};
writeFileSync(join(out, "packet.schema.json"), JSON.stringify(schema, null, 2) + "\n");
