import { existsSync } from "node:fs";
import { BatonClient, parsePacketUrl, parseShareUrl } from "@geeksdobyte/baton-sdk";
import { parsePacket, type Packet } from "@geeksdobyte/baton-spec";
import { listLocal, loadConfig, readPacketFile } from "./store.js";

export interface Resolved {
  packet: Packet;
  origin: "file" | "local" | "server" | "link";
  location: string;
  /** Set when the server vouches that the signing key is registered to the packet's author. */
  signerTrustedAs?: string;
}

type Meta = { signer_trusted?: boolean; signed_by?: string | null; author?: { email: string } };
const vouch = (m: Meta | undefined) => (m?.signer_trusted && m.author ? `org-registered key of ${m.author.email}` : undefined);

/**
 * Resolve a reference to a packet:
 *  - a path to a .baton.json file
 *  - "last" (most recent local packet) or a packet id present in ~/.baton
 *  - a share link  https://baton.example.com/s/<token>
 *  - a packet URL  https://baton.example.com/p/hp_…  or a bare hp_… id on the configured server
 */
export async function resolvePacket(ref: string): Promise<Resolved> {
  const cfg = loadConfig();
  const ua = "baton-cli/0.1";
  const share = parseShareUrl(ref);
  if (share) {
    const sameServer = cfg.server && new URL(cfg.server).origin === new URL(share.baseUrl).origin;
    const client = new BatonClient({ baseUrl: share.baseUrl, token: sameServer ? cfg.api_key : undefined, userAgent: ua });
    const { packet, meta } = await client.openLink(share.token);
    return { packet: parsePacket(packet), origin: "link", location: ref, signerTrustedAs: vouch(meta as Meta) };
  }
  const url = parsePacketUrl(ref);
  if (url) {
    const client = new BatonClient({ baseUrl: url.baseUrl, token: cfg.api_key, userAgent: ua });
    const { packet, meta } = await client.getPacket(url.id);
    return { packet: parsePacket(packet), origin: "server", location: ref, signerTrustedAs: vouch(meta as Meta) };
  }
  if (existsSync(ref)) return { packet: readPacketFile(ref), origin: "file", location: ref };
  const local = listLocal();
  if (ref === "last" || ref === "latest") {
    const e = local[0];
    if (!e) throw new Error("No local packets yet (looked in ~/.baton/outbox and ~/.baton/inbox).");
    return { packet: readPacketFile(e.path), origin: "local", location: e.path };
  }
  const hit = local.find((e) => e.id === ref);
  if (hit) return { packet: readPacketFile(hit.path), origin: "local", location: hit.path };
  if (/^hp_[0-9A-Z]{26}$/.test(ref) && cfg.server) {
    const client = new BatonClient({ baseUrl: cfg.server, token: cfg.api_key, userAgent: ua });
    const { packet, meta } = await client.getPacket(ref);
    return { packet: parsePacket(packet), origin: "server", location: `${cfg.server}/p/${ref}`, signerTrustedAs: vouch(meta as Meta) };
  }
  throw new Error(`Could not resolve "${ref}" — expected a file path, "last", a packet id, or a Baton link.`);
}

export function serverClient(): BatonClient {
  const cfg = loadConfig();
  if (!cfg.server) throw new Error("No Baton server configured. Run `baton login --server <url>` or set BATON_SERVER.");
  if (!cfg.api_key) throw new Error("No API key configured. Run `baton login` or set BATON_API_KEY.");
  return new BatonClient({ baseUrl: cfg.server, token: cfg.api_key, userAgent: "baton-cli/0.1" });
}
