import { signPacket, verifyIntegrity, type Packet } from "@geeksdobyte/baton-spec";
import { redactPacket, scanPacket, type RedactionPolicy, type ScanReport } from "@geeksdobyte/baton-redact";
import { applyStaleness, verifySources, type SourceCheck } from "./sources.js";
import { renderForAgent } from "./render.js";
import { loadOrCreateKey, trustedKeys } from "./store.js";

export interface SealResult {
  packet: Packet;
  report: ScanReport;
  /** Findings that remain after auto-redaction (should be empty). */
  residual: ScanReport;
}

/**
 * Sender side: redact locally, then hash + sign. Nothing leaves the machine before this runs.
 * When `autoRedact` is false and the scan is blocking, the caller must stop and show findings.
 */
export function seal(packet: Packet, policy: RedactionPolicy, opts: { autoRedact?: boolean; sign?: boolean } = {}): SealResult {
  const scan = scanPacket(packet, policy);
  let out = packet;
  let report = scan;
  if (opts.autoRedact !== false && scan.findings.length) {
    const r = redactPacket(packet, policy);
    out = r.packet;
    report = { ...scan, blocked: false };
  } else if (!packet.manifest.redaction) {
    out = { ...packet, manifest: { ...packet.manifest, redaction: { engine: scan.engine, findings: 0, by_rule: {}, reviewed_by_author: false } } };
  }
  const residual = scanPacket(out, policy);
  if (opts.sign !== false) out = signPacket(out, loadOrCreateKey().privateKeyPem);
  return { packet: out, report, residual };
}

export interface OpenResult {
  packet: Packet;
  checks: SourceCheck[];
  integrity: ReturnType<typeof verifyIntegrity>;
  trustedAs?: string;
  forAgent: string;
}

/** Receiver side: integrity check, signer trust lookup, source re-verification, safe rendering. */
export function open(packet: Packet, roots: string[], extraTrust?: (keyId: string) => string | undefined): OpenResult {
  const integrity = verifyIntegrity(packet);
  const trustedAs = integrity.ok && integrity.signed ? (trustedKeys().get(integrity.keyId) ?? extraTrust?.(integrity.keyId)) : undefined;
  const checks = verifySources(packet, roots);
  const view = applyStaleness(packet, checks);
  return { packet: view, checks, integrity, trustedAs, forAgent: renderForAgent(view, checks, integrity, trustedAs) };
}
