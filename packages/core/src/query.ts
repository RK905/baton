import type { Packet } from "@geeksdobyte/baton-spec";

export interface Hit {
  kind: "fact" | "decision" | "pitfall" | "open_item" | "summary";
  id: string;
  text: string;
  score: number;
}

const STOP = new Set("a an and are as at be but by did do does for from how i in is it of on or so that the this to was we what when where which who why will with you".split(" "));

export function tokenize(s: string): string[] {
  return s.toLowerCase().split(/[^a-z0-9_.-]+/).filter((t) => t.length > 1 && !STOP.has(t));
}

/**
 * Lexical BM25-style retrieval over a single packet. Deterministic, offline, model-free:
 * the calling agent answers the question from the returned, id-cited snippets.
 */
export function queryPacket(p: Packet, question: string, limit = 8): Hit[] {
  const docs: Omit<Hit, "score">[] = [
    { kind: "summary", id: "summary", text: p.summary },
    ...p.facts.map((f) => ({ kind: "fact" as const, id: f.id, text: `${f.claim} [${f.source.type}: ${f.source.value}] (${f.confidence})` })),
    ...p.decisions.map((d) => ({ kind: "decision" as const, id: d.id, text: `${d.decision}. Why: ${d.rationale}${d.alternatives.length ? `. Rejected: ${d.alternatives.join("; ")}` : ""}` })),
    ...p.pitfalls.map((x) => ({ kind: "pitfall" as const, id: x.id, text: x.text })),
    ...p.open_items.map((o) => ({ kind: "open_item" as const, id: o.id, text: o.text })),
  ];
  const q = [...new Set(tokenize(question))];
  if (!q.length) return [];
  const toks = docs.map((d) => tokenize(d.text));
  const avg = toks.reduce((a, t) => a + t.length, 0) / Math.max(1, toks.length);
  const df = new Map(q.map((t) => [t, toks.filter((d) => d.includes(t)).length]));
  const N = docs.length;
  const k1 = 1.2, b = 0.75;
  const hits = docs.map((d, i) => {
    const t = toks[i]!;
    let score = 0;
    for (const term of q) {
      const tf = t.filter((x) => x === term).length;
      if (!tf) continue;
      const n = df.get(term) ?? 0;
      const idf = Math.log(1 + (N - n + 0.5) / (n + 0.5));
      score += idf * ((tf * (k1 + 1)) / (tf + k1 * (1 - b + (b * t.length) / avg)));
    }
    // "why" questions are usually answered by decisions; "tried"/"failed" by pitfalls.
    if (/\bwhy\b/i.test(question) && d.kind === "decision") score *= 1.3;
    if (/\b(tried|fail|didn'?t work|dead end)\b/i.test(question) && d.kind === "pitfall") score *= 1.3;
    return { ...d, score: Math.round(score * 1000) / 1000 };
  });
  return hits.filter((h) => h.score > 0).sort((a, b) => b.score - a.score).slice(0, limit);
}
