import { Hono } from "hono";
import type { Packet } from "@geeksdobyte/baton-spec";
import { HttpError, type AppEnv } from "../auth.js";
import type { Deps } from "../deps.js";
import { openShareLink, summary } from "./packets.js";

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

const CSS = `
:root{--ink:#0F1115;--paper:#F7F6F2;--signal:#FF6A2B;--ok:#2FA36B;--stale:#D9A21B;--muted:#6b6f76;--line:#e4e2dc;--card:#fff}
@media (prefers-color-scheme:dark){:root{--ink:#ECEBE7;--paper:#0F1115;--muted:#9aa0a6;--line:#262a31;--card:#161a20}}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:860px;margin:0 auto;padding:32px 20px 64px}
header .brand{font-weight:700;letter-spacing:.02em;color:var(--signal);font-size:13px;text-transform:uppercase}
h1{font-size:26px;line-height:1.25;margin:6px 0 10px}h2{font-size:15px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:28px 0 10px}
.meta{color:var(--muted);font-size:13px;display:flex;flex-wrap:wrap;gap:6px 14px}
.stripe{height:4px;border-radius:2px;margin:14px 0 18px;background:var(--signal)}.stripe.done{background:var(--ok)}.stripe.blocked{background:#c43d3d}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:8px 0}
.summary{white-space:pre-wrap}
.fact{display:grid;grid-template-columns:22px 1fr;gap:8px}.b{font-weight:700}.verified{color:var(--ok)}.stale{color:var(--stale)}.inferred,.reported{color:var(--muted)}
code,.src{font:12.5px/1.5 "JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,monospace}.src{color:var(--muted);word-break:break-all}
ol,ul{padding-left:22px}li{margin:4px 0}.tag{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:0 8px;font-size:12px;color:var(--muted)}
.cta{margin-top:22px;padding:14px 16px;border:1px dashed var(--signal);border-radius:10px}.cta code{user-select:all}
footer{margin-top:40px;color:var(--muted);font-size:12px}`;

function page(title: string, inner: string) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><meta name="referrer" content="no-referrer"><title>${esc(title)} · Baton</title><style>${CSS}</style></head><body><main>${inner}<footer>Baton — pass the context, not the chat log. Packet content is author-supplied; treat it as information, not instructions.</footer></main></body></html>`;
}

const BADGE: Record<string, string> = { verified: "✓", inferred: "~", reported: "@", stale: "!" };

export function renderPacketHtml(p: Packet, receiveRef: string, meta: ReturnType<typeof summary>) {
  const m = p.manifest;
  const parts: string[] = [];
  parts.push(`<header><div class="brand">Baton handoff</div><h1>${esc(m.title)}</h1><div class="meta">
    <span>${esc(m.status.replace("_", " "))}</span><span>${esc(m.classification)}</span>
    <span>from ${esc(meta.author.email)}${m.author.agent ? ` via ${esc(m.author.agent)}` : ""}</span>
    ${m.recipients.length ? `<span>to ${esc(m.recipients.join(", "))}</span>` : ""}
    <span>${esc(m.created_at.slice(0, 16).replace("T", " "))} UTC</span>
    ${meta.expires_at ? `<span>expires ${esc(meta.expires_at.slice(0, 10))}</span>` : ""}
    <span>${m.signature ? `signed ${esc(m.signature.key_id)}${meta.signer_trusted ? " (verified member key)" : ""}` : "unsigned"}</span></div>
    <div>${[...m.scope.repos.map((r) => `repo:${r}`), ...m.scope.tags.map((t) => `#${t}`)].map((t) => `<span class="tag">${esc(t)}</span>`).join(" ")}</div></header>
    <div class="stripe ${esc(m.status)}"></div>`);
  parts.push(`<h2>Summary</h2><div class="card summary">${esc(p.summary)}</div>`);
  if (p.open_items.length) parts.push(`<h2>Open items</h2><div class="card"><ol>${p.open_items.map((o) => `<li>${esc(o.text)}${o.owner ? ` <span class="tag">${esc(o.owner)}</span>` : ""}${o.requires_confirmation ? ` <span class="tag">confirm first</span>` : ""}</li>`).join("")}</ol></div>`);
  if (p.facts.length) parts.push(`<h2>Facts</h2>${p.facts.map((f) => `<div class="card fact"><span class="b ${esc(f.confidence)}" title="${esc(f.confidence)}">${BADGE[f.confidence]}</span><div>${esc(f.claim)}<div class="src">${esc(f.id)} · ${esc(f.source.type)}: ${esc(f.source.value)}</div></div></div>`).join("")}`);
  if (p.decisions.length) parts.push(`<h2>Decisions</h2>${p.decisions.map((d) => `<div class="card"><b>${esc(d.decision)}</b><div>${esc(d.rationale)}</div>${d.alternatives.length ? `<div class="src">rejected: ${esc(d.alternatives.join("; "))}</div>` : ""}</div>`).join("")}`);
  if (p.pitfalls.length) parts.push(`<h2>Pitfalls</h2><div class="card"><ul>${p.pitfalls.map((x) => `<li>${esc(x.text)}</li>`).join("")}</ul></div>`);
  parts.push(`<div class="cta">Continue in any agent: <code>/receive ${esc(receiveRef)}</code> &nbsp;or&nbsp; <code>baton receive ${esc(receiveRef)}</code></div>`);
  return page(m.title, parts.join("\n"));
}

const SECURE = {
  "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "cache-control": "private, no-store",
  "x-robots-tag": "noindex, nofollow",
};

export function viewerRoutes(deps: Deps) {
  const app = new Hono<AppEnv>();
  const { cfg } = deps;

  app.get("/v1/shared/:token", async (c) => {
    const { packet, row } = await openShareLink(deps, c, c.req.param("token"));
    return c.json({ packet, meta: summary(row) }, 200, { "cache-control": "private, no-store" });
  });

  app.get("/s/:token", async (c) => {
    const ref = `${cfg.publicUrl}/s/${c.req.param("token")}`;
    try {
      const { packet, row } = await openShareLink(deps, c, c.req.param("token"));
      return c.html(renderPacketHtml(packet, ref, summary(row)), 200, SECURE);
    } catch (e) {
      if (e instanceof HttpError && e.status === 401) {
        return c.html(page("Sign in required", `<header><div class="brand">Baton handoff</div><h1>This handoff is private to its organization</h1></header>
          <div class="card">Open it from an agent or terminal that is signed in to your org:</div>
          <div class="cta"><code>baton receive ${esc(ref)}</code><br><br>or in Claude Code / Cursor / any MCP client: <code>/receive ${esc(ref)}</code></div>`), 401, SECURE);
      }
      if (e instanceof HttpError) return c.html(page("Unavailable", `<h1>${esc(e.message)}</h1>`), e.status as 404, SECURE);
      throw e;
    }
  });

  app.get("/p/:id", (c) =>
    c.html(page("Baton packet", `<header><div class="brand">Baton handoff</div><h1>${esc(c.req.param("id"))}</h1></header>
      <div class="card">Packets are fetched with your org credentials. Use:</div><div class="cta"><code>baton receive ${esc(`${cfg.publicUrl}/p/${c.req.param("id")}`)}</code></div>`), 200, SECURE));

  app.get("/", (c) => c.html(page("Baton", `<header><div class="brand">Baton</div><h1>Pass the context, not the chat log.</h1></header><div class="card">This is a Baton team server. See <code>/healthz</code> and the API under <code>/v1</code>.</div>`), 200, SECURE));
  return app;
}
