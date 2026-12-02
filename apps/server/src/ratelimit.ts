import type { MiddlewareHandler } from "hono";
import { HttpError, type AppEnv } from "./auth.js";

/**
 * In-process token bucket keyed by API key / user / IP. Each replica enforces its own budget,
 * so the effective cluster limit is rpm × replicas; put a shared limiter (gateway, Redis) in
 * front for strict global limits.
 */
export function rateLimit(rpm: number): MiddlewareHandler<AppEnv> {
  const buckets = new Map<string, { tokens: number; at: number }>();
  const perMs = rpm / 60_000;
  setInterval(() => {
    const cutoff = Date.now() - 10 * 60_000;
    for (const [k, b] of buckets) if (b.at < cutoff) buckets.delete(k);
  }, 60_000).unref();
  return async (c, next) => {
    if (rpm <= 0) return next();
    const p = c.get("principal");
    const key = p ? (p.apiKeyId ?? p.user.id) : `ip:${c.get("ip") ?? "unknown"}`;
    const now = Date.now();
    const b = buckets.get(key) ?? { tokens: rpm, at: now };
    b.tokens = Math.min(rpm, b.tokens + (now - b.at) * perMs);
    b.at = now;
    if (b.tokens < 1) {
      buckets.set(key, b);
      c.header("retry-after", String(Math.ceil((1 - b.tokens) / perMs / 1000)));
      throw new HttpError(429, "rate_limited", "Too many requests");
    }
    b.tokens -= 1;
    buckets.set(key, b);
    c.header("x-ratelimit-remaining", String(Math.floor(b.tokens)));
    return next();
  };
}
