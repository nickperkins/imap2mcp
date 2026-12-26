import type { H3Event } from "h3";
import { getRequestHeader, setResponseHeader } from "h3";
import { isIPv6 } from "node:net";
import { config } from "../core/config";
import { apiError } from "./apiError";

export interface RateLimiter {
  /**
   * Counts one hit for the caller; returns whether the caller is now over the limit and the Retry-After seconds.
   * `key` overrides the limiter's own key (used when the key depends on the request body, e.g. a client id).
   */
  hit(event: H3Event, key?: string): { limited: boolean; retryAfter: number };
  /** Forget the caller (call after a successful login so only failures count). */
  reset(event: H3Event, key?: string): void;
}
export interface RateLimitOptions {
  windowMs: number;
  max: number;
  key?: (event: H3Event) => string;
  /** Upper bound on tracked keys (default {@link DEFAULT_MAX_KEYS}). */
  maxKeys?: number;
  now?: () => number;
}

/** Each key costs one small Map entry, so this is a few MB at most per limiter. */
export const DEFAULT_MAX_KEYS = 10_000;

/**
 * In-memory fixed window, same semantics as src/security/rateLimit.ts, with a bounded key set.
 *
 * Entries are kept in the Map in window-start order (an expired entry is deleted before it is renewed), so the first
 * entry is always the one expiring soonest. When a new key arrives and the cap is reached, expired entries are dropped
 * from the front first (free: they protect nothing). Only if every entry is still live is the front one evicted: it is
 * the entry with the least protection time left, so eviction forfeits the fewest remaining blocked seconds. A caller
 * can only get its counter evicted by first spending its attempts on maxKeys other keys inside one window, which for a
 * login is what the global failure ceiling (see {@link createFailureCeiling}) bounds.
 */
export function createRateLimiter(opts: RateLimitOptions): RateLimiter {
  const hits = new Map<string, { count: number; resetAt: number }>();
  const now = opts.now ?? Date.now;
  const maxKeys = Math.max(1, opts.maxKeys ?? DEFAULT_MAX_KEYS);
  const keyOf = (event: H3Event, key?: string) => (key ?? (opts.key ? opts.key(event) : clientKey(event))) || "unknown";

  return {
    hit(event, keyOverride) {
      const t = now();
      const key = keyOf(event, keyOverride);
      let e = hits.get(key);
      if (!e || e.resetAt <= t) {
        hits.delete(key);
        if (hits.size >= maxKeys) {
          for (const [k, v] of hits) { if (v.resetAt > t) break; hits.delete(k); }
          if (hits.size >= maxKeys) hits.delete(hits.keys().next().value!);
        }
        e = { count: 0, resetAt: t + opts.windowMs };
        hits.set(key, e);
      }
      e.count++;
      if (e.count > opts.max) return { limited: true, retryAfter: Math.max(1, Math.ceil((e.resetAt - t) / 1000)) };
      return { limited: false, retryAfter: 0 };
    },
    reset(event, key) { hits.delete(keyOf(event, key)); },
  };
}

export interface FailureAttempt {
  /** True when the ceiling is already reached: the attempt was not admitted. */
  limited: boolean;
  retryAfter: number;
  /** Call when the attempt succeeded: releases only this attempt's slot, never resets the others. */
  succeeded(): void;
}
export interface FailureCeiling {
  /** Reserves one attempt; it counts as a failure until `succeeded()` is called. */
  begin(): FailureAttempt;
}

/**
 * One fixed-window counter across all callers: at most `max` failed attempts per window, whoever they come from.
 * An attempt is counted when it starts (not when it fails) so a burst of concurrent guesses cannot all pass the check
 * before the first verdict is in. Only a success gives its own slot back; it never clears other failures.
 */
export function createFailureCeiling(opts: { windowMs: number; max: number; now?: () => number }): FailureCeiling {
  const now = opts.now ?? Date.now;
  let count = 0;
  let resetAt = 0;
  return {
    begin() {
      const t = now();
      if (resetAt <= t) { count = 0; resetAt = t + opts.windowMs; }
      if (count >= opts.max) return { limited: true, retryAfter: Math.max(1, Math.ceil((resetAt - t) / 1000)), succeeded() {} };
      count++;
      const window = resetAt;
      return { limited: false, retryAfter: 0, succeeded() { if (resetAt === window && count > 0) count--; } };
    },
  };
}

/** Client IP; with an https BASE_URL trust exactly one proxy hop (last X-Forwarded-For entry), like `trust proxy 1`. */
export function clientIp(event: H3Event): string {
  const socket = event.node.req.socket?.remoteAddress || "unknown";
  let https = false;
  try { https = config.isHttps; } catch { /* invalid config: do not trust forwarded headers */ }
  if (!https) return socket;
  const xff = getRequestHeader(event, "x-forwarded-for");
  const last = xff?.split(",").map((s) => s.trim()).filter(Boolean).pop();
  return last || socket;
}

/** Expands an IPv6 literal (`::` compression, zone id, dotted IPv4 tail) to its 8 groups; undefined when it is not IPv6. */
function ipv6Groups(ip: string): number[] | undefined {
  const addr = ip.split("%")[0]!;
  if (!isIPv6(addr)) return undefined;
  const groups = (part: string): number[] => {
    if (!part) return [];
    const out: number[] = [];
    for (const p of part.split(":")) {
      if (p.includes(".")) { const o = p.split(".").map(Number) as [number, number, number, number]; out.push((o[0] << 8) | o[1], (o[2] << 8) | o[3]); }
      else out.push(parseInt(p, 16));
    }
    return out;
  };
  const gap = addr.indexOf("::");
  if (gap < 0) return groups(addr);
  const head = groups(addr.slice(0, gap));
  const tail = groups(addr.slice(gap + 2));
  return [...head, ...new Array<number>(8 - head.length - tail.length).fill(0), ...tail];
}

/**
 * Rate-limit identity of an address: IPv4-mapped IPv6 (`::ffff:1.2.3.4`) is the IPv4 address, any other IPv6 address
 * is its /64 (one subscriber is routinely handed a whole /64, so per-address counting would be no limit at all).
 */
export function rateLimitKeyForIp(ip: string): string {
  const g = ipv6Groups(ip);
  if (!g) return ip;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return `${g[6]! >> 8}.${g[6]! & 255}.${g[7]! >> 8}.${g[7]! & 255}`;
  return `${g.slice(0, 4).map((x) => x.toString(16)).join(":")}::/64`;
}

/** The default limiter key: {@link rateLimitKeyForIp} of {@link clientIp}. */
export function clientKey(event: H3Event): string {
  return rateLimitKeyForIp(clientIp(event));
}

/** Answer 429 `too_many_requests` with Retry-After (the old limiter's behaviour). */
export function tooManyRequests(event: H3Event, retryAfter: number, message = "Too many requests, try again later"): never {
  setResponseHeader(event, "Retry-After", retryAfter);
  apiError(429, "too_many_requests", message);
}

/** Count a hit; over the limit => 429 `too_many_requests` with Retry-After. */
export function enforceRateLimit(event: H3Event, limiter: RateLimiter, message?: string): void {
  const r = limiter.hit(event);
  if (r.limited) tooManyRequests(event, r.retryAfter, message);
}
