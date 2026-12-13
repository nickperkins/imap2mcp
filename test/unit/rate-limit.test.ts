import { beforeEach, describe, expect, it, vi } from "vitest";
import type { H3Event } from "h3";
import { createFailureCeiling, createRateLimiter, rateLimitKeyForIp } from "../../server/utils/rateLimit";

const known = new Set<string>();
vi.mock("../../server/core/db/database", () => ({
  getDb: () => ({ prepare: () => ({ get: (id: string) => (known.has(id) ? { 1: 1 } : undefined) }) }),
}));

const ev = (ip: string) => ({ node: { req: { socket: { remoteAddress: ip }, headers: {} } } }) as unknown as H3Event;

describe("rate-limit keys", () => {
  it("addresses in one IPv6 /64 share a key, different /64s do not", () => {
    expect(rateLimitKeyForIp("2001:db8:1:2::1")).toBe(rateLimitKeyForIp("2001:db8:1:2:ffff:ffff:ffff:ffff"));
    expect(rateLimitKeyForIp("2001:0db8:0001:0002:0:0:0:9")).toBe(rateLimitKeyForIp("2001:db8:1:2::9"));
    expect(rateLimitKeyForIp("2001:db8:1:2::1")).not.toBe(rateLimitKeyForIp("2001:db8:1:3::1"));
    expect(rateLimitKeyForIp("2001:db8:1:2::1%eth0")).toBe(rateLimitKeyForIp("2001:db8:1:2::1"));
    expect(rateLimitKeyForIp("::1")).toBe(rateLimitKeyForIp("::2"));
  });

  it("IPv4-mapped IPv6 is the IPv4 address; plain IPv4 and non-IP values are untouched", () => {
    expect(rateLimitKeyForIp("::ffff:1.2.3.4")).toBe("1.2.3.4");
    expect(rateLimitKeyForIp("::ffff:0102:0304")).toBe("1.2.3.4");
    expect(rateLimitKeyForIp("0:0:0:0:0:ffff:1.2.3.4")).toBe("1.2.3.4");
    expect(rateLimitKeyForIp("1.2.3.4")).toBe("1.2.3.4");
    expect(rateLimitKeyForIp("unknown")).toBe("unknown");
  });

  it("a limiter counts a /64 as one caller and a mapped address as its IPv4", () => {
    const rl = createRateLimiter({ windowMs: 60_000, max: 2 });
    rl.hit(ev("2001:db8:1:2::1"));
    rl.hit(ev("2001:db8:1:2::2"));
    expect(rl.hit(ev("2001:db8:1:2:aaaa::3")).limited).toBe(true);
    expect(rl.hit(ev("2001:db8:1:3::1")).limited).toBe(false);
    rl.hit(ev("1.2.3.4"));
    rl.hit(ev("::ffff:1.2.3.4"));
    expect(rl.hit(ev("1.2.3.4")).limited).toBe(true);
  });
});

describe("bounded limiter memory", () => {
  it("never tracks more than maxKeys keys and drops expired entries before live ones", () => {
    let t = 0;
    const rl = createRateLimiter({ windowMs: 1000, max: 1, maxKeys: 3, now: () => t });
    const hit = (k: string) => rl.hit(ev("x"), k);
    hit("a"); t += 10; hit("b"); t += 10; hit("c");
    // full of live keys: the soonest-expiring one (a) is evicted, so a fresh key fits and b/c keep their counters
    hit("d");
    expect(hit("b").limited).toBe(true);
    expect(hit("c").limited).toBe(true);
    // a was evicted and starts over (this is the documented cost of the cap)
    expect(hit("a").limited).toBe(false);
    // expired entries go first: after the window only the new key remains tracked
    t += 5000;
    hit("e");
    expect(hit("e").limited).toBe(true);
    expect(hit("d").limited).toBe(false);
  });

  it("holds the cap under many distinct keys: recent keys stay limited, the oldest live key starts over", () => {
    const rl = createRateLimiter({ windowMs: 1e9, max: 1, maxKeys: 100, now: () => 0 }); // nothing expires
    const attacker = ev("6.6.6.6");
    rl.hit(attacker);
    expect(rl.hit(attacker).limited).toBe(true);
    for (let i = 0; i < 50; i++) rl.hit(ev(`10.0.0.${i}`)); // below the cap: the attacker stays blocked
    expect(rl.hit(attacker).limited).toBe(true);
    const ipOf = (i: number) => `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
    for (let i = 1; i <= 100_000; i++) rl.hit(ev(ipOf(i)));
    expect(rl.hit(ev(ipOf(100_000))).limited).toBe(true); // among the 100 newest, still counted
    expect(rl.hit(attacker).limited).toBe(false); // evicted to keep the map bounded
  });

  it("a renewed window moves the key to the back of the eviction order", () => {
    let t = 0;
    const rl = createRateLimiter({ windowMs: 1000, max: 1, maxKeys: 2, now: () => t });
    const hit = (k: string) => rl.hit(ev("x"), k);
    hit("a"); t += 10; hit("b");
    t += 995; // a expired, b still live
    hit("a"); // a renewed, now newer than b
    t += 10; // b expired too, a live
    hit("c"); // full: b (expired) goes, a keeps its counter
    expect(hit("a").limited).toBe(true);
  });
});

describe("global failure ceiling", () => {
  it("admits `max` attempts across everyone, then limits with a counting-down Retry-After until the window ends", () => {
    let t = 1_000;
    const c = createFailureCeiling({ windowMs: 900_000, max: 50, now: () => t });
    for (let i = 0; i < 50; i++) expect(c.begin().limited).toBe(false);
    t += 60_000;
    expect(c.begin()).toMatchObject({ limited: true, retryAfter: 840 });
    t += 840_000;
    expect(c.begin().limited).toBe(false);
  });

  it("a success releases only its own slot; it does not reset the failures already counted", () => {
    const c = createFailureCeiling({ windowMs: 1000, max: 3, now: () => 0 });
    c.begin(); c.begin();
    c.begin().succeeded();
    expect(c.begin().limited).toBe(false); // 2 failures + this one = 3
    expect(c.begin().limited).toBe(true);
  });

  it("a slot released after the window rolled over does not touch the new window", () => {
    let t = 0;
    const c = createFailureCeiling({ windowMs: 1000, max: 1, now: () => t });
    const slow = c.begin();
    t += 1001;
    expect(c.begin().limited).toBe(false);
    slow.succeeded();
    expect(c.begin().limited).toBe(true);
  });

  it("counts concurrent attempts when they start, so a burst cannot all pass the check", () => {
    const c = createFailureCeiling({ windowMs: 1000, max: 5, now: () => 0 });
    const burst = Array.from({ length: 20 }, () => c.begin());
    expect(burst.filter((a) => !a.limited)).toHaveLength(5);
  });
});

describe("token/revoke limiter keys", () => {
  beforeEach(() => { known.clear(); });

  it("known client ids get separate buckets from the same IP; unknown ids fall back to the IP key", async () => {
    known.add("client-a"); known.add("client-b");
    const { tokenClientKey, protocolLimiters } = await import("../../server/utils/oauthProtocol");
    const e = ev("160.79.104.7");
    expect(tokenClientKey(e, { client_id: "client-a" })).toBe("client:client-a");
    expect(tokenClientKey(e, { client_id: "client-b" })).toBe("client:client-b");

    const limiter = protocolLimiters().tokenClient; // 60 per 15 min
    for (let i = 0; i < 60; i++) expect(limiter.hit(e, tokenClientKey(e, { client_id: "client-a" })).limited).toBe(false);
    expect(limiter.hit(e, tokenClientKey(e, { client_id: "client-a" })).limited).toBe(true);
    expect(limiter.hit(e, tokenClientKey(e, { client_id: "client-b" })).limited).toBe(false); // other client, same IP

    // unknown ids (random, missing, non-string, oversized) all share the caller's IP key
    const ip = "160.79.104.7";
    for (const body of [{ client_id: "nope-1" }, { client_id: "nope-2" }, {}, { client_id: ["client-a"] }, { client_id: "x".repeat(300) }]) {
      expect(tokenClientKey(e, body)).toBe(ip);
    }
    for (let i = 0; i < 60; i++) limiter.hit(e, tokenClientKey(e, { client_id: `random-${i}` }));
    expect(limiter.hit(e, tokenClientKey(e, { client_id: "random-final" })).limited).toBe(true);
  });

  it("an IPv6 caller falls back to its /64 key", async () => {
    const { tokenClientKey } = await import("../../server/utils/oauthProtocol");
    expect(tokenClientKey(ev("2001:db8:1:2::5"), {})).toBe(tokenClientKey(ev("2001:db8:1:2::6"), { client_id: "unknown" }));
  });
});
