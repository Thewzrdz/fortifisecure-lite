import { describe, expect, it, vi } from "vitest";
import request from "supertest";
import { DEFAULT_TRUST_PROXY, parseAllowedOrigins, parseTrustProxy, readConfig } from "../server/config";
import { trustMeasuredProxies } from "../server/proxy-trust";
import { clientKey, createRateLimiter } from "../server/rate-limit";
import { createApp } from "../server/app";
import type { Providers } from "../server/routes";

describe("config", () => {
  it("defaults to the measured proxy policy, 10 per client, 60 overall, no extra origins", () => {
    expect(DEFAULT_TRUST_PROXY).toBe(trustMeasuredProxies);
    expect(readConfig({})).toEqual({
      trustProxy: trustMeasuredProxies,
      allowedOrigins: [],
      perClientLimit: 10,
      globalLimit: 60,
      originAuthSecret: null,
      canonicalOrigin: "https://fortifisecure.com",
      hstsMode: "app",
    });
    expect(parseTrustProxy("  ")).toBe(trustMeasuredProxies);
  });

  it("parses hop counts and address/CIDR lists", () => {
    expect(parseTrustProxy("2")).toBe(2);
    expect(parseTrustProxy("0")).toBe(0);
    expect(parseTrustProxy("false")).toBe(0);
    expect(parseTrustProxy(" 10.0.0.0/8 ,loopback, 2001:db8::/32,35.191.0.1 ")).toBe("10.0.0.0/8, loopback, 2001:db8::/32, 35.191.0.1");
  });

  it.each(["true", "yes", "10.0.0.0/33", "10.0.0/8", "abc, 10.0.0.1", "1.2.3.4/8/9", ","])("falls back to the default policy with a warning for TRUST_PROXY=%j", value => {
    const warn = vi.fn();
    expect(parseTrustProxy(value, warn)).toBe(trustMeasuredProxies);
    expect(warn).toHaveBeenCalledOnce();
  });

  it("normalizes origins and drops invalid ones", () => {
    expect(parseAllowedOrigins("https://a.example/path, javascript:x, nonsense, http://b.example:8080, https://a.example")).toEqual(["https://a.example", "http://b.example:8080"]);
  });

  it("falls back to the defaults for invalid limits instead of crashing", () => {
    const warn = vi.fn();
    expect(readConfig({ SCAN_RATE_LIMIT_PER_MINUTE: "-1", SCAN_GLOBAL_LIMIT_PER_MINUTE: "abc" }, warn)).toMatchObject({ perClientLimit: 10, globalLimit: 60 });
    expect(warn).toHaveBeenCalledTimes(2);
    expect(readConfig({ SCAN_RATE_LIMIT_PER_MINUTE: "5", SCAN_GLOBAL_LIMIT_PER_MINUTE: "100" })).toMatchObject({ perClientLimit: 5, globalLimit: 100 });
  });
});

describe("rate limiter", () => {
  it("limits within the window and recovers after it", () => {
    let now = 0;
    const limiter = createRateLimiter({ limit: 2, windowMs: 1000, now: () => now });
    expect([limiter.take("a"), limiter.take("a"), limiter.take("a")]).toEqual([true, true, false]);
    now = 1000;
    expect(limiter.take("a")).toBe(true);
  });

  it("never tracks more keys than maxKeys", () => {
    const limiter = createRateLimiter({ limit: 1, windowMs: 60_000, maxKeys: 100, now: () => 0 });
    for (let i = 0; i < 5000; i += 1) limiter.take(`k${i}`);
    expect(limiter.size()).toBeLessThanOrEqual(100);
  });

  it("drops idle keys before evicting active ones", () => {
    let now = 0;
    const limiter = createRateLimiter({ limit: 1, windowMs: 1000, maxKeys: 3, now: () => now });
    limiter.take("a");
    limiter.take("b");
    now = 500;
    limiter.take("c");
    now = 1200;
    limiter.take("d");
    expect(limiter.size()).toBe(2);
    expect(limiter.take("c")).toBe(false);
  });
});

describe("clientKey", () => {
  it("folds IPv4-mapped addresses and groups IPv6 by /64", () => {
    expect(clientKey("::ffff:198.51.100.7")).toBe("198.51.100.7");
    expect(clientKey("2001:db8:1:2:aaaa::1")).toBe(clientKey("2001:db8:1:2:bbbb:cccc:dddd:eeee"));
    expect(clientKey("2001:db8:1:2::1")).not.toBe(clientKey("2001:db8:1:3::1"));
    expect(clientKey(undefined)).toBe("unknown");
  });
});

describe("scan route limits", () => {
  const providers = (): Providers => ({
    virusTotal: vi.fn(async () => ({ status: "complete" as const, reason: "ok" })),
    urlscan: vi.fn(async () => ({ status: "complete" as const, reason: "ok" })),
    abuseIPDB: vi.fn(async () => ({ status: "complete" as const, reason: "ok" })),
  });

  function app(config: Partial<ReturnType<typeof readConfig>> = {}) {
    return createApp({ config: { ...readConfig({}), ...config }, providers: providers(), resolveHost: async () => [] });
  }

  it("returns 503 with Retry-After once the server-wide cap is reached", async () => {
    const server = app({ globalLimit: 3 });
    const from = (ip: string) => request(server).post("/api/scans").set("X-Forwarded-For", ip).send({ target: "8.8.8.8" });
    expect((await from("198.51.100.1")).status).toBe(202);
    expect((await from("198.51.100.2")).status).toBe(202);
    expect((await from("198.51.100.3")).status).toBe(202);
    const busy = await from("198.51.100.4");
    expect(busy.status).toBe(503);
    expect(busy.headers["retry-after"]).toBe("60");
    expect(busy.body).toEqual({ error: "The service is busy. Try again in a minute." });
  });

  it("does not spend the server-wide budget on invalid targets", async () => {
    const server = app({ globalLimit: 1 });
    expect((await request(server).post("/api/scans").send({ target: "10.0.0.5" })).status).toBe(400);
    expect((await request(server).post("/api/scans").send({ target: "8.8.8.8" })).status).toBe(202);
  });

  it("with TRUST_PROXY=1 keys clients by the last X-Forwarded-For entry", async () => {
    const server = app({ trustProxy: parseTrustProxy("1") });
    for (let i = 0; i < 10; i += 1) {
      expect((await request(server).post("/api/scans").set("X-Forwarded-For", `1.1.1.${i}, 203.0.113.9`).send({ target: "8.8.8.8" })).status).toBe(202);
    }
    const limited = await request(server).post("/api/scans").set("X-Forwarded-For", "1.1.1.99, 203.0.113.9").send({ target: "8.8.8.8" });
    expect(limited.status).toBe(429);
    expect(limited.headers["retry-after"]).toBe("60");
    expect((await request(server).post("/api/scans").set("X-Forwarded-For", "203.0.113.10").send({ target: "8.8.8.8" })).status).toBe(202);
  });

  it("with TRUST_PROXY=0 ignores X-Forwarded-For entirely", async () => {
    const server = app({ trustProxy: 0 });
    for (let i = 0; i < 10; i += 1) {
      expect((await request(server).post("/api/scans").set("X-Forwarded-For", `203.0.113.${i}`).send({ target: "8.8.8.8" })).status).toBe(202);
    }
    expect((await request(server).post("/api/scans").set("X-Forwarded-For", "203.0.113.200").send({ target: "8.8.8.8" })).status).toBe(429);
  });
});
