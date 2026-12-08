import { describe, expect, it } from "vitest";
import { parseAllowedOrigins, parseTrustProxy, readConfig } from "../server/config";
import { clientKey, createRateLimiter } from "../server/rate-limit";
import { createScanStore } from "../server/scan-store";

describe("config", () => {
  it("defaults to no proxy trust and safe limits", () => {
    expect(readConfig({})).toEqual({ trustProxy: false, allowedOrigins: [], perClientLimit: 10, globalLimit: 60 });
  });
  it("refuses TRUST_PROXY=true", () => {
    expect(() => parseTrustProxy("true")).toThrow(/X-Forwarded-For/);
  });
  it("parses hop counts and address lists", () => {
    expect(parseTrustProxy("1")).toBe(1);
    expect(parseTrustProxy("loopback, 10.0.0.0/8")).toBe("loopback, 10.0.0.0/8");
    expect(parseTrustProxy("0")).toBe(false);
  });
  it("normalizes origins and drops invalid ones", () => {
    expect(parseAllowedOrigins("https://a.example/path, javascript:x, nonsense, http://b.example:8080")).toEqual(["https://a.example", "http://b.example:8080"]);
  });
  it("rejects invalid limits", () => {
    expect(() => readConfig({ SCAN_RATE_LIMIT_PER_MINUTE: "-1" })).toThrow();
    expect(() => readConfig({ SCAN_GLOBAL_LIMIT_PER_MINUTE: "abc" })).toThrow();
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
});

describe("clientKey", () => {
  it("folds IPv4-mapped addresses and groups IPv6 by /64", () => {
    expect(clientKey("::ffff:198.51.100.7")).toBe("198.51.100.7");
    expect(clientKey("2001:db8:1:2:aaaa::1")).toBe(clientKey("2001:db8:1:2:bbbb:cccc:dddd:eeee"));
    expect(clientKey("2001:db8:1:2::1")).not.toBe(clientKey("2001:db8:1:3::1"));
    expect(clientKey(undefined)).toBe("unknown");
  });
});

describe("scan store", () => {
  it("expires entries and caps size", () => {
    let now = 0;
    const store = createScanStore({ maxEntries: 2, now: () => now });
    const scan = (id: string, expiresAt: number) => ({ id, expiresAt: new Date(expiresAt).toISOString() }) as any;
    store.add(scan("a", 100));
    store.add(scan("b", 1000));
    store.add(scan("c", 1000));
    expect(store.get("a")).toBeUndefined();
    expect(store.size()).toBe(2);
    now = 1000;
    expect(store.get("b")).toBeUndefined();
    expect(store.size()).toBe(0);
  });
});
