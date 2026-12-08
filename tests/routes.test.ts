import { describe, expect, it, vi } from "vitest";
import request from "supertest";
import type { ProviderResult } from "@shared/types";
import { createApp } from "../server/app";
import type { AppConfig } from "../server/config";
import type { Providers } from "../server/routes";
import { TTL_MS } from "../server/routes";
import { mockFetch, unexpected } from "./helpers";

const UUID = "0b0e1a2c-3d4e-4f50-8a6b-7c8d9e0f1a2b";
const baseConfig: AppConfig = { trustProxy: false, allowedOrigins: [], perClientLimit: 10, globalLimit: 100 };

function setup(overrides: { config?: Partial<AppConfig>; providers?: Partial<Providers>; resolveHost?: (h: string) => Promise<string[]>; fetchImage?: any; maxScans?: number } = {}) {
  let clock = Date.parse("2026-06-01T00:00:00Z");
  const complete = (reason: string): ProviderResult<any> => ({ status: "complete", reason, data: undefined });
  const providers: Providers = {
    virusTotal: vi.fn(async () => complete("vt done")),
    urlscan: vi.fn(async () => ({ status: "complete" as const, reason: "urlscan done", data: { screenshot: `https://urlscan.io/screenshots/${UUID}.png` } })),
    abuseIPDB: vi.fn(async () => complete("abuse done")),
    ...overrides.providers,
  };
  const resolveHost = overrides.resolveHost ?? vi.fn(async () => ["93.184.216.34"]);
  const app = createApp({
    config: { ...baseConfig, ...overrides.config },
    now: () => clock,
    providers, resolveHost,
    fetchImage: overrides.fetchImage,
    maxScans: overrides.maxScans,
  });
  return { app, providers, resolveHost, advance: (ms: number) => { clock += ms; } };
}

const flush = () => new Promise(resolve => setTimeout(resolve, 0));

describe("POST /api/scans", () => {
  it("returns 202 with a pending scan and runs the providers", async () => {
    const { app, providers, resolveHost } = setup();
    const res = await request(app).post("/api/scans").send({ target: "Example.com" });
    expect(res.status).toBe(202);
    expect(res.body).toMatchObject({ target: "example.com", targetType: "domain", status: "pending" });
    expect(res.body.id).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(Object.keys(res.body).sort()).toEqual(["createdAt", "expiresAt", "id", "providers", "status", "target", "targetType"]);
    await flush();
    expect(resolveHost).toHaveBeenCalledWith("example.com");
    expect(providers.urlscan).toHaveBeenCalledWith("https://example.com/");
    expect(providers.abuseIPDB).toHaveBeenCalledWith(["93.184.216.34"]);
  });

  it("marks urlscan not applicable for hashes and IPs", async () => {
    const { app, providers } = setup();
    const res = await request(app).post("/api/scans").send({ target: "a".repeat(64) });
    expect(res.status).toBe(202);
    expect(res.body.providers.urlscan.status).toBe("not_applicable");
    await flush();
    expect(providers.urlscan).not.toHaveBeenCalled();
    expect(providers.abuseIPDB).toHaveBeenCalledWith([]);
  });

  it("skips AbuseIPDB when a domain has no public address", async () => {
    const { app, providers } = setup({ resolveHost: async () => [] });
    const { body } = await request(app).post("/api/scans").send({ target: "example.com" });
    await flush();
    expect(providers.abuseIPDB).not.toHaveBeenCalled();
    const scan = await request(app).get(`/api/scans/${body.id}`);
    expect(scan.body.providers.abuseIPDB).toEqual({ status: "not_applicable", reason: "The host did not resolve to a public IP address." });
  });

  it.each([
    [{ target: "10.0.0.1" }],
    [{ target: "http://169.254.169.254/" }],
    [{ target: "not a target" }],
    [{ target: "" }],
    [{ target: 42 }],
    [{ target: "8.8.8.8", extra: true }],
    [{}],
    [[]],
  ])("returns 400 for %j", async body => {
    const { app, providers } = setup();
    const res = await request(app).post("/api/scans").send(body as object);
    expect(res.status).toBe(400);
    expect(res.body.error).toEqual(expect.any(String));
    expect(providers.virusTotal).not.toHaveBeenCalled();
  });

  it("returns JSON 400 for malformed JSON and 413 for an oversized body", async () => {
    const { app } = setup();
    const bad = await request(app).post("/api/scans").set("Content-Type", "application/json").send("{bad");
    expect(bad.status).toBe(400);
    expect(bad.body).toEqual({ error: "Request body must be valid JSON." });
    expect(bad.text).not.toMatch(/at |node_modules|SyntaxError/);
    const big = await request(app).post("/api/scans").send({ target: "x".repeat(20_000) });
    expect(big.status).toBe(413);
  });

  it("rate limits per client and resets after a minute", async () => {
    const { app, advance } = setup({ config: { perClientLimit: 2 } });
    expect((await request(app).post("/api/scans").send({ target: "8.8.8.8" })).status).toBe(202);
    expect((await request(app).post("/api/scans").send({ target: "8.8.8.8" })).status).toBe(202);
    const limited = await request(app).post("/api/scans").send({ target: "8.8.8.8" });
    expect(limited.status).toBe(429);
    expect(limited.headers["retry-after"]).toBe("60");
    advance(60_001);
    expect((await request(app).post("/api/scans").send({ target: "8.8.8.8" })).status).toBe(202);
  });

  it("ignores X-Forwarded-For when trust proxy is off", async () => {
    const { app } = setup({ config: { perClientLimit: 1 } });
    expect((await request(app).post("/api/scans").set("X-Forwarded-For", "203.0.113.1").send({ target: "8.8.8.8" })).status).toBe(202);
    expect((await request(app).post("/api/scans").set("X-Forwarded-For", "203.0.113.2").send({ target: "8.8.8.8" })).status).toBe(429);
  });

  it("uses only the hop added by the trusted proxy when trust proxy is 1", async () => {
    const { app } = setup({ config: { perClientLimit: 1, trustProxy: 1 } });
    // The proxy appends the real client address; a spoofed left-most value must not create a new bucket.
    expect((await request(app).post("/api/scans").set("X-Forwarded-For", "1.1.1.1, 198.51.100.7").send({ target: "8.8.8.8" })).status).toBe(202);
    expect((await request(app).post("/api/scans").set("X-Forwarded-For", "2.2.2.2, 198.51.100.7").send({ target: "8.8.8.8" })).status).toBe(429);
    expect((await request(app).post("/api/scans").set("X-Forwarded-For", "198.51.100.8").send({ target: "8.8.8.8" })).status).toBe(202);
  });

  it("applies a global limit across clients", async () => {
    const { app } = setup({ config: { trustProxy: 1, perClientLimit: 10, globalLimit: 2 } });
    for (const ip of ["198.51.100.1", "198.51.100.2"]) {
      expect((await request(app).post("/api/scans").set("X-Forwarded-For", ip).send({ target: "8.8.8.8" })).status).toBe(202);
    }
    expect((await request(app).post("/api/scans").set("X-Forwarded-For", "198.51.100.3").send({ target: "8.8.8.8" })).status).toBe(503);
  });

  it("does not crash and reports providers as unconfigured when no keys are set", async () => {
    vi.stubEnv("VIRUSTOTAL_API_KEY", "");
    vi.stubEnv("URLSCAN_API_KEY", "");
    vi.stubEnv("ABUSEIPDB_API_KEY", "");
    const { stub } = mockFetch(unexpected);
    const app = createApp({ config: baseConfig, resolveHost: async () => ["93.184.216.34"] });
    const created = await request(app).post("/api/scans").send({ target: "https://example.com/" });
    expect(created.status).toBe(202);
    await flush();
    const res = await request(app).get(`/api/scans/${created.body.id}`);
    expect(res.status).toBe(200);
    expect(res.body.status).toBe("complete");
    expect(res.body.providers.virusTotal).toEqual({ status: "inconclusive", reason: "VirusTotal is not configured." });
    expect(res.body.providers.urlscan).toEqual({ status: "inconclusive", reason: "urlscan is not configured." });
    expect(res.body.providers.abuseIPDB).toEqual({ status: "inconclusive", reason: "AbuseIPDB is not configured." });
    expect(stub).not.toHaveBeenCalled();
  });
});

describe("GET /api/scans/:id", () => {
  it("returns the settled scan with no-store", async () => {
    const { app } = setup();
    const { body } = await request(app).post("/api/scans").send({ target: "8.8.8.8" });
    await flush();
    const res = await request(app).get(`/api/scans/${body.id}`);
    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.body.status).toBe("complete");
    expect(res.body.providers.virusTotal.reason).toBe("vt done");
  });

  it("returns 404 for an unknown ID and after expiry", async () => {
    const { app, advance } = setup();
    expect((await request(app).get("/api/scans/does-not-exist")).status).toBe(404);
    const { body } = await request(app).post("/api/scans").send({ target: "8.8.8.8" });
    advance(TTL_MS - 1);
    expect((await request(app).get(`/api/scans/${body.id}`)).status).toBe(200);
    advance(2);
    const gone = await request(app).get(`/api/scans/${body.id}`);
    expect(gone.status).toBe(404);
    expect(gone.body).toEqual({ error: "Scan was not found or has expired." });
  });

  it("evicts the oldest scan when the cache is full", async () => {
    const { app } = setup({ maxScans: 2 });
    const ids: string[] = [];
    for (let i = 0; i < 3; i += 1) ids.push((await request(app).post("/api/scans").send({ target: "8.8.8.8" })).body.id);
    expect((await request(app).get(`/api/scans/${ids[0]}`)).status).toBe(404);
    expect((await request(app).get(`/api/scans/${ids[2]}`)).status).toBe(200);
  });

  it("returns JSON 404 for unknown API paths", async () => {
    const { app } = setup();
    const res = await request(app).get("/api/nope");
    expect(res.status).toBe(404);
    expect(res.body).toEqual({ error: "API endpoint not found." });
  });
});

describe("GET /api/scans/:id/urlscan-screenshot", () => {
  async function scanWith(screenshot: string, fetchImage = vi.fn(async () => ({ ok: true as const, contentType: "image/png", body: Buffer.from([137, 80, 78, 71]) }))) {
    const ctx = setup({ providers: { urlscan: vi.fn(async () => ({ status: "complete" as const, reason: "done", data: { screenshot } })) }, fetchImage });
    const { body } = await request(ctx.app).post("/api/scans").send({ target: "https://example.com/" });
    await flush();
    return { ...ctx, id: body.id as string, fetchImage };
  }

  it("serves an allowlisted screenshot with a sandbox CSP", async () => {
    const { app, id, fetchImage } = await scanWith(`https://urlscan.io/screenshots/${UUID}.png`);
    const res = await request(app).get(`/api/scans/${id}/urlscan-screenshot`);
    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toBe("image/png");
    expect(res.headers["content-security-policy"]).toContain("sandbox");
    expect(fetchImage).toHaveBeenCalledTimes(1);
  });

  it.each([
    "http://urlscan.io/screenshots/" + UUID + ".png",
    "https://urlscan.io.evil.example/screenshots/" + UUID + ".png",
    "https://evil.example/screenshots/" + UUID + ".png",
    "https://urlscan.io:8443/screenshots/" + UUID + ".png",
    "https://user@urlscan.io/screenshots/" + UUID + ".png",
    "https://urlscan.io/api/v1/result/" + UUID + "/",
    "https://urlscan.io/screenshots/../api/v1/user/quotas",
    "https://urlscan.io/screenshots/" + UUID + ".png?redirect=http://127.0.0.1/",
    "http://169.254.169.254/latest/meta-data/",
    "not a url",
  ])("refuses %s without fetching", async screenshot => {
    const { app, id, fetchImage } = await scanWith(screenshot);
    const res = await request(app).get(`/api/scans/${id}/urlscan-screenshot`);
    expect([400, 404]).toContain(res.status);
    expect(fetchImage).not.toHaveBeenCalled();
  });

  it("returns 404 for an unknown scan", async () => {
    const { app } = setup();
    expect((await request(app).get("/api/scans/unknown/urlscan-screenshot")).status).toBe(404);
  });
});

describe("security headers and CORS", () => {
  it("sets helmet headers and hides the framework", async () => {
    const { app } = setup();
    const res = await request(app).get("/api/scans/x");
    expect(res.headers["x-powered-by"]).toBeUndefined();
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["permissions-policy"]).toContain("camera=()");
  });

  it("allows only listed origins and never credentials", async () => {
    const { app } = setup({ config: { allowedOrigins: ["https://allowed.example"] } });
    const allowed = await request(app).options("/api/scans").set("Origin", "https://allowed.example");
    expect(allowed.status).toBe(204);
    expect(allowed.headers["access-control-allow-origin"]).toBe("https://allowed.example");
    expect(allowed.headers["access-control-allow-credentials"]).toBeUndefined();
    const other = await request(app).get("/api/scans/x").set("Origin", "https://evil.example");
    expect(other.headers["access-control-allow-origin"]).toBeUndefined();
  });
});
