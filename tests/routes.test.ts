import { describe, expect, it, vi } from "vitest";
import request from "supertest";
import type { ProviderResult } from "@shared/types";
import { createApp, type CreateAppOptions } from "../server/app";
import { readConfig } from "../server/config";
import { TTL_MS, type Providers } from "../server/routes";
import { flush, mockFetch, unexpected } from "./helpers";

const UUID = "0b0e1a2c-3d4e-4f50-8a6b-7c8d9e0f1a2b";

/** Top-level fields of a scan as returned by the live API before the security port. */
export const SCAN_FIELDS = [
  "confidence", "contributingProviders", "createdAt", "evidence", "expiresAt", "id",
  "partialEvidence", "providers", "status", "target", "targetType", "verdict",
];

type SetupOptions = Omit<CreateAppOptions, "providers"> & { providers?: Partial<Providers> };

function setup(overrides: SetupOptions = {}) {
  let clock = Date.parse("2026-06-01T00:00:00Z");
  const complete = (reason: string): ProviderResult<any> => ({ status: "complete", reason, data: undefined });
  const providers: Providers = {
    virusTotal: vi.fn(async () => complete("vt done")),
    urlscan: vi.fn(async () => ({ status: "complete" as const, reason: "urlscan done", data: { screenshot: `https://urlscan.io/screenshots/${UUID}.png` } })),
    abuseIPDB: vi.fn(async () => complete("abuse done")),
    ...overrides.providers,
  };
  const resolveHost = overrides.resolveHost ?? vi.fn(async () => ["93.184.216.34"]);
  const app = createApp({ ...overrides, now: () => clock, providers, resolveHost });
  return { app, providers, resolveHost, advance: (ms: number) => { clock += ms; } };
}

describe("POST /api/scans", () => {
  it("returns 202 with a pending scan in the live response shape and runs the providers", async () => {
    const { app, providers, resolveHost } = setup();
    const res = await request(app).post("/api/scans").send({ target: "Example.com" });
    expect(res.status).toBe(202);
    expect(res.body).toMatchObject({
      target: "example.com", targetType: "domain", status: "pending", verdict: "unknown",
      confidence: null, partialEvidence: false, contributingProviders: [],
      evidence: "Waiting for all applicable providers to finish.",
    });
    expect(res.body.id).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(Object.keys(res.body).sort()).toEqual(SCAN_FIELDS);
    expect(Object.keys(res.body.providers).sort()).toEqual(["abuseIPDB", "urlscan", "virusTotal"]);
    await flush();
    expect(resolveHost).toHaveBeenCalledWith("Example.com");
    expect(providers.urlscan).toHaveBeenCalledWith("https://Example.com/");
    expect(providers.abuseIPDB).toHaveBeenCalledWith(["93.184.216.34"]);
  });

  it("marks urlscan not applicable for hashes and IPs", async () => {
    const { app, providers } = setup();
    const res = await request(app).post("/api/scans").send({ target: "a".repeat(64) });
    expect(res.status).toBe(202);
    expect(res.body.providers.urlscan).toEqual({ status: "not_applicable", reason: "urlscan supports URL and domain scans only." });
    await flush();
    expect(providers.urlscan).not.toHaveBeenCalled();
    expect(providers.abuseIPDB).toHaveBeenCalledWith([]);
  });

  it.each([
    [{ target: "not a target" }],
    [{ target: "http://169.254.169.254/" }],
    [{ target: "10.0.0.5" }],
    [{ target: "http://localhost:5000/" }],
    [{ target: "metadata.google.internal" }],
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

  it("rate limits at 10 scan creations per client per minute and resets after a minute", async () => {
    const { app, advance } = setup();
    for (let i = 0; i < 10; i += 1) expect((await request(app).post("/api/scans").send({ target: "8.8.8.8" })).status).toBe(202);
    const limited = await request(app).post("/api/scans").send({ target: "8.8.8.8" });
    expect(limited.status).toBe(429);
    expect(limited.body).toEqual({ error: "Too many scan requests. Try again in a minute." });
    advance(60_001);
    expect((await request(app).post("/api/scans").send({ target: "8.8.8.8" })).status).toBe(202);
  });

  it("does not crash and reports providers as unconfigured when no keys are set", async () => {
    vi.stubEnv("VIRUSTOTAL_API_KEY", "");
    vi.stubEnv("URLSCAN_API_KEY", "");
    vi.stubEnv("ABUSEIPDB_API_KEY", "");
    const { stub } = mockFetch(unexpected);
    const app = createApp({ resolveHost: async () => ["93.184.216.34"] });
    const created = await request(app).post("/api/scans").send({ target: "https://example.com/" });
    expect(created.status).toBe(202);
    await flush();
    const res = await request(app).get(`/api/scans/${created.body.id}`);
    expect(res.status).toBe(200);
    expect(Object.keys(res.body).sort()).toEqual(SCAN_FIELDS);
    expect(res.body).toMatchObject({ status: "inconclusive", verdict: "inconclusive", confidence: null, partialEvidence: true });
    expect(res.body.providers.virusTotal).toEqual({ status: "inconclusive", reason: "VirusTotal is not configured." });
    expect(res.body.providers.urlscan).toEqual({ status: "inconclusive", reason: "urlscan is not configured." });
    expect(res.body.providers.abuseIPDB).toEqual({ status: "inconclusive", reason: "AbuseIPDB is not configured." });
    expect(stub).not.toHaveBeenCalled();
  });

  it("never sends private DNS answers to AbuseIPDB or returns them", async () => {
    const { app, providers } = setup({ resolveHost: async () => [] });
    const created = await request(app).post("/api/scans").send({ target: "rebind.example.com" });
    expect(created.status).toBe(202);
    await flush();
    expect(providers.abuseIPDB).toHaveBeenCalledWith([]);
    expect(JSON.stringify((await request(app).get(`/api/scans/${created.body.id}`)).body)).not.toMatch(/10\.0\.|127\.0\.0\.1/);
  });
});

describe("GET /api/scans/:id", () => {
  it("returns the settled scan with no-store and the live scoring applied", async () => {
    const { app } = setup({
      providers: {
        abuseIPDB: vi.fn(async () => ({ status: "complete" as const, reason: "abuse done", data: { ips: [{ ip: "8.8.8.8", confidence: 75, totalReports: 3, reportUrl: "https://www.abuseipdb.com/check/8.8.8.8" }] } })),
      },
    });
    const { body } = await request(app).post("/api/scans").send({ target: "8.8.8.8" });
    await flush();
    const res = await request(app).get(`/api/scans/${body.id}`);
    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.body).toMatchObject({ status: "complete", verdict: "malicious", confidence: 75, contributingProviders: ["virusTotal", "abuseIPDB"] });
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

  it("returns JSON 400 for malformed JSON and 413 for an oversized body", async () => {
    const { app } = setup();
    const bad = await request(app).post("/api/scans").set("Content-Type", "application/json").send("{\"target\":");
    expect(bad.status).toBe(400);
    expect(bad.body).toEqual({ error: "Request body must be valid JSON." });
    const big = await request(app).post("/api/scans").set("Content-Type", "application/json").send(JSON.stringify({ target: "a".repeat(20_000) }));
    expect(big.status).toBe(413);
    expect(big.body).toEqual({ error: "Request body is too large." });
  });

  it("sets helmet headers and hides the framework", async () => {
    const { app } = setup();
    const res = await request(app).get("/api/scans/x");
    expect(res.headers["x-powered-by"]).toBeUndefined();
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["permissions-policy"]).toBe("camera=(), microphone=(), geolocation=(), payment=()");
  });
});

describe("Strict-Transport-Security (HSTS_MODE)", () => {
  const hsts = async (env: NodeJS.ProcessEnv, path = "/api/scans/x") =>
    (await request(setup({ config: readConfig(env, () => {}) }).app).get(path)).headers["strict-transport-security"];

  it("sends max-age=63072000; includeSubDomains, without preload, when HSTS_MODE is unset or app", async () => {
    for (const env of [{}, { HSTS_MODE: "app" }, { HSTS_MODE: " APP " }]) {
      for (const path of ["/api/scans/x", "/api/nope"]) expect(await hsts(env, path)).toBe("max-age=63072000; includeSubDomains");
    }
  });

  it("sends no header of its own when HSTS_MODE=platform, and keeps the other helmet headers", async () => {
    const { app } = setup({ config: readConfig({ HSTS_MODE: "platform" }) });
    for (const path of ["/api/scans/x", "/api/nope"]) {
      const res = await request(app).get(path);
      expect(res.headers["strict-transport-security"]).toBeUndefined();
      expect(res.headers["x-content-type-options"]).toBe("nosniff");
    }
  });

  it.each(["bogus", "preload", "off", "true"])("falls back to app, with a warning, for HSTS_MODE=%j", async value => {
    const warn = vi.fn();
    const config = readConfig({ HSTS_MODE: value }, warn);
    expect(config.hstsMode).toBe("app");
    expect(warn).toHaveBeenCalledOnce();
    expect(await hsts({ HSTS_MODE: value })).toBe("max-age=63072000; includeSubDomains");
  });
});

describe("malformed request URLs", () => {
  it("answers a malformed percent-encoding in an API path with 400 JSON, not 500", async () => {
    const { app } = setup();
    const res = await request(app).get("/api/scans/%E0%A4%A");
    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: "Request URL is malformed." });
  });
});
