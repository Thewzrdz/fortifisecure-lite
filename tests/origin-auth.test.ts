import { describe, expect, it, vi } from "vitest";
import request from "supertest";
import http from "node:http";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import type { Express } from "express";
import { createApp } from "../server/app";
import { readConfig } from "../server/config";
import { canonicalLocation, forwardedEntryCount } from "../server/origin-auth";
import type { Providers } from "../server/routes";

// Throwaway value for these tests only (40 characters).
const SECRET = "a1b2c3d4".repeat(5);
const CANONICAL = "https://fortifisecure.com";
const REFUSED = { error: "This address is not a public entry point. Use https://fortifisecure.com." };

// X-Forwarded-For as measured in production (see proxy-trust.test.ts).
const FIVE = "203.0.113.7, 104.23.251.135, 34.111.179.208, 35.191.67.54,136.85.253.212";
const FOUR = "203.0.113.7, 34.117.33.233, 35.191.49.245,136.85.253.212";
const TWO = "35.191.49.245, 136.85.253.212";

function providers(): Providers {
  return {
    virusTotal: vi.fn(async () => ({ status: "complete" as const, reason: "ok" })),
    urlscan: vi.fn(async () => ({ status: "complete" as const, reason: "ok" })),
    abuseIPDB: vi.fn(async () => ({ status: "complete" as const, reason: "ok" })),
  };
}

/**
 * The real app built from an environment, plus what index.ts adds after createApp in production:
 * a catch-all page route standing in for the static files and the index.html fallback. The probe
 * route reports whether the header reached it unchanged, without echoing it.
 */
function build(env: NodeJS.ProcessEnv = {}, warn = vi.fn()) {
  const spies = providers();
  const server = createApp({ config: readConfig(env, warn), providers: spies, resolveHost: async () => [] });
  server.get("/__header-intact", (req, res) => res.json({ intact: req.headers["x-origin-auth"] === SECRET }));
  server.get("*", (_req, res) => res.type("html").send("<p>home</p>"));
  return { server, spies, warn };
}

const on = (env: NodeJS.ProcessEnv = {}) => build({ ORIGIN_AUTH_SECRET: SECRET, ...env });

interface RawResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
}

/** Sends a request exactly as given (no URL normalisation, repeated headers allowed). */
async function raw(server: Express, method: string, path: string, headers: http.OutgoingHttpHeaders = {}): Promise<RawResponse> {
  const listener = server.listen(0, "127.0.0.1");
  await once(listener, "listening");
  try {
    const { port } = listener.address() as AddressInfo;
    return await new Promise<RawResponse>((resolve, reject) => {
      const req = http.request({ host: "127.0.0.1", port, method, path, headers, agent: false }, res => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", chunk => (body += chunk));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
      });
      req.on("error", reject);
      req.end();
    });
  } finally {
    listener.close();
  }
}

describe("forwardedEntryCount", () => {
  it("counts non-empty entries across the header and treats no header as 0", () => {
    expect(forwardedEntryCount(undefined)).toBe(0);
    expect(forwardedEntryCount("")).toBe(0);
    expect(forwardedEntryCount(" , ,")).toBe(0);
    expect(forwardedEntryCount(TWO)).toBe(2);
    expect(forwardedEntryCount(FIVE)).toBe(5);
    expect(forwardedEntryCount(["1.1.1.1, 2.2.2.2", "3.3.3.3"])).toBe(3);
  });
});

describe("canonicalLocation", () => {
  it("keeps plain paths and sends anything else to the bare origin", () => {
    expect(canonicalLocation(CANONICAL, "/")).toBe(`${CANONICAL}/`);
    expect(canonicalLocation(CANONICAL, "/some/page?x=1")).toBe(`${CANONICAL}/some/page?x=1`);
    for (const target of ["//evil.example/", "/\\evil.example", "/a\\b", "http://evil.example/", "*", ""]) {
      expect(canonicalLocation(CANONICAL, target)).toBe(CANONICAL);
    }
  });
});

describe("origin auth off (ORIGIN_AUTH_SECRET unset or blank)", () => {
  it.each([[{}], [{ ORIGIN_AUTH_SECRET: "   " }]])("serves pages and API calls as before, with and without the header (%j)", async env => {
    const { server, warn } = build(env);
    for (const headers of [{}, { "X-Origin-Auth": SECRET }, { "X-Origin-Auth": "wrong" }]) {
      const page = await request(server).get("/some/page?x=1").set("X-Forwarded-For", FIVE).set(headers);
      expect(page.status).toBe(200);
      expect(page.text).toBe("<p>home</p>");
      expect(page.headers["cache-control"]).toBeUndefined();
      const api = await request(server).post("/api/scans").set("X-Forwarded-For", FIVE).set(headers).send({ target: "not a target" });
      expect(api.status).toBe(400);
    }
    expect(warn).not.toHaveBeenCalled();
  });
});

describe("origin auth on", () => {
  it("(1) serves a request with the right header and a 5-entry X-Forwarded-For, header untouched", async () => {
    const { server } = on();
    const page = await request(server).get("/").set("X-Forwarded-For", FIVE).set("X-Origin-Auth", SECRET);
    expect(page.status).toBe(200);
    expect(page.text).toBe("<p>home</p>");
    expect(page.headers["x-origin-auth"]).toBeUndefined();
    const probe = await request(server).get("/__header-intact").set("X-Forwarded-For", FIVE).set("X-Origin-Auth", SECRET);
    expect(probe.body).toEqual({ intact: true });
    const api = await request(server).post("/api/scans").set("X-Forwarded-For", FIVE).set("X-Origin-Auth", SECRET).send({ target: "not a target" });
    expect(api.status).toBe(400);
    expect(JSON.stringify(api.body)).not.toContain(SECRET);
  });

  it("(2) redirects GET / without the header (5 entries) to the canonical site", async () => {
    const res = await request(on().server).get("/").set("X-Forwarded-For", FIVE);
    expect(res.status).toBe(308);
    expect(res.headers.location).toBe(`${CANONICAL}/`);
    expect(res.headers["cache-control"]).toBe("no-store");
  });

  it("(3) keeps path and query in the redirect (4 entries)", async () => {
    const res = await request(on().server).get("/some/page?x=1").set("X-Forwarded-For", FOUR);
    expect(res.status).toBe(308);
    expect(res.headers.location).toBe(`${CANONICAL}/some/page?x=1`);
    expect(res.headers["cache-control"]).toBe("no-store");
  });

  it("(4) refuses POST /api/scans with 403 JSON and does not charge the rate limiter", async () => {
    const { server, spies } = on({ SCAN_RATE_LIMIT_PER_MINUTE: "1" });
    for (let i = 0; i < 3; i += 1) {
      const res = await request(server).post("/api/scans").set("X-Forwarded-For", FOUR).send({ target: "8.8.8.8" });
      expect(res.status).toBe(403);
      expect(res.body).toEqual(REFUSED);
      expect(res.headers["content-type"]).toMatch(/^application\/json/);
      expect(res.headers["cache-control"]).toBe("no-store");
    }
    expect(spies.virusTotal).not.toHaveBeenCalled();
    expect(spies.abuseIPDB).not.toHaveBeenCalled();
    const scan = () => request(server).post("/api/scans").set("X-Forwarded-For", FOUR).set("X-Origin-Auth", SECRET).send({ target: "8.8.8.8" });
    expect((await scan()).status).toBe(202);
    expect((await scan()).status).toBe(429);
  });

  it("refuses other methods and API reads with 403, never a redirect", async () => {
    const { server } = on();
    for (const call of [
      request(server).post("/").set("X-Forwarded-For", FIVE),
      request(server).get("/api/scans/abc").set("X-Forwarded-For", FIVE),
      request(server).get("/API/scans/abc").set("X-Forwarded-For", FIVE),
      request(server).options("/api/scans").set("X-Forwarded-For", FIVE).set("Origin", "https://evil.example"),
    ]) {
      const res = await call;
      expect(res.status).toBe(403);
      expect(res.headers.location).toBeUndefined();
      expect(res.headers["access-control-allow-origin"]).toBeUndefined();
    }
  });

  it("(5) refuses a wrong header of the same length, a different length, and the header sent twice, without throwing", async () => {
    const { server } = on();
    const sameLength = `z${SECRET.slice(1)}`;
    expect(sameLength).toHaveLength(SECRET.length);
    for (const value of [sameLength, `${SECRET}x`, SECRET.slice(0, -1), "", [SECRET, SECRET]]) {
      const page = await raw(server, "GET", "/", { "x-forwarded-for": FIVE, "x-origin-auth": value });
      expect(page.status).toBe(308);
      expect(page.headers.location).toBe(`${CANONICAL}/`);
      const api = await raw(server, "POST", "/api/scans", { "x-forwarded-for": FIVE, "x-origin-auth": value, "content-type": "application/json" });
      expect(api.status).toBe(403);
      expect(JSON.parse(api.body)).toEqual(REFUSED);
    }
  });

  it("(6) serves GET / with no X-Forwarded-For at all (platform health check)", async () => {
    const res = await request(on().server).get("/");
    expect(res.status).toBe(200);
    expect(res.text).toBe("<p>home</p>");
  });

  it("(7) serves a request with 2 entries and no header (local tooling)", async () => {
    const { server } = on();
    expect((await request(server).get("/").set("X-Forwarded-For", TWO)).status).toBe(200);
    expect((await request(server).post("/api/scans").set("X-Forwarded-For", TWO).send({ target: "not a target" })).status).toBe(400);
  });

  it("counts entries, not commas: 3 entries refuse, padding commas do not help", async () => {
    const { server } = on();
    expect((await request(server).get("/").set("X-Forwarded-For", "1.1.1.1, 2.2.2.2, 3.3.3.3")).status).toBe(308);
    expect((await request(server).get("/").set("X-Forwarded-For", ", , 1.1.1.1, ,2.2.2.2,")).status).toBe(200);
  });

  it("(8) never redirects off the canonical host", async () => {
    const { server } = on();
    for (const path of ["//evil.example/", "/\\evil.example", "http://evil.example/x"]) {
      const res = await raw(server, "GET", path, { "x-forwarded-for": FIVE });
      expect(res.status).toBe(308);
      expect(res.headers.location).toBe(CANONICAL);
    }
    const encoded = await raw(server, "GET", "/%2F%2Fevil.example/@x?next=//evil.example", { "x-forwarded-for": FIVE });
    expect(encoded.headers.location).toBe(`${CANONICAL}/%2F%2Fevil.example/@x?next=//evil.example`);
    expect(new URL(encoded.headers.location!).origin).toBe(CANONICAL);
  });

  it("(9) treats HEAD like GET", async () => {
    const { server } = on();
    const refused = await request(server).head("/some/page?x=1").set("X-Forwarded-For", FIVE);
    expect(refused.status).toBe(308);
    expect(refused.headers.location).toBe(`${CANONICAL}/some/page?x=1`);
    expect(refused.headers["cache-control"]).toBe("no-store");
    expect((await request(server).head("/").set("X-Forwarded-For", FIVE).set("X-Origin-Auth", SECRET)).status).toBe(200);
    expect((await request(server).head("/")).status).toBe(200);
  });

  it("(10) refusals carry the helmet headers and never the X-Origin-Auth header or the secret", async () => {
    const { server } = on();
    const wrong = `z${SECRET.slice(1)}`;
    const refusals = [
      await request(server).get("/").set("X-Forwarded-For", FIVE).set("X-Origin-Auth", wrong),
      await request(server).post("/api/scans").set("X-Forwarded-For", FIVE).set("X-Origin-Auth", wrong).send({ target: "8.8.8.8" }),
    ];
    expect(refusals.map(res => res.status)).toEqual([308, 403]);
    for (const res of refusals) {
      expect(res.headers["x-content-type-options"]).toBe("nosniff");
      expect(res.headers["x-frame-options"]).toBe("SAMEORIGIN");
      expect(res.headers["strict-transport-security"]).toBe("max-age=63072000; includeSubDomains");
      expect(res.headers["cross-origin-resource-policy"]).toBe("same-origin");
      expect(res.headers["permissions-policy"]).toBe("camera=(), microphone=(), geolocation=(), payment=()");
      expect(res.headers["x-powered-by"]).toBeUndefined();
      expect(res.headers["x-origin-auth"]).toBeUndefined();
      const everything = JSON.stringify(res.headers) + res.text;
      expect(everything).not.toContain(SECRET);
      expect(everything).not.toContain(wrong);
    }
  });

  it("(11) a 31-character secret leaves the feature off and the warning does not contain it", async () => {
    const short = SECRET.slice(0, 31);
    const { server, warn } = build({ ORIGIN_AUTH_SECRET: short });
    expect(warn).toHaveBeenCalledOnce();
    expect(String(warn.mock.calls[0][0])).not.toContain(short);
    expect(String(warn.mock.calls[0][0])).toContain("ORIGIN_AUTH_SECRET");
    expect(readConfig({ ORIGIN_AUTH_SECRET: short }, vi.fn()).originAuthSecret).toBeNull();
    expect((await request(server).get("/").set("X-Forwarded-For", FIVE)).status).toBe(200);
  });

  it("accepts exactly 32 characters, trims surrounding whitespace, refuses non-ASCII without printing it", () => {
    const warn = vi.fn();
    expect(readConfig({ ORIGIN_AUTH_SECRET: SECRET.slice(0, 32) }, warn).originAuthSecret).toBe(SECRET.slice(0, 32));
    expect(readConfig({ ORIGIN_AUTH_SECRET: `  ${SECRET}\n` }, warn).originAuthSecret).toBe(SECRET);
    expect(warn).not.toHaveBeenCalled();
    const unicode = `${SECRET}\u00e9`;
    expect(readConfig({ ORIGIN_AUTH_SECRET: unicode }, warn).originAuthSecret).toBeNull();
    expect(warn).toHaveBeenCalledOnce();
    expect(String(warn.mock.calls[0][0])).not.toContain(SECRET);
  });

  it("(12) uses CANONICAL_ORIGIN when set and falls back to the default for invalid values", async () => {
    const { server } = on({ CANONICAL_ORIGIN: "https://www.example.test" });
    const res = await request(server).get("/some/page?x=1").set("X-Forwarded-For", FOUR);
    expect(res.headers.location).toBe("https://www.example.test/some/page?x=1");
    const bare = await raw(server, "GET", "//evil.example/", { "x-forwarded-for": FOUR });
    expect(bare.headers.location).toBe("https://www.example.test");
    for (const value of ["https://example.test/path", "javascript:alert(1)", "ftp://example.test", "https://user:pw@example.test", "nonsense"]) {
      const warn = vi.fn();
      expect(readConfig({ CANONICAL_ORIGIN: value }, warn).canonicalOrigin).toBe(CANONICAL);
      expect(warn).toHaveBeenCalledOnce();
    }
    expect(readConfig({ CANONICAL_ORIGIN: "https://Example.TEST/" }).canonicalOrigin).toBe("https://example.test");
  });
});
