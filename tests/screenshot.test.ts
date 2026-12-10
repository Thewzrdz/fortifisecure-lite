import { describe, expect, it } from "vitest";
import { allowedScreenshotUrl, fetchScreenshot } from "../server/screenshot";
import request from "supertest";
import { createApp } from "../server/app";
import { readConfig } from "../server/config";
import { flush, json, mockFetch, unexpected } from "./helpers";

const UUID = "0b0e1a2c-3d4e-4f50-8a6b-7c8d9e0f1a2b";
const GOOD = `https://urlscan.io/screenshots/${UUID}.png`;

describe("allowedScreenshotUrl", () => {
  it("accepts only the exact urlscan screenshot form", () => {
    expect(allowedScreenshotUrl(GOOD)?.href).toBe(GOOD);
  });
  it.each([
    `http://urlscan.io/screenshots/${UUID}.png`,
    `https://URLSCAN.IO.evil.example/screenshots/${UUID}.png`,
    `https://urlscan.io:444/screenshots/${UUID}.png`,
    `https://a:b@urlscan.io/screenshots/${UUID}.png`,
    `https://urlscan.io/screenshots/${UUID}.png?x=1`,
    `https://urlscan.io/screenshots/${UUID}.png#x`,
    `https://urlscan.io/screenshots/${UUID}.svg`,
    "https://urlscan.io/screenshots/../../api/v1/search/",
    "https://urlscan.io/screenshots/%2e%2e/api.png",
    "https://urlscan.io/",
    "javascript:alert(1)",
    "",
  ])("rejects %s", value => {
    expect(allowedScreenshotUrl(value)).toBeNull();
  });
  it("rejects non-strings", () => {
    expect(allowedScreenshotUrl(undefined)).toBeNull();
    expect(allowedScreenshotUrl({ href: GOOD })).toBeNull();
  });
});

describe("fetchScreenshot", () => {
  const url = new URL(GOOD);

  it("refuses redirects", async () => {
    const { calls } = mockFetch(() => new Response(new Uint8Array([1]), { headers: { "content-type": "image/png" } }));
    await fetchScreenshot(url);
    expect(calls[0].init?.redirect).toBe("error");
  });

  it("returns PNG bytes", async () => {
    mockFetch(() => new Response(new Uint8Array([137, 80, 78, 71]), { headers: { "content-type": "image/png" } }));
    const result = await fetchScreenshot(url);
    expect(result).toMatchObject({ ok: true, contentType: "image/png" });
  });

  it.each(["image/svg+xml", "text/html", "application/json", ""])("rejects content type %j", async type => {
    mockFetch(() => new Response("<svg onload=alert(1)>", { headers: type ? { "content-type": type } : {} }));
    expect(await fetchScreenshot(url)).toEqual({ ok: false, status: 502, error: "Screenshot could not be fetched." });
  });

  it("rejects a body over the size cap", async () => {
    mockFetch(() => new Response(new Uint8Array(2048), { headers: { "content-type": "image/png" } }));
    expect((await fetchScreenshot(url, { maxBytes: 1024 })).ok).toBe(false);
  });

  it("maps upstream errors and timeouts", async () => {
    mockFetch(() => json({}, 500));
    expect(await fetchScreenshot(url)).toMatchObject({ ok: false, status: 502 });
    mockFetch(() => { throw new DOMException("t", "TimeoutError"); });
    expect(await fetchScreenshot(url)).toMatchObject({ ok: false, status: 504 });
  });
});

describe("GET /api/scans/:id/urlscan-screenshot", () => {
  async function scanWithScreenshot(screenshot: string) {
    const app = createApp({
      resolveHost: async () => [],
      providers: {
        virusTotal: async () => ({ status: "complete", reason: "ok" }),
        urlscan: async () => ({ status: "complete", reason: "ok", data: { screenshot } }),
        abuseIPDB: async () => ({ status: "not_applicable", reason: "none" }),
      },
    });
    const { body } = await request(app).post("/api/scans").send({ target: "example.com" });
    await flush();
    return { app, path: `/api/scans/${body.id}/urlscan-screenshot` };
  }

  it("proxies an allowlisted PNG with a sandbox CSP", async () => {
    const { app, path } = await scanWithScreenshot(GOOD);
    const { calls } = mockFetch(url => url.href === GOOD
      ? new Response(new Uint8Array([137, 80, 78, 71]), { headers: { "content-type": "image/png" } })
      : unexpected(url));
    const res = await request(app).get(path);
    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toBe("image/png");
    expect(res.headers["content-security-policy"]).toBe("default-src 'none'; sandbox");
    expect(calls).toHaveLength(1);
  });

  it.each([
    "https://urlscan.io/screenshots/../api/v1/user/quotas/",
    `https://urlscan.io/screenshots/${UUID}.png?redirect=https://evil.example`,
    "http://169.254.169.254/latest/meta-data/",
  ])("refuses %s without fetching", async screenshot => {
    const { app, path } = await scanWithScreenshot(screenshot);
    const { stub } = mockFetch(unexpected);
    const res = await request(app).get(path);
    expect(res.status).toBe(400);
    expect(stub).not.toHaveBeenCalled();
  });

  it("returns 404 for an unknown scan", async () => {
    const { app } = await scanWithScreenshot(GOOD);
    expect((await request(app).get("/api/scans/nope/urlscan-screenshot")).status).toBe(404);
  });
});

describe("screenshot proxy rate limit", () => {
  it("refuses a client with 429 after 30 screenshot requests in a minute, without fetching", async () => {
    const app = createApp({
      resolveHost: async () => [],
      providers: {
        virusTotal: async () => ({ status: "complete", reason: "ok" }),
        urlscan: async () => ({ status: "complete", reason: "ok", data: { screenshot: GOOD } }),
        abuseIPDB: async () => ({ status: "not_applicable", reason: "none" }),
      },
    });
    const { body } = await request(app).post("/api/scans").send({ target: "example.com" });
    await flush();
    const path = `/api/scans/${body.id}/urlscan-screenshot`;
    const { calls } = mockFetch(url => url.href === GOOD
      ? new Response(new Uint8Array([137, 80, 78, 71]), { headers: { "content-type": "image/png" } })
      : unexpected(url));
    for (let i = 0; i < 30; i++) expect((await request(app).get(path)).status).toBe(200);
    const refused = await request(app).get(path);
    expect(refused.status).toBe(429);
    expect(refused.headers["retry-after"]).toBe("60");
    expect(calls).toHaveLength(30);
  });
});

describe("screenshot proxy rate limit behind the proxy chain", () => {
  // X-Forwarded-For as measured on fortifisecure.replit.app (see server/proxy-trust.ts): the visitor is
  // fourth from the right; anything further left is client-supplied and must not change the key.
  const via = (visitor: string, forged: string) => `${forged}, ${visitor}, 34.117.33.233, 35.191.0.10,34.16.170.249`;

  it("keys on the visitor the scan limiter sees, not the socket peer or a forged prefix", async () => {
    const app = createApp({
      // Default policy with no workspace settings, so the result does not depend on the shell's environment.
      config: readConfig({}),
      resolveHost: async () => [],
      providers: {
        virusTotal: async () => ({ status: "complete", reason: "ok" }),
        urlscan: async () => ({ status: "complete", reason: "ok", data: { screenshot: GOOD } }),
        abuseIPDB: async () => ({ status: "not_applicable", reason: "none" }),
      },
    });
    const { body } = await request(app).post("/api/scans").send({ target: "example.com" });
    await flush();
    const path = `/api/scans/${body.id}/urlscan-screenshot`;
    const { calls } = mockFetch(url => url.href === GOOD
      ? new Response(new Uint8Array([137, 80, 78, 71]), { headers: { "content-type": "image/png" } })
      : unexpected(url));
    for (let i = 0; i < 30; i++) {
      const res = await request(app).get(path).set("X-Forwarded-For", via("198.51.100.7", `203.0.113.${i + 1}`));
      expect(res.status).toBe(200);
    }
    const refused = await request(app).get(path).set("X-Forwarded-For", via("198.51.100.7", "203.0.113.200"));
    expect(refused.status).toBe(429);
    expect(refused.headers["retry-after"]).toBe("60");
    // Another visitor behind the same proxies still gets through: the key is the visitor, not the hosting hop.
    const other = await request(app).get(path).set("X-Forwarded-For", via("198.51.100.8", "203.0.113.1"));
    expect(other.status).toBe(200);
    expect(calls).toHaveLength(31);
  });
});
