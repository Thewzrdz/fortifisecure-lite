import { describe, expect, it } from "vitest";
import request from "supertest";
import { createApp } from "../server/app";
import { readConfig } from "../server/config";

function app(allowedOrigins: string[] = []) {
  return createApp({
    config: { ...readConfig({}), allowedOrigins },
    resolveHost: async () => [],
    providers: {
      virusTotal: async () => ({ status: "complete", reason: "ok" }),
      urlscan: async () => ({ status: "complete", reason: "ok" }),
      abuseIPDB: async () => ({ status: "complete", reason: "ok" }),
    },
  });
}

describe("CORS", () => {
  it("is same-origin only by default: no CORS headers for any cross-origin caller", async () => {
    const server = app();
    const preflight = await request(server).options("/api/scans")
      .set("Origin", "https://evil.example").set("Access-Control-Request-Method", "POST").set("Access-Control-Request-Headers", "content-type");
    expect(preflight.headers["access-control-allow-origin"]).toBeUndefined();
    expect(preflight.headers["access-control-allow-methods"]).toBeUndefined();
    const simple = await request(server).post("/api/scans").set("Origin", "https://evil.example").send({ target: "8.8.8.8" });
    expect(simple.headers["access-control-allow-origin"]).toBeUndefined();
    expect(simple.headers.vary).toMatch(/Origin/);
  });

  it("needs no CORS for same-origin calls", async () => {
    const res = await request(app()).post("/api/scans").send({ target: "8.8.8.8" });
    expect(res.status).toBe(202);
    expect(res.headers["access-control-allow-origin"]).toBeUndefined();
  });

  it("allows only listed origins and never credentials", async () => {
    const server = app(readConfig({ ALLOWED_ORIGINS: "https://allowed.example/some/path" }).allowedOrigins);
    const allowed = await request(server).options("/api/scans").set("Origin", "https://allowed.example").set("Access-Control-Request-Method", "POST");
    expect(allowed.status).toBe(204);
    expect(allowed.headers["access-control-allow-origin"]).toBe("https://allowed.example");
    expect(allowed.headers["access-control-allow-methods"]).toBe("GET, POST");
    expect(allowed.headers["access-control-allow-headers"]).toBe("Content-Type");
    expect(allowed.headers["access-control-allow-credentials"]).toBeUndefined();
    const created = await request(server).post("/api/scans").set("Origin", "https://allowed.example").send({ target: "8.8.8.8" });
    expect(created.status).toBe(202);
    expect(created.headers["access-control-allow-origin"]).toBe("https://allowed.example");
    const other = await request(server).get("/api/scans/x").set("Origin", "https://evil.example");
    expect(other.headers["access-control-allow-origin"]).toBeUndefined();
    const lookalike = await request(server).get("/api/scans/x").set("Origin", "https://allowed.example.evil.example");
    expect(lookalike.headers["access-control-allow-origin"]).toBeUndefined();
  });
});
