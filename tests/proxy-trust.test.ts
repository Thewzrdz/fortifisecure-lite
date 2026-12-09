import { describe, expect, it } from "vitest";
import request from "supertest";
import type { Express } from "express";
import { createApp } from "../server/app";
import { readConfig } from "../server/config";
import { CLOUDFLARE_RANGES } from "../server/cloudflare-ips";
import { TRUSTED_FORWARDED_HOPS, trustMeasuredProxies } from "../server/proxy-trust";
import { clientKey } from "../server/rate-limit";
import type { Providers } from "../server/routes";

// X-Forwarded-For exactly as measured on production (the socket peer there is 127.0.0.1, as in
// these tests). Note the missing space before the last entry.
const PATH_A_PLAIN = "203.0.113.7, 104.23.251.135, 34.111.179.208, 35.191.67.54,136.85.253.212";
const PATH_A_FORGED = "203.0.113.9,203.0.113.7, 104.22.193.15, 34.111.179.208, 35.191.67.30,34.16.170.249";
const PATH_B_PLAIN = "203.0.113.7, 34.117.33.233, 35.191.49.245,136.85.253.212";
const PATH_B_FORGED = "203.0.113.9, 203.0.113.7, 34.117.33.233, 35.191.67.54,136.85.253.212";
const VISITOR = "203.0.113.7";

/** fortifisecure.com: client prefix (if any), visitor, Cloudflare edge, Google LB, Google front end, hosting hop. */
const pathA = (visitor: string, forged?: string) =>
  `${forged ? `${forged},` : ""}${visitor}, 104.23.251.135, 34.111.179.208, 35.191.67.54,136.85.253.212`;
/** fortifisecure.replit.app: client prefix (if any), visitor, Google LB, Google front end, hosting hop. */
const pathB = (visitor: string, forged?: string) =>
  `${forged ? `${forged}, ` : ""}${visitor}, 34.117.33.233, 35.191.49.245,136.85.253.212`;

const providers: Providers = {
  virusTotal: async () => ({ status: "complete", reason: "ok" }),
  urlscan: async () => ({ status: "complete", reason: "ok" }),
  abuseIPDB: async () => ({ status: "complete", reason: "ok" }),
};

/** The real app with its production default config, plus a probe route that reports what the limiter keys on. */
function app(env: NodeJS.ProcessEnv = {}): Express {
  const server = createApp({ config: readConfig(env), providers, resolveHost: async () => [] });
  server.get("/__probe", (req, res) => res.json({ ip: req.ip ?? null, key: clientKey(req.ip) }));
  return server;
}

async function probe(server: Express, xff?: string, headers: Record<string, string> = {}) {
  let call = request(server).get("/__probe");
  if (xff !== undefined) call = call.set("X-Forwarded-For", xff);
  for (const [name, value] of Object.entries(headers)) call = call.set(name, value);
  const res = await call;
  expect(res.status).toBe(200);
  return res.body as { ip: string | null; key: string };
}

const scan = (server: Express, xff: string) =>
  request(server).post("/api/scans").set("X-Forwarded-For", xff).send({ target: "not a target" });

describe("trustMeasuredProxies", () => {
  it("trusts the socket peer and the platform hops, index 4 only for Cloudflare, nothing beyond", () => {
    expect(TRUSTED_FORWARDED_HOPS).toBe(3);
    for (let i = 0; i <= 3; i += 1) expect(trustMeasuredProxies("203.0.113.9", i)).toBe(true);
    expect(trustMeasuredProxies("104.23.251.135", 4)).toBe(true);
    expect(trustMeasuredProxies("2606:4700::1", 4)).toBe(true);
    expect(trustMeasuredProxies("::ffff:162.158.1.2", 4)).toBe(true);
    expect(trustMeasuredProxies(VISITOR, 4)).toBe(false);
    expect(trustMeasuredProxies("not-an-address", 4)).toBe(false);
    expect(trustMeasuredProxies("104.23.251.135", 5)).toBe(false);
    expect(trustMeasuredProxies("127.0.0.1", 6)).toBe(false);
  });

  it("covers the Cloudflare edges seen in production and only published ranges", () => {
    expect(CLOUDFLARE_RANGES).toHaveLength(22);
    for (const edge of ["104.23.251.135", "104.22.193.15", "172.70.1.1", "162.158.2.2"]) expect(trustMeasuredProxies(edge, 4)).toBe(true);
    for (const hop of ["34.111.179.208", "34.117.33.233", "35.191.67.54", "136.85.253.212", "34.16.170.249"]) expect(trustMeasuredProxies(hop, 4)).toBe(false);
  });
});

describe("req.ip with the default policy (TRUST_PROXY unset)", () => {
  it("path A (Cloudflare) plain resolves to the visitor", async () => {
    expect(await probe(app(), PATH_A_PLAIN)).toEqual({ ip: VISITOR, key: VISITOR });
  });

  it("path A with a forged leftmost entry resolves to the visitor", async () => {
    expect((await probe(app(), PATH_A_FORGED)).ip).toBe(VISITOR);
    expect((await probe(app(), pathA(VISITOR, "198.51.100.1, 104.23.251.135"))).ip).toBe(VISITOR);
  });

  it("path B (direct) plain resolves to the visitor", async () => {
    expect(await probe(app(), PATH_B_PLAIN)).toEqual({ ip: VISITOR, key: VISITOR });
  });

  it("path B with a forged leftmost entry resolves to the visitor", async () => {
    expect((await probe(app(), PATH_B_FORGED)).ip).toBe(VISITOR);
  });

  it("path B with a forged Cloudflare address left of the client still resolves to the client", async () => {
    expect((await probe(app(), pathB(VISITOR, "198.51.100.66, 104.23.251.135"))).ip).toBe(VISITOR);
  });

  it("path B ignores a forged CF-Connecting-IP (and True-Client-IP)", async () => {
    const forged = { "CF-Connecting-IP": "198.51.100.200", "True-Client-IP": "198.51.100.201" };
    expect(await probe(app(), PATH_B_PLAIN, forged)).toEqual({ ip: VISITOR, key: VISITOR });
  });

  it("does not throw without X-Forwarded-For (keys on the socket peer) or with an empty or junk one", async () => {
    const { ip, key } = await probe(app());
    expect(ip).toMatch(/^(::ffff:)?127\.0\.0\.1$/);
    expect(key).toBe("127.0.0.1");
    for (const xff of ["", "junk", ", ,"]) expect(typeof (await probe(app(), xff)).key).toBe("string");
    expect((await request(app()).post("/api/scans").send({ target: "not a target" })).status).toBe(400);
  });

  it("keys an IPv6 visitor by its /64 and an IPv4-mapped visitor by its IPv4 address", async () => {
    expect(await probe(app(), pathB("2001:db8:1:2::1"))).toEqual({ ip: "2001:db8:1:2::1", key: "2001:0db8:0001:0002::/64" });
    expect((await probe(app(), pathA("2001:db8:1:2:aaaa::9"))).key).toBe("2001:0db8:0001:0002::/64");
    expect((await probe(app(), pathB(`::ffff:${VISITOR}`))).key).toBe(VISITOR);
  });
});

describe("per-client scan limit on the measured chains", () => {
  it.each([
    ["path A", pathA],
    ["path B", pathB],
  ])("%s: ten requests rotating a forged leftmost entry are served, the 11th is 429, another visitor is still served", async (_name, chain) => {
    const server = app();
    for (let i = 0; i < 10; i += 1) expect((await scan(server, chain(VISITOR, `203.0.113.${i}`))).status).toBe(400);
    const limited = await scan(server, chain(VISITOR, "203.0.113.99"));
    expect(limited.status).toBe(429);
    expect(limited.headers["retry-after"]).toBe("60");
    expect((await scan(server, chain("203.0.113.8", "203.0.113.99"))).status).toBe(400);
  });

  it("counts a visitor once across both paths", async () => {
    const server = app();
    for (let i = 0; i < 5; i += 1) expect((await scan(server, pathA(VISITOR, `203.0.113.${i}`))).status).toBe(400);
    for (let i = 5; i < 10; i += 1) expect((await scan(server, pathB(VISITOR, `203.0.113.${i}`))).status).toBe(400);
    expect((await scan(server, pathA(VISITOR))).status).toBe(429);
    expect((await scan(server, pathB(VISITOR))).status).toBe(429);
  });

  it("two IPv6 addresses in one /64 share a bucket; a different /64 does not", async () => {
    const server = app();
    for (let i = 0; i < 10; i += 1) expect((await scan(server, pathB(`2001:db8:1:2::${i + 1}`))).status).toBe(400);
    expect((await scan(server, pathB("2001:db8:1:2:aaaa:bbbb:cccc:dddd"))).status).toBe(429);
    expect((await scan(server, pathA("2001:db8:1:2:ffff::1"))).status).toBe(429);
    expect((await scan(server, pathB("2001:db8:1:3::1"))).status).toBe(400);
  });
});

describe("TRUST_PROXY override", () => {
  it("still applies its current meanings instead of the default policy", async () => {
    expect((await probe(app({ TRUST_PROXY: "1" }), PATH_A_PLAIN)).ip).toBe("136.85.253.212");
    expect((await probe(app({ TRUST_PROXY: "4" }), PATH_B_FORGED)).ip).toBe(VISITOR);
    expect((await probe(app({ TRUST_PROXY: "loopback, 136.85.253.212" }), PATH_B_PLAIN)).ip).toBe("35.191.49.245");
    for (const value of ["0", "false"]) expect((await probe(app({ TRUST_PROXY: value }), PATH_A_PLAIN)).key).toBe("127.0.0.1");
  });
});
