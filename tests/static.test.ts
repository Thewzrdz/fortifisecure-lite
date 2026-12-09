import { afterAll, beforeAll, describe, expect, it } from "vitest";
import express from "express";
import request from "supertest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { registerStatic } from "../server/static";

let dir: string;
let app: express.Express;

beforeAll(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "static-test-"));
  fs.mkdirSync(path.join(dir, "assets"));
  fs.writeFileSync(path.join(dir, "index.html"), "<!doctype html><html>INDEX</html>");
  fs.writeFileSync(path.join(dir, "assets", "real.js"), "console.log('real');");
  fs.writeFileSync(path.join(dir, "service-worker.js"), "// sw");
  app = express();
  registerStatic(app, dir);
});

afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

describe("static serving", () => {
  it("serves index.html for / and extensionless routes with no-store caching", async () => {
    for (const p of ["/", "/some/page", "/anything/else"]) {
      const res = await request(app).get(p);
      expect(res.status).toBe(200);
      expect(res.headers["content-type"]).toMatch(/text\/html/);
      expect(res.headers["cache-control"]).toBe("no-cache, no-store, must-revalidate");
      expect(res.text).toContain("INDEX");
    }
  });

  it("serves a real hashed asset with immutable caching", async () => {
    const res = await request(app).get("/assets/real.js");
    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toBe("public, max-age=31536000, immutable");
    expect(res.text).toContain("real");
  });

  it("404s a missing asset, not HTML", async () => {
    const res = await request(app).get("/assets/index-OLD.js");
    expect(res.status).toBe(404);
    expect(res.headers["content-type"]).not.toMatch(/html/);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.text).not.toContain("INDEX");
  });

  it.each(["/missing.css", "/robots-nope.txt", "/x/y/foo.map", "/assets/noext"])("404s %s", async p => {
    const res = await request(app).get(p);
    expect(res.status).toBe(404);
    expect(res.text).not.toContain("INDEX");
  });

  it("serves the service worker as JavaScript with no-cache", async () => {
    const res = await request(app).get("/service-worker.js");
    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toMatch(/javascript/);
    expect(res.headers["cache-control"]).toBe("no-cache");
  });

  it("does not serve files outside the directory", async () => {
    for (const p of ["/assets/..%2f..%2fpackage.json", "/assets/../../package.json", "/..%2fpackage.json"]) {
      const res = await request(app).get(p);
      expect(res.status).not.toBe(200);
      expect(res.text).not.toContain('"name"');
    }
  });
});

describe("client/public/service-worker.js", () => {
  const src = fs.readFileSync(path.join(__dirname, "..", "client", "public", "service-worker.js"), "utf8");
  it("removes itself and has no fetch handler", () => {
    expect(src).toContain("skipWaiting");
    expect(src).toContain("unregister");
    expect(src).toContain("caches.delete");
    expect(src).not.toContain('addEventListener("fetch"');
    expect(src).not.toContain("addEventListener('fetch'");
  });
});
