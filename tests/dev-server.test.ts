import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import request from "supertest";
import type { ViteDevServer } from "vite";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { setupVite } from "../server/vite";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
// Vite serves files by absolute path under /@fs/, for example /@fs/home/user/repo/package.json.
const packageJsonPath = "/@fs/" + path.join(root, "package.json").split(path.sep).join("/").replace(/^\/+/, "");

describe("development server (Vite middleware)", () => {
  const app = express();
  const httpServer = createServer(app);
  let vite: ViteDevServer | undefined;

  beforeAll(async () => {
    vite = await setupVite(app, httpServer);
  }, 60_000);

  afterAll(async () => {
    await vite?.close();
  });

  it("refuses a request whose Host is not localhost or an IP address (DNS rebinding)", async () => {
    const res = await request(app).get(packageJsonPath).set("Host", "attacker.example");
    expect(res.status).toBe(403);
  });

  it("still serves the request when the Host is 127.0.0.1", async () => {
    const res = await request(app).get(packageJsonPath).set("Host", "127.0.0.1:5000");
    expect(res.status).toBe(200);
  });

  it("keeps running after a request with a malformed URL", async () => {
    const exit = vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    await request(app).get("/%E0%A4%A").set("Host", "127.0.0.1:5000");
    expect(exit).not.toHaveBeenCalled();
  });

  it("runs the HMR websocket on the app's own HTTP server instead of a separate port on all interfaces", () => {
    const hmr = vite?.config.server.hmr;
    expect(typeof hmr === "object" && hmr !== null ? hmr.server : undefined).toBe(httpServer);
  });
});
