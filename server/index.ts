import express from "express";
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createApp } from "./app";
import { readConfig } from "./config";

// The production build replaces NODE_ENV with a constant, so these checks must stay inline.
const app = createApp({ config: readConfig(), contentSecurityPolicy: process.env.NODE_ENV === "production" });
const httpServer = createServer(app);

if (process.env.NODE_ENV === "production") {
  const publicDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "public");
  app.use(express.static(publicDir));
  app.get("*", (_req, res) => res.sendFile(path.join(publicDir, "index.html")));
} else {
  // Loaded lazily so the production bundle does not import Vite.
  const { setupVite } = await import("./vite");
  await setupVite(app, httpServer);
}

// Empty values from a copied .env.example fall back to the defaults.
const port = Number(process.env.PORT || 5000);
const host = process.env.HOST || "127.0.0.1";
httpServer.listen(port, host, () => console.log(`Server listening on http://${host}:${port}`));
