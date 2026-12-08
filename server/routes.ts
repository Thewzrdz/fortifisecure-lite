import crypto from "node:crypto";
import type { Express } from "express";
import { threatTargetSchema } from "@shared/schema";
import type { AbuseIpData, ProviderResult, ThreatScan, UrlscanData } from "@shared/types";
import type { AppConfig } from "./config";
import { parseTarget } from "./indicator";
import { clientKey, createRateLimiter } from "./rate-limit";
import { resolvePublicAddresses } from "./resolve";
import { createScanStore } from "./scan-store";
import { scanWithVirusTotal } from "./virustotal";
import { scanWithUrlscan } from "./urlscan";
import { lookupAbuseIp } from "./abuseipdb";

export const TTL_MS = 30 * 60 * 1000;

export interface Providers {
  virusTotal: typeof scanWithVirusTotal;
  urlscan: typeof scanWithUrlscan;
  abuseIPDB: typeof lookupAbuseIp;
}

export interface RouteDeps {
  config: AppConfig;
  now?: () => number;
  providers?: Providers;
  resolveHost?: (hostname: string) => Promise<string[]>;
  maxScans?: number;
}

function unavailable<T = unknown>(reason: string): ProviderResult<T> {
  return { status: "not_applicable", reason };
}

function refreshStatus(scan: ThreatScan): void {
  const pending = Object.values(scan.providers).some(provider => provider.status === "pending");
  scan.status = pending ? "pending" : "complete";
}

export function registerRoutes(app: Express, deps: RouteDeps): void {
  const now = deps.now ?? Date.now;
  const providers: Providers = deps.providers ?? { virusTotal: scanWithVirusTotal, urlscan: scanWithUrlscan, abuseIPDB: lookupAbuseIp };
  const resolveHost = deps.resolveHost ?? resolvePublicAddresses;
  const scans = createScanStore({ maxEntries: deps.maxScans ?? 500, now });
  const perClient = createRateLimiter({ limit: deps.config.perClientLimit, windowMs: 60_000, now });
  const global = createRateLimiter({ limit: deps.config.globalLimit, windowMs: 60_000, now });

  async function runScan(scan: ThreatScan, scanUrl?: string, hostname?: string): Promise<void> {
    const ipTargets = scan.targetType === "ipv4" || scan.targetType === "ipv6"
      ? [scan.target] : hostname ? await resolveHost(hostname) : [];
    const abuseLookup = hostname && !ipTargets.length
      ? Promise.resolve(unavailable<AbuseIpData>("The host did not resolve to a public IP address."))
      : providers.abuseIPDB(ipTargets);
    await Promise.all([
      providers.virusTotal(scan.target, scan.targetType, existing => {
        scan.providers.virusTotal = existing;
        refreshStatus(scan);
      }).then(result => {
        scan.providers.virusTotal = result;
        refreshStatus(scan);
      }),
      (scanUrl ? providers.urlscan(scanUrl) : Promise.resolve(unavailable<UrlscanData>("urlscan supports URL and domain scans only."))).then(result => {
        scan.providers.urlscan = result;
        refreshStatus(scan);
      }),
      abuseLookup.then(result => {
        scan.providers.abuseIPDB = result;
        refreshStatus(scan);
      }),
    ]);
  }

  app.post("/api/scans", (req, res) => {
    if (!perClient.take(clientKey(req.ip ?? req.socket.remoteAddress))) {
      res.set("Retry-After", "60");
      return res.status(429).json({ error: "Too many lookup requests. Try again in a minute." });
    }
    if (!global.take("all")) {
      res.set("Retry-After", "60");
      return res.status(503).json({ error: "The service is busy. Try again in a minute." });
    }
    const parsed = threatTargetSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Request must contain only a non-empty target string." });
    const result = parseTarget(parsed.data.target);
    if (!result.ok) return res.status(400).json({ error: result.error });
    const target = result.value;
    const createdAt = now();
    const scan: ThreatScan = {
      id: crypto.randomBytes(24).toString("base64url"), target: target.target, targetType: target.type,
      createdAt: new Date(createdAt).toISOString(), expiresAt: new Date(createdAt + TTL_MS).toISOString(),
      status: "pending",
      providers: {
        virusTotal: { status: "pending", reason: "VirusTotal lookup is queued." },
        urlscan: target.scanUrl ? { status: "pending", reason: "urlscan analysis is queued." } : unavailable<UrlscanData>("urlscan supports URL and domain scans only."),
        abuseIPDB: { status: "pending", reason: "AbuseIPDB lookup is queued." },
      },
    };
    scans.add(scan);
    void runScan(scan, target.scanUrl, target.hostname);
    return res.status(202).json(scan);
  });

  app.get("/api/scans/:id", (req, res) => {
    res.set("Cache-Control", "no-store");
    const scan = scans.get(req.params.id);
    if (!scan) return res.status(404).json({ error: "Scan was not found or has expired." });
    return res.json(scan);
  });

  app.get("/api/scans/:id/urlscan-screenshot", async (req, res) => {
    const scan = scans.get(req.params.id);
    const screenshot = scan?.providers.urlscan.data?.screenshot;
    if (!screenshot) return res.status(404).json({ error: "Screenshot is not available." });
    let source: URL;
    try { source = new URL(screenshot); } catch { return res.status(404).json({ error: "Screenshot URL is invalid." }); }
    if (source.protocol !== "https:" || source.hostname !== "urlscan.io" || !source.pathname.startsWith("/screenshots/")) {
      return res.status(400).json({ error: "Screenshot source is not permitted." });
    }
    try {
      const response = await fetch(source, { signal: AbortSignal.timeout(12_000) });
      const contentType = response.headers.get("content-type") ?? "";
      if (!response.ok || !contentType.startsWith("image/")) return res.status(502).json({ error: "Screenshot could not be fetched." });
      const body = Buffer.from(await response.arrayBuffer());
      res.set("Content-Type", contentType);
      res.set("Cache-Control", "public, max-age=3600, stale-while-revalidate=86400");
      return res.send(body);
    } catch {
      return res.status(504).json({ error: "Screenshot request timed out." });
    }
  });
}
