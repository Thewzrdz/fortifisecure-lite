import crypto from "node:crypto";
import type { Express, Request } from "express";
import { threatTargetSchema } from "@shared/schema";
import type { AbuseIpData, ProviderResult, ThreatScan, UrlscanData } from "@shared/types";
import { parseTarget } from "./indicator";
import { resolvePublicAddresses } from "./resolve";
import { scanWithVirusTotal } from "./virustotal";
import { scanWithUrlscan } from "./urlscan";
import { lookupAbuseIp } from "./abuseipdb";

const TTL_MS = 30 * 60 * 1000;
const MAX_SCANS = 500;
const scans = new Map<string, ThreatScan>();

function unavailable<T = unknown>(reason: string): ProviderResult<T> {
  return { status: "not_applicable", reason };
}

function refreshStatus(scan: ThreatScan): void {
  const pending = Object.values(scan.providers).some(provider => provider.status === "pending");
  scan.status = pending ? "pending" : "complete";
}

async function runScan(scan: ThreatScan, scanUrl?: string, hostname?: string): Promise<void> {
  const ipTargets = scan.targetType === "ipv4" || scan.targetType === "ipv6"
    ? [scan.target] : hostname ? await resolvePublicAddresses(hostname) : [];
  const abuseLookup = hostname && !ipTargets.length
    ? Promise.resolve(unavailable<AbuseIpData>("The host did not resolve to a public IP address."))
    : lookupAbuseIp(ipTargets);
  await Promise.all([
    scanWithVirusTotal(scan.target, scan.targetType, existing => {
      scan.providers.virusTotal = existing;
      refreshStatus(scan);
    }).then(result => {
      scan.providers.virusTotal = result;
      refreshStatus(scan);
    }),
    (scanUrl ? scanWithUrlscan(scanUrl) : Promise.resolve(unavailable<UrlscanData>("urlscan supports URL and domain scans only."))).then(result => {
      scan.providers.urlscan = result;
      refreshStatus(scan);
    }),
    abuseLookup.then(result => {
      scan.providers.abuseIPDB = result;
      refreshStatus(scan);
    }),
  ]);
}

function clientIp(req: Request): string {
  return req.ip || req.socket.remoteAddress || "unknown";
}

const requests = new Map<string, number[]>();
function allowScan(req: Request): boolean {
  const now = Date.now();
  const ip = clientIp(req);
  const timestamps = (requests.get(ip) ?? []).filter(value => now - value < 60_000);
  if (timestamps.length >= 10) return false;
  timestamps.push(now);
  requests.set(ip, timestamps);
  return true;
}

function pruneScans(): void {
  const now = Date.now();
  Array.from(scans.entries()).forEach(([id, scan]) => {
    if (Date.parse(scan.expiresAt) <= now) scans.delete(id);
  });
  while (scans.size >= MAX_SCANS) scans.delete(scans.keys().next().value!);
}

export function registerRoutes(app: Express): void {
  app.post("/api/scans", (req, res) => {
    if (!allowScan(req)) return res.status(429).json({ error: "Too many scan requests. Try again in a minute." });
    const parsed = threatTargetSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Request must contain only a non-empty target string." });
    const result = parseTarget(parsed.data.target);
    if (!result.ok) return res.status(400).json({ error: result.error });
    const target = result.value;
    pruneScans();
    const now = new Date();
    const scan: ThreatScan = {
      id: crypto.randomBytes(24).toString("base64url"), target: target.target, targetType: target.type,
      createdAt: now.toISOString(), expiresAt: new Date(now.getTime() + TTL_MS).toISOString(),
      status: "pending",
      providers: {
        virusTotal: { status: "pending", reason: "VirusTotal lookup is queued." },
        urlscan: target.scanUrl ? { status: "pending", reason: "urlscan analysis is queued." } : unavailable<UrlscanData>("urlscan supports URL and domain scans only."),
        abuseIPDB: { status: "pending", reason: "AbuseIPDB lookup is queued." },
      },
    };
    scans.set(scan.id, scan);
    void runScan(scan, target.scanUrl, target.hostname);
    return res.status(202).json(scan);
  });

  app.get("/api/scans/:id", (req, res) => {
    pruneScans();
    const scan = scans.get(req.params.id);
    if (!scan) return res.status(404).json({ error: "Scan was not found or has expired." });
    res.set("Cache-Control", "no-store");
    return res.json(scan);
  });

  app.get("/api/scans/:id/urlscan-screenshot", async (req, res) => {
    pruneScans();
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
