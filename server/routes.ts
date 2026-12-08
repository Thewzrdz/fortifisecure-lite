import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import type { Express, Request } from "express";
import { threatTargetSchema } from "@shared/schema";
import type { ProviderResult, TargetType, ThreatScan, UrlscanData } from "@shared/types";
import { scanWithVirusTotal } from "./virustotal";
import { scanWithUrlscan } from "./urlscan";
import { lookupAbuseIp } from "./abuseipdb";

const TTL_MS = 30 * 60 * 1000;
const MAX_SCANS = 500;
const scans = new Map<string, ThreatScan>();

function isDomain(value: string): boolean {
  if (value.length > 253 || value.includes("..")) return false;
  const labels = value.split(".");
  return labels.length >= 2 && labels.every(label => /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label));
}

export function parseTarget(input: string): { target: string; type: TargetType; scanUrl?: string; hostname?: string } {
  const value = input.trim();
  if (/^[a-fA-F0-9]{32}$/.test(value)) return { target: value.toLowerCase(), type: "md5" };
  if (/^[a-fA-F0-9]{40}$/.test(value)) return { target: value.toLowerCase(), type: "sha1" };
  if (/^[a-fA-F0-9]{64}$/.test(value)) return { target: value.toLowerCase(), type: "sha256" };
  const ipVersion = net.isIP(value);
  if (ipVersion === 4) return { target: value, type: "ipv4" };
  if (ipVersion === 6) return { target: value, type: "ipv6" };
  if (/^https?:\/\//i.test(value)) {
    let parsed: URL;
    try { parsed = new URL(value); } catch { throw new Error("Target must be a valid HTTP or HTTPS URL."); }
    if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname || parsed.username || parsed.password) {
      throw new Error("Target must be a valid HTTP or HTTPS URL without credentials.");
    }
    return { target: parsed.toString(), type: "url", scanUrl: parsed.toString(), hostname: parsed.hostname };
  }
  if (isDomain(value)) return { target: value.toLowerCase(), type: "domain", scanUrl: `https://${value}/`, hostname: value };
  throw new Error("Target must be exactly an IPv4, IPv6, domain, HTTP(S) URL, MD5, SHA-1, or SHA-256 value.");
}

function unavailable<T = unknown>(reason: string): ProviderResult<T> {
  return { status: "not_applicable", reason };
}

function refreshStatus(scan: ThreatScan): void {
  const pending = Object.values(scan.providers).some(provider => provider.status === "pending");
  scan.status = pending ? "pending" : "complete";
}

async function resolveIps(hostname: string): Promise<string[]> {
  if (net.isIP(hostname)) return [hostname];
  try {
    const addresses = await dns.lookup(hostname, { all: true });
    return Array.from(new Set(addresses.map(address => address.address)));
  } catch {
    return [];
  }
}

async function runScan(scan: ThreatScan, scanUrl?: string, hostname?: string): Promise<void> {
  const ipTargets = scan.targetType === "ipv4" || scan.targetType === "ipv6"
    ? [scan.target] : hostname ? await resolveIps(hostname) : [];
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
    lookupAbuseIp(ipTargets).then(result => {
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
    let target: ReturnType<typeof parseTarget>;
    try { target = parseTarget(parsed.data.target); } catch (error) {
      return res.status(400).json({ error: error instanceof Error ? error.message : "Invalid target." });
    }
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
