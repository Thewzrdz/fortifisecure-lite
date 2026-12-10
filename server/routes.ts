import crypto from "node:crypto";
import type { Express, Request } from "express";
import { threatTargetSchema } from "@shared/schema";
import type { ProviderResult, ThreatScan, UrlscanData } from "@shared/types";
import { DEFAULT_GLOBAL_LIMIT, DEFAULT_PER_CLIENT_LIMIT } from "./config";
import { parseTarget } from "./indicator";
import { clientKey, createRateLimiter } from "./rate-limit";
import { allowedScreenshotUrl, fetchScreenshot } from "./screenshot";
import { resolvePublicAddresses } from "./resolve";
import { scanWithVirusTotal } from "./virustotal";
import { scanWithUrlscan } from "./urlscan";
import { lookupAbuseIp } from "./abuseipdb";

function unavailable<T = unknown>(reason: string): ProviderResult<T> {
  return { status: "not_applicable", reason };
}

const HIGH_REPUTATION_ENGINES = [
  "googlesafebrowsing", "kaspersky", "eset", "fortinet", "sophos", "bitdefender",
  "crowdstrike", "microsoft", "paloalto", "ciscotalos", "trendmicro",
];
const HIGH_ABUSE_CATEGORIES = new Set([4, 7, 15, 16, 18, 20, 21, 22]);

function normalizedEngine(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9]/g, "");
}

export function virusTotalScore(scan: ThreatScan): number {
  const detections = scan.providers.virusTotal.data?.detections ?? [];
  const malicious = detections.filter(item => item.category === "malicious");
  const suspicious = detections.filter(item => item.category === "suspicious");
  if (!malicious.length && !suspicious.length) return 0;
  if (!malicious.length) return Math.min(55, 20 + suspicious.length * 5);
  const maliciousWeight = malicious.reduce((sum, item) =>
    sum + (HIGH_REPUTATION_ENGINES.includes(normalizedEngine(item.engine)) ? 10 : 5), 0);
  return Math.min(100, 55 + maliciousWeight + suspicious.length * 2);
}

export function abuseScore(scan: ThreatScan): number {
  return Math.max(0, ...((scan.providers.abuseIPDB.data?.ips ?? []).map(item => {
    let score = item.confidence ?? 0;
    if (item.isWhitelisted) return 0;
    if (score <= 0) return 0;
    const newest = [item.lastReportedAt, ...(item.reports ?? []).map(report => report.reportedAt)]
      .filter((value): value is string => Boolean(value))
      .map(Date.parse)
      .filter(Number.isFinite)
      .sort((a, b) => b - a)[0];
    if (newest && Date.now() - newest <= 24 * 60 * 60 * 1000) score += 10;
    if ((item.recentCategories ?? []).some(category => HIGH_ABUSE_CATEGORIES.has(category))) score += 10;
    return Math.min(100, score);
  })));
}

export function urlscanScore(scan: ThreatScan): number {
  const overall = scan.providers.urlscan.data?.verdicts?.overall;
  let score = overall?.malicious === true ? Math.max(90, overall.score ?? 0) : overall?.score ?? 0;
  const indicators = [...(overall?.tags ?? []), ...(overall?.categories ?? []), ...(overall?.brands ?? [])]
    .join(" ").toLowerCase();
  if (indicators.includes("phish") || indicators.includes("brand") || indicators.includes("impersonat")) score += 20;
  return Math.max(0, Math.min(100, score));
}

export function evidenceLine(scan: ThreatScan): string {
  const parts: string[] = [];
  if (scan.providers.virusTotal.status === "complete") {
    const data = scan.providers.virusTotal.data;
    const flagged = (data?.detections ?? [])
      .filter(item => item.category === "malicious" || item.category === "suspicious")
      .sort((a, b) => Number(b.category === "malicious") - Number(a.category === "malicious"));
    const total = Object.values(data?.stats ?? {}).reduce((sum, value) => sum + value, 0);
    const examples = flagged.slice(0, 3).map(item => `${item.engine}: ${item.result || item.category}`).join(", ");
    parts.push(`${flagged.length} of ${total} VirusTotal engines flagged this${examples ? ` (${examples})` : ""}`);
  }
  if (scan.providers.abuseIPDB.status === "complete") {
    const abuse = scan.providers.abuseIPDB.data?.ips ?? [];
    const whitelisted = abuse.find(item => item.isWhitelisted);
    if (whitelisted) {
      parts.push(`AbuseIPDB: whitelisted (${whitelisted.totalReports ?? 0} reports, ${whitelisted.confidence ?? 0}% confidence)`);
    } else {
      const reports = abuse.reduce((sum, item) => sum + (item.totalReports ?? 0), 0);
      parts.push(`AbuseIPDB ${reports} report${reports === 1 ? "" : "s"}`);
    }
  }
  if (scan.providers.urlscan.status === "complete") {
    const overall = scan.providers.urlscan.data?.verdicts?.overall;
    parts.push(overall?.malicious ? "urlscan marked malicious" : (overall?.score ?? 0) > 0 ? `urlscan scored ${overall?.score}` : "urlscan clean");
  }
  return `${parts.join("; ") || "No completed provider evidence"}.`;
}

export function refreshOverall(scan: ThreatScan): void {
  const applicable = Object.entries(scan.providers).filter(([, value]) => value.status !== "not_applicable");
  const complete = applicable.filter(([, value]) => value.status === "complete");
  scan.contributingProviders = complete.map(([name]) => name);
  if (applicable.some(([, provider]) => provider.status === "pending")) {
    scan.status = "pending";
    scan.verdict = "unknown";
    scan.confidence = null;
    scan.evidence = "Waiting for all applicable providers to finish.";
    scan.partialEvidence = false;
    return;
  }
  scan.partialEvidence = applicable.some(([, provider]) => provider.status === "inconclusive" || provider.status === "error");
  const scores = [
    scan.providers.virusTotal.status === "complete" ? virusTotalScore(scan) : null,
    scan.providers.urlscan.status === "complete" ? urlscanScore(scan) : null,
    scan.providers.abuseIPDB.status === "complete" ? abuseScore(scan) : null,
  ].filter((score): score is number => score !== null);
  if (!scores.length) {
    scan.status = applicable.some(([, provider]) => provider.status === "error") ? "error" : "inconclusive";
    scan.verdict = "inconclusive";
    scan.confidence = null;
    scan.evidence = "No provider completed with usable evidence.";
    return;
  }
  if (scan.partialEvidence && scores.every(score => score === 0)) {
    scan.status = "inconclusive";
    scan.verdict = "inconclusive";
    scan.confidence = null;
    scan.evidence = `${evidenceLine(scan)} Evidence is incomplete, so no clean verdict can be issued.`;
    return;
  }
  const corroborating = scores.filter(score => score >= 40).length;
  const confidence = Math.min(100, Math.max(...scores) + (corroborating >= 3 ? 15 : corroborating >= 2 ? 10 : 0));
  scan.confidence = confidence;
  scan.verdict = confidence >= 70 ? "malicious" : confidence >= 40 ? "suspicious" : confidence >= 15 ? "low_risk" : "no_threats_detected";
  scan.status = "complete";
  scan.evidence = evidenceLine(scan);
}

export const TTL_MS = 30 * 60 * 1000;
export const MAX_SCANS = 500;
/** Screenshot proxy requests allowed per client per minute. Each one is an outbound fetch of up to 5 MB. */
export const SCREENSHOT_LIMIT_PER_MINUTE = 30;

export interface Providers {
  virusTotal: typeof scanWithVirusTotal;
  urlscan: typeof scanWithUrlscan;
  abuseIPDB: typeof lookupAbuseIp;
}

/** Injection points for tests. Production uses the defaults. */
export interface RouteDeps {
  now?: () => number;
  providers?: Providers;
  resolveHost?: (hostname: string) => Promise<string[]>;
  maxScans?: number;
  /** Scan creations per client per minute (default 10). */
  perClientLimit?: number;
  /** Scan creations per minute across all clients (default 60). */
  globalLimit?: number;
}

export interface RouteState {
  /** Number of clients the per-client rate limiter is currently tracking. */
  rateLimiterKeys(): number;
}

export function registerRoutes(app: Express, deps: RouteDeps = {}): RouteState {
  const now = deps.now ?? Date.now;
  const providers: Providers = deps.providers ?? { virusTotal: scanWithVirusTotal, urlscan: scanWithUrlscan, abuseIPDB: lookupAbuseIp };
  // Only public addresses come back, so internal DNS answers never reach AbuseIPDB or the response.
  const resolveHost = deps.resolveHost ?? resolvePublicAddresses;
  const maxScans = deps.maxScans ?? MAX_SCANS;
  const scans = new Map<string, ThreatScan>();
  // Bounded: idle clients are swept and at most 10,000 keys are kept.
  const perClient = createRateLimiter({ limit: deps.perClientLimit ?? DEFAULT_PER_CLIENT_LIMIT, windowMs: 60_000, now });
  // Server-wide cap so a spread of clients cannot exhaust the provider quotas.
  const global = createRateLimiter({ limit: deps.globalLimit ?? DEFAULT_GLOBAL_LIMIT, windowMs: 60_000, now });
  // Per client, so repeated screenshot requests cannot turn the server into a download amplifier.
  const screenshotLimiter = createRateLimiter({ limit: SCREENSHOT_LIMIT_PER_MINUTE, windowMs: 60_000, now });

  async function runScan(scan: ThreatScan, scanUrl?: string, hostname?: string): Promise<void> {
    const ipTargets = scan.targetType === "ipv4" || scan.targetType === "ipv6"
      ? [scan.target] : hostname ? await resolveHost(hostname) : [];
    await Promise.all([
      providers.virusTotal(scan.target, scan.targetType, existing => {
        scan.providers.virusTotal = existing;
        refreshOverall(scan);
      }).then(result => {
        scan.providers.virusTotal = result;
        refreshOverall(scan);
      }),
      (scanUrl ? providers.urlscan(scanUrl) : Promise.resolve(unavailable<UrlscanData>("urlscan supports URL and domain scans only."))).then(result => {
        scan.providers.urlscan = result;
        refreshOverall(scan);
      }),
      providers.abuseIPDB(ipTargets).then(result => {
        scan.providers.abuseIPDB = result;
        refreshOverall(scan);
      }),
    ]);
  }

  function allowScan(req: Request): boolean {
    return perClient.take(clientKey(req.ip ?? req.socket.remoteAddress));
  }

  function pruneScans(): void {
    const at = now();
    Array.from(scans.entries()).forEach(([id, scan]) => {
      if (Date.parse(scan.expiresAt) <= at) scans.delete(id);
    });
    while (scans.size >= maxScans) scans.delete(scans.keys().next().value!);
  }

  app.post("/api/scans", (req, res) => {
    if (!allowScan(req)) {
      res.set("Retry-After", "60");
      return res.status(429).json({ error: "Too many scan requests. Try again in a minute." });
    }
    const parsed = threatTargetSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Request must contain only a non-empty target string." });
    let target: ReturnType<typeof parseTarget>;
    try { target = parseTarget(parsed.data.target); } catch (error) {
      return res.status(400).json({ error: error instanceof Error ? error.message : "Invalid target." });
    }
    // Counted only for valid targets, because only those reach the providers.
    if (!global.take("all")) {
      res.set("Retry-After", "60");
      return res.status(503).json({ error: "The service is busy. Try again in a minute." });
    }
    pruneScans();
    const created = new Date(now());
    const scan: ThreatScan = {
      id: crypto.randomBytes(24).toString("base64url"), target: target.target, targetType: target.type,
      createdAt: created.toISOString(), expiresAt: new Date(created.getTime() + TTL_MS).toISOString(),
      status: "pending", verdict: "unknown", confidence: null, evidence: "Waiting for all applicable providers to finish.", partialEvidence: false, contributingProviders: [],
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
    if (!screenshotLimiter.take(clientKey(req.ip ?? req.socket.remoteAddress))) {
      res.set("Retry-After", "60");
      return res.status(429).json({ error: "Too many screenshot requests. Try again in a minute." });
    }
    pruneScans();
    const scan = scans.get(req.params.id);
    const screenshot = scan?.providers.urlscan.data?.screenshot;
    if (!screenshot) return res.status(404).json({ error: "Screenshot is not available." });
    // Only https://urlscan.io/screenshots/<uuid>.png (no port, credentials or query) is fetched;
    // redirects are refused, only PNG/JPEG/WebP are passed through and the body is capped at 5 MB.
    const source = allowedScreenshotUrl(screenshot);
    if (!source) return res.status(400).json({ error: "Screenshot source is not permitted." });
    const result = await fetchScreenshot(source);
    if (!result.ok) return res.status(result.status).json({ error: result.error });
    res.set("Content-Type", result.contentType);
    res.set("Content-Security-Policy", "default-src 'none'; sandbox");
    res.set("Cache-Control", "public, max-age=3600, stale-while-revalidate=86400");
    // Reviewed: body is an image from urlscan.io with an allowlisted image type, sent with a sandbox CSP and nosniff.
    // nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write
    return res.send(result.body);
  });

  return { rateLimiterKeys: () => perClient.size() };
}
