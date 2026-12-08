import type { AbuseIpData, AbuseIpEntry, ProviderResult } from "@shared/types";
import { DEFAULT_TIMEOUT_MS, isTimeout, readJson, type ProviderOptions } from "./http";

export const MAX_IPS = 10;
export const MAX_REPORTS = 20;
export const MAX_COMMENT_LENGTH = 500;

function categories(value: unknown): number[] {
  return Array.isArray(value) ? value.filter((item): item is number => Number.isInteger(item)) : [];
}

function str(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function num(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

/** Looks up each IP in AbuseIPDB (90 day window) and keeps the newest reports only. */
export async function lookupAbuseIp(ips: string[], options: ProviderOptions = {}): Promise<ProviderResult<AbuseIpData>> {
  if (!ips.length) return { status: "not_applicable", reason: "No IP address is available for AbuseIPDB lookup." };
  const apiKey = process.env.ABUSEIPDB_API_KEY;
  if (!apiKey) return { status: "inconclusive", reason: "AbuseIPDB is not configured." };
  const { timeoutMs = DEFAULT_TIMEOUT_MS } = options;
  try {
    const entries = await Promise.all(ips.slice(0, MAX_IPS).map(async (ip): Promise<AbuseIpEntry> => {
      const query = new URLSearchParams({ ipAddress: ip, maxAgeInDays: "90", verbose: "" });
      const response = await fetch(`https://api.abuseipdb.com/api/v2/check?${query}`, {
        headers: { Key: apiKey, Accept: "application/json" },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = (await readJson(response))?.data ?? {};
      const reports = (Array.isArray(data.reports) ? data.reports : [])
        .map((report: any) => ({
          reportedAt: str(report?.reportedAt) ?? undefined,
          categories: categories(report?.categories),
          comment: (str(report?.comment) ?? "").slice(0, MAX_COMMENT_LENGTH),
        }))
        .sort((a: { reportedAt?: string }, b: { reportedAt?: string }) => (Date.parse(b.reportedAt ?? "") || 0) - (Date.parse(a.reportedAt ?? "") || 0));
      return {
        ip,
        abuseConfidenceScore: num(data.abuseConfidenceScore),
        isp: str(data.isp), usageType: str(data.usageType), country: str(data.countryCode),
        totalReports: num(data.totalReports), numDistinctUsers: num(data.numDistinctUsers),
        isWhitelisted: data.isWhitelisted === true, lastReportedAt: str(data.lastReportedAt),
        reportCategories: Array.from(new Set<number>(reports.flatMap((report: { categories: number[] }) => report.categories))),
        reports: reports.slice(0, MAX_REPORTS),
        reportUrl: `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`,
      };
    }));
    return { status: "complete", reason: "AbuseIPDB lookup completed.", data: { ips: entries } };
  } catch (error) {
    const timedOut = isTimeout(error);
    return { status: timedOut ? "inconclusive" : "error", reason: timedOut ? "AbuseIPDB request timed out." : "AbuseIPDB request could not be completed." };
  }
}
