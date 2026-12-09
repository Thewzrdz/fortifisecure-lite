import type { AbuseIpData, ProviderResult } from "@shared/types";
import { DEFAULT_TIMEOUT_MS, readJson } from "./http";

export async function lookupAbuseIp(ips: string[]): Promise<ProviderResult<AbuseIpData>> {
  if (!ips.length) return { status: "not_applicable", reason: "No IP address is available for AbuseIPDB lookup." };
  const apiKey = process.env.ABUSEIPDB_API_KEY;
  if (!apiKey) return { status: "inconclusive", reason: "AbuseIPDB is not configured." };
  try {
    const entries = await Promise.all(ips.slice(0, 10).map(async ip => {
      const response = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose`, {
        headers: { Key: apiKey, Accept: "application/json" },
        signal: AbortSignal.timeout(DEFAULT_TIMEOUT_MS),
      });
      if (!response.ok) throw new Error(String(response.status));
      const body: any = await readJson(response);
      const data = body.data;
      return {
        ip, confidence: data.abuseConfidenceScore, isp: data.isp, usageType: data.usageType,
        country: data.countryCode, totalReports: data.totalReports, isWhitelisted: data.isWhitelisted === true, lastReportedAt: data.lastReportedAt,
        recentCategories: Array.from(new Set<number>((data.reports ?? []).flatMap((report: any) => report.categories ?? []))),
        reports: (data.reports ?? []).map((report: any) => ({ reportedAt: report.reportedAt, categories: report.categories, comment: report.comment })),
        reportUrl: `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`,
      };
    }));
    return { status: "complete", reason: "AbuseIPDB lookup completed.", data: { ips: entries } };
  } catch (error) {
    const timedOut = error instanceof Error && error.name === "TimeoutError";
    return { status: timedOut ? "inconclusive" : "error", reason: timedOut ? "AbuseIPDB request timed out." : "AbuseIPDB request could not be completed." };
  }
}