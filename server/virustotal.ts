import type { ProviderResult, TargetType, VirusTotalData } from "@shared/types";
import { DEFAULT_TIMEOUT_MS, isTimeout, readJson, wait, type ProviderOptions } from "./http";

const API = "https://www.virustotal.com/api/v3";
const MAX_DETECTIONS = 200;

function normalize(attributes: any, permalink?: string): VirusTotalData {
  const results: Record<string, any> = attributes?.last_analysis_results ?? attributes?.results ?? {};
  const rawStats = attributes?.last_analysis_stats ?? attributes?.stats;
  const stats = rawStats && typeof rawStats === "object"
    ? Object.fromEntries(Object.entries(rawStats).filter((entry): entry is [string, number] => typeof entry[1] === "number"))
    : undefined;
  const rawCategories = attributes?.categories;
  const categories = rawCategories && typeof rawCategories === "object" && !Array.isArray(rawCategories)
    ? Object.fromEntries(Object.entries(rawCategories).filter((entry): entry is [string, string] => typeof entry[1] === "string"))
    : undefined;
  return {
    stats,
    detections: Object.entries(results && typeof results === "object" ? results : {})
      .map(([engine, value]) => ({
        engine: typeof value?.engine_name === "string" ? value.engine_name : engine,
        category: typeof value?.category === "string" ? value.category : undefined,
        result: typeof value?.result === "string" ? value.result : undefined,
      }))
      .filter(item => item.category === "malicious" || item.category === "suspicious")
      .slice(0, MAX_DETECTIONS),
    categories,
    permalink,
    lastAnalysisDate: typeof attributes?.last_analysis_date === "number"
      ? new Date(attributes.last_analysis_date * 1000).toISOString()
      : typeof attributes?.date === "number" ? new Date(attributes.date * 1000).toISOString() : undefined,
  };
}

/**
 * Looks up a target in VirusTotal. Files and IPs use the existing report.
 * URLs and domains show any existing URL report first, then submit the URL for a
 * fresh analysis. A URL submitted to VirusTotal is shared with its community.
 */
export async function scanWithVirusTotal(
  target: string,
  type: TargetType,
  onExisting?: (result: ProviderResult<VirusTotalData>) => void,
  options: ProviderOptions = {},
): Promise<ProviderResult<VirusTotalData>> {
  const apiKey = process.env.VIRUSTOTAL_API_KEY;
  if (!apiKey) return { status: "inconclusive", reason: "VirusTotal is not configured." };
  const { timeoutMs = DEFAULT_TIMEOUT_MS, pollIntervalMs = 4_000, deadlineMs = 45_000 } = options;
  const request = (path: string, init: RequestInit = {}) => fetch(`${API}${path}`, {
    ...init,
    signal: AbortSignal.timeout(timeoutMs),
    headers: { "x-apikey": apiKey, Accept: "application/json", ...init.headers },
  });
  let existing: VirusTotalData | undefined;
  try {
    if (type === "md5" || type === "sha1" || type === "sha256" || type === "ipv4" || type === "ipv6") {
      const isIp = type === "ipv4" || type === "ipv6";
      const path = isIp ? `/ip_addresses/${encodeURIComponent(target)}` : `/files/${encodeURIComponent(target)}`;
      const response = await request(path);
      if (response.status === 404) return { status: "inconclusive", reason: "VirusTotal has no record for this target." };
      if (!response.ok) return { status: "error", reason: `VirusTotal request failed (HTTP ${response.status}).` };
      const body = await readJson(response);
      const data = normalize(body?.data?.attributes, `https://www.virustotal.com/gui/${isIp ? "ip-address" : "file"}/${encodeURIComponent(target)}`);
      return { status: "complete", reason: data.lastAnalysisDate ? `VirusTotal existing report from ${data.lastAnalysisDate}.` : "VirusTotal existing report loaded.", data };
    }

    const url = type === "domain" ? `https://${target}/` : target;
    const urlId = Buffer.from(url).toString("base64url");
    const permalink = `https://www.virustotal.com/gui/url/${urlId}`;
    const existingResponse = await request(`/urls/${urlId}`);
    if (existingResponse.ok) {
      const candidate = normalize((await readJson(existingResponse))?.data?.attributes, permalink);
      if (candidate.stats) {
        existing = candidate;
        onExisting?.({
          status: "pending",
          reason: candidate.lastAnalysisDate
            ? `Showing VirusTotal report from ${candidate.lastAnalysisDate}; refreshing now.`
            : "Showing an existing VirusTotal report while a fresh analysis runs.",
          data: candidate,
        });
      }
    } else {
      await existingResponse.body?.cancel().catch(() => undefined);
    }
    const submit = await request("/urls", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ url }).toString(),
    });
    if (!submit.ok) return existing
      ? { status: "complete", reason: "VirusTotal existing report loaded; fresh submission failed.", data: existing }
      : { status: "error", reason: `VirusTotal submission failed (HTTP ${submit.status}).` };
    const analysisId = (await readJson(submit))?.data?.id;
    if (typeof analysisId !== "string" || !analysisId) return existing
      ? { status: "complete", reason: "VirusTotal existing report loaded; no fresh analysis ID was returned.", data: existing }
      : { status: "error", reason: "VirusTotal did not return an analysis ID." };
    const deadline = Date.now() + deadlineMs;
    while (Date.now() < deadline) {
      await wait(pollIntervalMs);
      const analysis = await request(`/analyses/${encodeURIComponent(analysisId)}`);
      if (!analysis.ok) {
        await analysis.body?.cancel().catch(() => undefined);
        continue;
      }
      const body = await readJson(analysis);
      if (body?.data?.attributes?.status === "completed") {
        const data = normalize(body.data.attributes, permalink);
        if (!data.lastAnalysisDate) data.lastAnalysisDate = new Date().toISOString();
        return { status: "complete", reason: `VirusTotal fresh analysis completed at ${data.lastAnalysisDate}.`, data };
      }
    }
    return existing
      ? { status: "complete", reason: "VirusTotal existing report loaded; fresh analysis did not finish in time.", data: existing }
      : { status: "inconclusive", reason: "VirusTotal analysis did not complete before the polling window ended." };
  } catch (error) {
    if (existing) return { status: "complete", reason: "VirusTotal existing report loaded; fresh analysis request failed.", data: existing };
    const timedOut = isTimeout(error);
    return { status: timedOut ? "inconclusive" : "error", reason: timedOut ? "VirusTotal request timed out." : "VirusTotal request could not be completed." };
  }
}
