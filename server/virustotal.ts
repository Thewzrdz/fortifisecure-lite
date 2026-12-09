import type { ProviderResult, TargetType, VirusTotalData } from "@shared/types";
import { DEFAULT_TIMEOUT_MS, readJson } from "./http";

const API = "https://www.virustotal.com/api/v3";
const wait = (milliseconds: number) => new Promise(resolve => setTimeout(resolve, milliseconds));

function key(): string | undefined {
  return process.env.VIRUSTOTAL_API_KEY;
}

async function request(path: string, init: RequestInit = {}): Promise<Response> {
  return fetch(`${API}${path}`, {
    ...init,
    signal: init.signal ?? AbortSignal.timeout(DEFAULT_TIMEOUT_MS),
    headers: { "x-apikey": key()!, Accept: "application/json", ...init.headers },
  });
}

function normalize(attributes: any, permalink?: string): VirusTotalData {
  const results = attributes?.last_analysis_results ?? attributes?.results ?? {};
  return {
    stats: attributes?.last_analysis_stats ?? attributes?.stats,
    detections: Object.entries(results).map(([engine, value]: [string, any]) => ({
      engine: value.engine_name ?? engine,
      category: value.category,
      result: value.result,
      method: value.method,
    })),
    categories: attributes?.categories,
    permalink,
    lastAnalysisDate: typeof attributes?.last_analysis_date === "number"
      ? new Date(attributes.last_analysis_date * 1000).toISOString()
      : undefined,
  };
}

function hasAnalysis(data: VirusTotalData): boolean {
  return Boolean(data.stats && data.detections);
}

export async function scanWithVirusTotal(
  target: string,
  type: TargetType,
  onExisting?: (result: ProviderResult<VirusTotalData>) => void,
): Promise<ProviderResult<VirusTotalData>> {
  if (!key()) return { status: "inconclusive", reason: "VirusTotal is not configured." };
  let existing: VirusTotalData | undefined;
  try {
    if (type === "md5" || type === "sha1" || type === "sha256" || type === "ipv4" || type === "ipv6") {
      const path = type === "ipv4" || type === "ipv6" ? `/ip_addresses/${encodeURIComponent(target)}` : `/files/${target}`;
      const response = await request(path);
      if (response.status === 404) return { status: "inconclusive", reason: "VirusTotal has no record for this target." };
      if (!response.ok) return { status: "error", reason: `VirusTotal request failed (${response.status}).` };
      const body: any = await readJson(response);
      const data = normalize(body.data?.attributes, `https://www.virustotal.com/gui/${type.startsWith("sha") || type === "md5" ? "file" : "ip-address"}/${target}`);
      return { status: "complete", reason: data.lastAnalysisDate ? `VirusTotal existing report from ${data.lastAnalysisDate}.` : "VirusTotal existing report loaded.", data };
    }

    const url = type === "domain" ? `https://${target}/` : target;
    const urlId = Buffer.from(url).toString("base64url");
    const existingResponse = await request(`/urls/${urlId}`);
    if (existingResponse.ok) {
      const existingBody: any = await readJson(existingResponse);
      const candidate = normalize(existingBody.data?.attributes, `https://www.virustotal.com/gui/url/${urlId}`);
      if (hasAnalysis(candidate)) {
        existing = candidate;
        onExisting?.({
          status: "pending",
          reason: candidate.lastAnalysisDate
            ? `Showing VirusTotal report from ${candidate.lastAnalysisDate}; refreshing now.`
            : "Showing an existing VirusTotal report while a fresh analysis runs.",
          data: candidate,
        });
      }
    }
    const submit = await request("/urls", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ url }).toString(),
    });
    if (!submit.ok) return existing
      ? { status: "complete", reason: "VirusTotal existing report loaded; fresh submission failed.", data: existing }
      : { status: "error", reason: `VirusTotal submission failed (${submit.status}).` };
    const submitted: any = await readJson(submit);
    const analysisId = submitted.data?.id;
    if (!analysisId) return existing
      ? { status: "complete", reason: "VirusTotal existing report loaded; no fresh analysis ID was returned.", data: existing }
      : { status: "error", reason: "VirusTotal did not return an analysis ID." };
    const deadline = Date.now() + 45_000;
    while (Date.now() < deadline) {
      await wait(4_000);
      const analysis = await request(`/analyses/${encodeURIComponent(analysisId)}`);
      if (!analysis.ok) continue;
      const body: any = await readJson(analysis);
      if (body.data?.attributes?.status === "completed") {
        const data = normalize(body.data.attributes, `https://www.virustotal.com/gui/url/${analysisId}`);
        if (!data.lastAnalysisDate) data.lastAnalysisDate = new Date().toISOString();
        return { status: "complete", reason: `VirusTotal fresh analysis completed at ${data.lastAnalysisDate}.`, data };
      }
    }
    return existing
      ? { status: "complete", reason: "VirusTotal existing report loaded; fresh analysis did not finish in time.", data: existing }
      : { status: "inconclusive", reason: "VirusTotal analysis did not complete before the polling window ended." };
  } catch (error) {
    if (existing) return { status: "complete", reason: "VirusTotal existing report loaded; fresh analysis request failed.", data: existing };
    const timedOut = error instanceof Error && error.name === "TimeoutError";
    return { status: timedOut ? "inconclusive" : "error", reason: timedOut ? "VirusTotal request timed out." : "VirusTotal request could not be completed." };
  }
}