import type { ProviderResult, UrlscanData } from "@shared/types";
import { DEFAULT_TIMEOUT_MS, isTimeout, readJson, stringList, wait, type ProviderOptions } from "./http";

const API = "https://urlscan.io/api/v1";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_LIST = 50;

/**
 * Submits a URL to urlscan.io as an unlisted scan and polls for the result.
 * Unlisted scans are not shown on the public urlscan.io pages, but urlscan
 * makes them available to its vetted security researchers and customers.
 */
export async function scanWithUrlscan(url: string, options: ProviderOptions = {}): Promise<ProviderResult<UrlscanData>> {
  const apiKey = process.env.URLSCAN_API_KEY;
  if (!apiKey) return { status: "inconclusive", reason: "urlscan is not configured." };
  const { timeoutMs = DEFAULT_TIMEOUT_MS, pollIntervalMs = 4_000, deadlineMs = 45_000 } = options;
  try {
    const submit = await fetch(`${API}/scan/`, {
      method: "POST",
      headers: { "API-Key": apiKey, "Content-Type": "application/json" },
      body: JSON.stringify({ url, visibility: "unlisted" }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!submit.ok) return { status: "error", reason: `urlscan submission failed (HTTP ${submit.status}).` };
    const queued = await readJson(submit);
    const uuid = typeof queued?.uuid === "string" && UUID.test(queued.uuid) ? queued.uuid.toLowerCase() : undefined;
    if (!uuid) return { status: "error", reason: "urlscan did not return a valid scan ID." };
    const deadline = Date.now() + deadlineMs;
    while (Date.now() < deadline) {
      await wait(pollIntervalMs);
      const result = await fetch(`${API}/result/${uuid}/`, {
        headers: { "API-Key": apiKey },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (result.status === 404) {
        await result.body?.cancel().catch(() => undefined);
        continue;
      }
      if (!result.ok) return { status: "error", reason: `urlscan result request failed (HTTP ${result.status}).` };
      const body = await readJson(result);
      const overall = body?.verdicts?.overall;
      return {
        status: "complete", reason: "urlscan analysis completed.",
        data: {
          overall: overall && typeof overall === "object" ? {
            score: typeof overall.score === "number" ? overall.score : undefined,
            malicious: typeof overall.malicious === "boolean" ? overall.malicious : undefined,
            categories: stringList(overall.categories, MAX_LIST),
            brands: stringList(overall.brands, MAX_LIST),
            tags: stringList(overall.tags, MAX_LIST),
          } : undefined,
          screenshot: `https://urlscan.io/screenshots/${uuid}.png`,
          resolvedIps: stringList(body?.lists?.ips, MAX_LIST),
          domains: stringList(body?.lists?.domains, MAX_LIST),
          countries: stringList(body?.lists?.countries, MAX_LIST),
          reportUrl: `https://urlscan.io/result/${uuid}/`,
        },
      };
    }
    return { status: "inconclusive", reason: "urlscan analysis did not complete before the polling window ended." };
  } catch (error) {
    const timedOut = isTimeout(error);
    return { status: timedOut ? "inconclusive" : "error", reason: timedOut ? "urlscan request timed out." : "urlscan request could not be completed." };
  }
}
