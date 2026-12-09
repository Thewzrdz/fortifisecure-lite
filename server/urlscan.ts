import type { ProviderResult, UrlscanData } from "@shared/types";
import { DEFAULT_TIMEOUT_MS, readJson } from "./http";

/** urlscan result documents include every request the page made and can run to several MB. */
export const URLSCAN_RESULT_MAX_BYTES = 20 * 1024 * 1024;
const SUBMIT_MAX_BYTES = 256 * 1024;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const wait = (milliseconds: number) => new Promise(resolve => setTimeout(resolve, milliseconds));

export async function scanWithUrlscan(url: string): Promise<ProviderResult<UrlscanData>> {
  const apiKey = process.env.URLSCAN_API_KEY;
  if (!apiKey) return { status: "inconclusive", reason: "urlscan is not configured." };
  try {
    const submit = await fetch("https://urlscan.io/api/v1/scan/", {
      method: "POST",
      headers: { "API-Key": apiKey, "Content-Type": "application/json" },
      body: JSON.stringify({ url, visibility: "unlisted" }),
      signal: AbortSignal.timeout(DEFAULT_TIMEOUT_MS),
    });
    if (!submit.ok) return { status: "error", reason: `urlscan submission failed (${submit.status}).` };
    const queued: any = await readJson(submit, SUBMIT_MAX_BYTES);
    if (typeof queued?.uuid !== "string" || !UUID.test(queued.uuid)) return { status: "error", reason: "urlscan did not return a scan ID." };
    const deadline = Date.now() + 45_000;
    while (Date.now() < deadline) {
      await wait(4_000);
      const result = await fetch(`https://urlscan.io/api/v1/result/${encodeURIComponent(queued.uuid)}`, {
        headers: { "API-Key": apiKey },
        signal: AbortSignal.timeout(DEFAULT_TIMEOUT_MS),
      });
      if (result.status === 404) continue;
      if (!result.ok) return { status: "error", reason: `urlscan result request failed (${result.status}).` };
      const body: any = await readJson(result, URLSCAN_RESULT_MAX_BYTES);
      return {
        status: "complete", reason: "urlscan analysis completed.",
        data: {
          verdicts: body.verdicts,
          scores: body.verdicts?.overall?.score,
          // Built from the validated scan ID; a URL taken from the result body is never trusted.
          screenshot: `https://urlscan.io/screenshots/${queued.uuid}.png`,
          resolvedIps: body.lists?.ips ?? [],
          domains: body.lists?.domains ?? [],
          countries: body.lists?.countries ?? [],
          reportUrl: `https://urlscan.io/result/${queued.uuid}/`,
        },
      };
    }
    return { status: "inconclusive", reason: "urlscan analysis did not complete before the polling window ended." };
  } catch (error) {
    const timedOut = error instanceof Error && error.name === "TimeoutError";
    return { status: timedOut ? "inconclusive" : "error", reason: timedOut ? "urlscan request timed out." : "urlscan request could not be completed." };
  }
}