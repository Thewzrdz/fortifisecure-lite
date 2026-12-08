import type { ProviderResult, UrlscanData } from "@shared/types";

const wait = (milliseconds: number) => new Promise(resolve => setTimeout(resolve, milliseconds));

export async function scanWithUrlscan(url: string): Promise<ProviderResult<UrlscanData>> {
  const apiKey = process.env.URLSCAN_API_KEY;
  if (!apiKey) return { status: "inconclusive", reason: "urlscan is not configured." };
  try {
    const submit = await fetch("https://urlscan.io/api/v1/scan/", {
      method: "POST",
      headers: { "API-Key": apiKey, "Content-Type": "application/json" },
      body: JSON.stringify({ url, visibility: "unlisted" }),
      signal: AbortSignal.timeout(12_000),
    });
    if (!submit.ok) return { status: "error", reason: `urlscan submission failed (${submit.status}).` };
    const queued: any = await submit.json();
    if (!queued.uuid) return { status: "error", reason: "urlscan did not return a scan ID." };
    const deadline = Date.now() + 45_000;
    while (Date.now() < deadline) {
      await wait(4_000);
      const result = await fetch(`https://urlscan.io/api/v1/result/${encodeURIComponent(queued.uuid)}`, {
        headers: { "API-Key": apiKey },
        signal: AbortSignal.timeout(12_000),
      });
      if (result.status === 404) continue;
      if (!result.ok) return { status: "error", reason: `urlscan result request failed (${result.status}).` };
      const body: any = await result.json();
      const overall = body.verdicts?.overall;
      return {
        status: "complete", reason: "urlscan analysis completed.",
        data: {
          overall: overall ? {
            score: overall.score, malicious: overall.malicious,
            categories: overall.categories, brands: overall.brands, tags: overall.tags,
          } : undefined,
          screenshot: body.task?.screenshotURL ?? body.screenshotURL ?? `https://urlscan.io/screenshots/${queued.uuid}.png`,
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
