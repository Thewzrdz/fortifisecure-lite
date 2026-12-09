import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { scanWithUrlscan, URLSCAN_RESULT_MAX_BYTES } from "../server/urlscan";
import { scanWithVirusTotal } from "../server/virustotal";
import { lookupAbuseIp } from "../server/abuseipdb";
import { MAX_JSON_BYTES } from "../server/http";
import { headerOf, json, mockFetch, unexpected } from "./helpers";

// Synthetic fixtures and fake keys only. No request leaves the process: fetch is stubbed.
const UUID = "0b0e1a2c-3d4e-4f50-8a6b-7c8d9e0f1a2b";

/** Runs a provider call whose polling uses 4 s waits, advancing fake time until it settles. */
async function settle<T>(promise: Promise<T>): Promise<T> {
  let done = false;
  void promise.finally(() => { done = true; });
  for (let i = 0; i < 30 && !done; i += 1) await vi.advanceTimersByTimeAsync(4_000);
  return promise;
}

/** A response whose declared length is over the cap, without allocating it. */
function huge(bytes: number): Response {
  return new Response("{}", { headers: { "content-type": "application/json", "content-length": String(bytes + 1) } });
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
});
afterEach(() => {
  vi.useRealTimers();
});

describe("scanWithUrlscan", () => {
  beforeEach(() => vi.stubEnv("URLSCAN_API_KEY", "test-urlscan-key"));

  const resultBody = {
    verdicts: { overall: { score: 42, malicious: true, categories: ["phishing"] } },
    lists: { ips: ["93.184.216.34"], domains: ["example.com"], countries: ["US"] },
    task: { screenshotURL: "https://evil.example/not-used.png" },
  };

  it("is inconclusive without a key and makes no request", async () => {
    vi.stubEnv("URLSCAN_API_KEY", "");
    const { stub } = mockFetch(unexpected);
    expect(await scanWithUrlscan("https://example.com/")).toEqual({ status: "inconclusive", reason: "urlscan is not configured." });
    expect(stub).not.toHaveBeenCalled();
  });

  it("submits as unlisted, polls past 404 and returns the live data shape", async () => {
    let polls = 0;
    const { calls } = mockFetch((url, init) => {
      if (url.pathname === "/api/v1/scan/") {
        expect(JSON.parse(String(init?.body))).toEqual({ url: "https://example.com/", visibility: "unlisted" });
        return json({ uuid: UUID });
      }
      if (url.pathname === `/api/v1/result/${UUID}`) {
        polls += 1;
        return polls === 1 ? json({ message: "not ready" }, 404) : json(resultBody);
      }
      return unexpected(url);
    });
    const result = await settle(scanWithUrlscan("https://example.com/"));
    expect(result).toEqual({
      status: "complete", reason: "urlscan analysis completed.",
      data: {
        verdicts: resultBody.verdicts, scores: 42,
        screenshot: `https://urlscan.io/screenshots/${UUID}.png`,
        resolvedIps: ["93.184.216.34"], domains: ["example.com"], countries: ["US"],
        reportUrl: `https://urlscan.io/result/${UUID}/`,
      },
    });
    expect(headerOf(calls[0].init, "API-Key")).toBe("test-urlscan-key");
    expect(calls[0].init?.signal).toBeInstanceOf(AbortSignal);
  });

  it("builds the screenshot URL from the scan ID and ignores the one in the body", async () => {
    mockFetch(url => url.pathname === "/api/v1/scan/" ? json({ uuid: UUID }) : json(resultBody));
    const result = await settle(scanWithUrlscan("https://example.com/"));
    expect(result.data?.screenshot).toBe(`https://urlscan.io/screenshots/${UUID}.png`);
  });

  it("rejects a scan ID that is not a UUID before using it in a path", async () => {
    const { calls } = mockFetch(() => json({ uuid: "../../admin" }));
    expect(await scanWithUrlscan("https://example.com/")).toEqual({ status: "error", reason: "urlscan did not return a scan ID." });
    expect(calls).toHaveLength(1);
  });

  it("refuses a result body over the size cap", async () => {
    mockFetch(url => url.pathname === "/api/v1/scan/" ? json({ uuid: UUID }) : huge(URLSCAN_RESULT_MAX_BYTES));
    expect(await settle(scanWithUrlscan("https://example.com/"))).toEqual({ status: "error", reason: "urlscan request could not be completed." });
  });

  it("maps failures and timeouts", async () => {
    mockFetch(() => json({}, 429));
    expect(await scanWithUrlscan("https://example.com/")).toEqual({ status: "error", reason: "urlscan submission failed (429)." });
    mockFetch(() => { throw new DOMException("t", "TimeoutError"); });
    expect(await scanWithUrlscan("https://example.com/")).toEqual({ status: "inconclusive", reason: "urlscan request timed out." });
  });
});

describe("scanWithVirusTotal", () => {
  beforeEach(() => vi.stubEnv("VIRUSTOTAL_API_KEY", "test-vt-key"));

  const attributes = {
    last_analysis_stats: { malicious: 2, suspicious: 0, harmless: 60, undetected: 8 },
    last_analysis_results: { EngineA: { engine_name: "EngineA", category: "malicious", result: "phishing", method: "blacklist" } },
    categories: { Vendor: "phishing" },
    last_analysis_date: 1_700_000_000,
  };

  it("is inconclusive without a key and makes no request", async () => {
    vi.stubEnv("VIRUSTOTAL_API_KEY", "");
    const { stub } = mockFetch(unexpected);
    expect(await scanWithVirusTotal("8.8.8.8", "ipv4")).toEqual({ status: "inconclusive", reason: "VirusTotal is not configured." });
    expect(stub).not.toHaveBeenCalled();
  });

  it("normalizes an IP report into the live data shape", async () => {
    const { calls } = mockFetch(url => url.pathname === "/api/v3/ip_addresses/8.8.8.8" ? json({ data: { attributes } }) : unexpected(url));
    const result = await scanWithVirusTotal("8.8.8.8", "ipv4");
    expect(result).toEqual({
      status: "complete", reason: "VirusTotal existing report from 2023-11-14T22:13:20.000Z.",
      data: {
        stats: attributes.last_analysis_stats,
        detections: [{ engine: "EngineA", category: "malicious", result: "phishing", method: "blacklist" }],
        categories: attributes.categories,
        permalink: "https://www.virustotal.com/gui/ip-address/8.8.8.8",
        lastAnalysisDate: "2023-11-14T22:13:20.000Z",
      },
    });
    expect(headerOf(calls[0].init, "x-apikey")).toBe("test-vt-key");
  });

  it("is inconclusive when VirusTotal has no record", async () => {
    mockFetch(() => json({}, 404));
    expect(await scanWithVirusTotal("a".repeat(64), "sha256")).toEqual({ status: "inconclusive", reason: "VirusTotal has no record for this target." });
  });

  it("shows the existing URL report, then returns the fresh analysis", async () => {
    const onExisting = vi.fn();
    mockFetch((url, init) => {
      if (url.pathname.startsWith("/api/v3/urls/")) return json({ data: { attributes } });
      if (url.pathname === "/api/v3/urls" && init?.method === "POST") return json({ data: { id: "analysis-1" } });
      if (url.pathname === "/api/v3/analyses/analysis-1") return json({ data: { attributes: { status: "completed", stats: { malicious: 0 }, results: {} } } });
      return unexpected(url);
    });
    const result = await settle(scanWithVirusTotal("example.com", "domain", onExisting));
    expect(onExisting).toHaveBeenCalledWith(expect.objectContaining({ status: "pending", data: expect.objectContaining({ stats: attributes.last_analysis_stats }) }));
    expect(result.status).toBe("complete");
    expect(result.data?.stats).toEqual({ malicious: 0 });
    expect(result.reason).toMatch(/^VirusTotal fresh analysis completed at /);
  });

  it("falls back to the existing report when the fresh submission fails", async () => {
    mockFetch((url, init) => init?.method === "POST" ? json({}, 500) : json({ data: { attributes } }));
    const result = await scanWithVirusTotal("https://example.com/", "url");
    expect(result).toMatchObject({ status: "complete", reason: "VirusTotal existing report loaded; fresh submission failed." });
  });

  it("refuses a body over the size cap", async () => {
    mockFetch(() => huge(MAX_JSON_BYTES));
    expect(await scanWithVirusTotal("8.8.8.8", "ipv4")).toEqual({ status: "error", reason: "VirusTotal request could not be completed." });
  });
});

describe("lookupAbuseIp", () => {
  beforeEach(() => vi.stubEnv("ABUSEIPDB_API_KEY", "test-abuse-key"));

  it("is not applicable without IPs and inconclusive without a key", async () => {
    const { stub } = mockFetch(unexpected);
    expect(await lookupAbuseIp([])).toEqual({ status: "not_applicable", reason: "No IP address is available for AbuseIPDB lookup." });
    vi.stubEnv("ABUSEIPDB_API_KEY", "");
    expect(await lookupAbuseIp(["8.8.8.8"])).toEqual({ status: "inconclusive", reason: "AbuseIPDB is not configured." });
    expect(stub).not.toHaveBeenCalled();
  });

  it("maps the live fields", async () => {
    const { calls } = mockFetch(() => json({
      data: {
        abuseConfidenceScore: 80, isp: "Example ISP", usageType: "Data Center", countryCode: "US", totalReports: 2,
        isWhitelisted: false, lastReportedAt: "2026-06-01T00:00:00+00:00",
        reports: [
          { reportedAt: "2026-06-01T00:00:00+00:00", categories: [18, 22], comment: "ssh brute force" },
          { reportedAt: "2026-05-01T00:00:00+00:00", categories: [22], comment: "" },
        ],
      },
    }));
    const result = await lookupAbuseIp(["203.0.113.9"]);
    expect(result).toEqual({
      status: "complete", reason: "AbuseIPDB lookup completed.",
      data: {
        ips: [{
          ip: "203.0.113.9", confidence: 80, isp: "Example ISP", usageType: "Data Center", country: "US", totalReports: 2,
          isWhitelisted: false, lastReportedAt: "2026-06-01T00:00:00+00:00", recentCategories: [18, 22],
          reports: [
            { reportedAt: "2026-06-01T00:00:00+00:00", categories: [18, 22], comment: "ssh brute force" },
            { reportedAt: "2026-05-01T00:00:00+00:00", categories: [22], comment: "" },
          ],
          reportUrl: "https://www.abuseipdb.com/check/203.0.113.9",
        }],
      },
    });
    expect(headerOf(calls[0].init, "Key")).toBe("test-abuse-key");
  });

  it("queries at most 10 addresses", async () => {
    const { calls } = mockFetch(() => json({ data: { abuseConfidenceScore: 0, reports: [] } }));
    await lookupAbuseIp(Array.from({ length: 15 }, (_, i) => `198.51.100.${i}`));
    expect(calls).toHaveLength(10);
  });

  it("maps errors, oversized bodies and timeouts", async () => {
    mockFetch(() => json({}, 500));
    expect(await lookupAbuseIp(["8.8.8.8"])).toEqual({ status: "error", reason: "AbuseIPDB request could not be completed." });
    mockFetch(() => huge(MAX_JSON_BYTES));
    expect(await lookupAbuseIp(["8.8.8.8"])).toEqual({ status: "error", reason: "AbuseIPDB request could not be completed." });
    mockFetch(() => { throw new DOMException("t", "TimeoutError"); });
    expect(await lookupAbuseIp(["8.8.8.8"])).toEqual({ status: "inconclusive", reason: "AbuseIPDB request timed out." });
  });
});
