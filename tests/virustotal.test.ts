import { beforeEach, describe, expect, it, vi } from "vitest";
import { scanWithVirusTotal } from "../server/virustotal";
import { FAST, headerOf, json, mockFetch, unexpected } from "./helpers";

// Synthetic fixtures. Engine names and values are invented for tests.
const TEST_KEY = "test-vt-key";
const fileReport = {
  data: {
    attributes: {
      last_analysis_date: 1_700_000_000,
      last_analysis_stats: { malicious: 2, suspicious: 1, harmless: 0, undetected: 5, timeout: 0 },
      last_analysis_results: {
        EngineA: { engine_name: "EngineA", category: "malicious", result: "Test.Trojan" },
        EngineB: { engine_name: "EngineB", category: "malicious", result: null },
        EngineC: { engine_name: "EngineC", category: "suspicious", result: "Test.Heuristic" },
        EngineD: { engine_name: "EngineD", category: "undetected", result: null },
      },
    },
  },
};

describe("scanWithVirusTotal", () => {
  beforeEach(() => vi.stubEnv("VIRUSTOTAL_API_KEY", TEST_KEY));

  it("is inconclusive without a key and makes no request", async () => {
    vi.stubEnv("VIRUSTOTAL_API_KEY", "");
    const { stub } = mockFetch(unexpected);
    const result = await scanWithVirusTotal("8.8.8.8", "ipv4");
    expect(result).toEqual({ status: "inconclusive", reason: "VirusTotal is not configured." });
    expect(stub).not.toHaveBeenCalled();
  });

  it("returns file engine counts and flagged engines as reported", async () => {
    const hash = "a".repeat(64);
    const { calls } = mockFetch(url => url.pathname === `/api/v3/files/${hash}` ? json(fileReport) : unexpected(url));
    const result = await scanWithVirusTotal(hash, "sha256", undefined, FAST);
    expect(result.status).toBe("complete");
    expect(result.data?.stats).toEqual({ malicious: 2, suspicious: 1, harmless: 0, undetected: 5, timeout: 0 });
    expect(result.data?.detections).toEqual([
      { engine: "EngineA", category: "malicious", result: "Test.Trojan" },
      { engine: "EngineB", category: "malicious", result: undefined },
      { engine: "EngineC", category: "suspicious", result: "Test.Heuristic" },
    ]);
    expect(result.data?.lastAnalysisDate).toBe(new Date(1_700_000_000_000).toISOString());
    expect(result.data?.permalink).toBe(`https://www.virustotal.com/gui/file/${hash}`);
    expect(headerOf(calls[0].init, "x-apikey")).toBe(TEST_KEY);
  });

  it("uses the IP endpoint for addresses", async () => {
    const { calls } = mockFetch(url => url.pathname === "/api/v3/ip_addresses/2606%3A4700%3A4700%3A%3A1111" ? json(fileReport) : unexpected(url));
    const result = await scanWithVirusTotal("2606:4700:4700::1111", "ipv6", undefined, FAST);
    expect(result.status).toBe("complete");
    expect(result.data?.permalink).toContain("/gui/ip-address/");
    expect(calls).toHaveLength(1);
  });

  it("is inconclusive when VirusTotal has no record", async () => {
    mockFetch(() => json({ error: { code: "NotFoundError" } }, 404));
    expect((await scanWithVirusTotal("b".repeat(32), "md5", undefined, FAST)).status).toBe("inconclusive");
  });

  it("reports an HTTP error without the response body", async () => {
    mockFetch(() => json({ error: { message: "secret internal detail" } }, 401));
    const result = await scanWithVirusTotal("b".repeat(40), "sha1", undefined, FAST);
    expect(result).toEqual({ status: "error", reason: "VirusTotal request failed (HTTP 401)." });
  });

  it("drops non-numeric stats and non-string fields from a malformed body", async () => {
    mockFetch(() => json({ data: { attributes: { last_analysis_stats: { malicious: "lots", harmless: 3 }, last_analysis_results: { X: { category: { nested: true } } }, categories: ["not", "a", "map"] } } }));
    const result = await scanWithVirusTotal("8.8.8.8", "ipv4", undefined, FAST);
    expect(result.data?.stats).toEqual({ harmless: 3 });
    expect(result.data?.detections).toEqual([]);
    expect(result.data?.categories).toBeUndefined();
  });

  it("treats an oversized body as an error", async () => {
    mockFetch(() => new Response("{}", { headers: { "content-length": String(10 * 1024 * 1024) } }));
    expect((await scanWithVirusTotal("8.8.8.8", "ipv4", undefined, FAST)).status).toBe("error");
  });

  it("is inconclusive on timeout and never includes the key in the reason", async () => {
    mockFetch(() => { throw new DOMException("timed out", "TimeoutError"); });
    const result = await scanWithVirusTotal("8.8.8.8", "ipv4", undefined, FAST);
    expect(result).toEqual({ status: "inconclusive", reason: "VirusTotal request timed out." });
    expect(JSON.stringify(result)).not.toContain(TEST_KEY);
  });

  it("shows an existing URL report, submits, polls and returns the fresh analysis", async () => {
    const url = "https://example.com/";
    const urlId = Buffer.from(url).toString("base64url");
    let polls = 0;
    const { calls } = mockFetch((u, init) => {
      if (u.pathname === `/api/v3/urls/${urlId}`) return json(fileReport);
      if (u.pathname === "/api/v3/urls" && init?.method === "POST") {
        expect(new URLSearchParams(String(init.body)).get("url")).toBe(url);
        return json({ data: { id: "analysis-1" } });
      }
      if (u.pathname === "/api/v3/analyses/analysis-1") {
        polls += 1;
        return polls < 2
          ? json({ data: { attributes: { status: "queued" } } })
          : json({ data: { attributes: { status: "completed", date: 1_700_000_100, stats: { malicious: 0, harmless: 7 }, results: {} } } });
      }
      return unexpected(u);
    });
    const onExisting = vi.fn();
    const result = await scanWithVirusTotal("example.com", "domain", onExisting, FAST);
    expect(onExisting).toHaveBeenCalledWith(expect.objectContaining({ status: "pending" }));
    expect(result.status).toBe("complete");
    expect(result.data?.stats).toEqual({ malicious: 0, harmless: 7 });
    expect(result.data?.permalink).toBe(`https://www.virustotal.com/gui/url/${urlId}`);
    expect(calls.length).toBe(4);
  });

  it("falls back to the existing report when the fresh submission fails", async () => {
    mockFetch((u, init) => init?.method === "POST" ? json({}, 429) : json(fileReport));
    const result = await scanWithVirusTotal("https://example.com/", "url", undefined, FAST);
    expect(result.status).toBe("complete");
    expect(result.reason).toContain("fresh submission failed");
    expect(result.data?.stats?.malicious).toBe(2);
  });

  it("is inconclusive when a fresh URL analysis never completes", async () => {
    mockFetch((u, init) => {
      if (u.pathname.startsWith("/api/v3/urls/")) return json({}, 404);
      if (init?.method === "POST") return json({ data: { id: "analysis-2" } });
      return json({ data: { attributes: { status: "queued" } } });
    });
    const result = await scanWithVirusTotal("https://example.com/", "url", undefined, { timeoutMs: 100, pollIntervalMs: 5, deadlineMs: 30 });
    expect(result.status).toBe("inconclusive");
  });
});
