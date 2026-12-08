import { beforeEach, describe, expect, it, vi } from "vitest";
import { lookupAbuseIp, MAX_COMMENT_LENGTH, MAX_IPS, MAX_REPORTS } from "../server/abuseipdb";
import { FAST, headerOf, json, mockFetch, unexpected } from "./helpers";

// Synthetic fixture. Addresses are from documentation ranges; values are invented.
const TEST_KEY = "test-abuseipdb-key";
function report(ip: string, overrides: Record<string, unknown> = {}) {
  return {
    data: {
      ipAddress: ip, abuseConfidenceScore: 55, isp: "Example ISP", usageType: "Data Center/Web Hosting/Transit",
      countryCode: "NL", totalReports: 3, numDistinctUsers: 2, isWhitelisted: false, lastReportedAt: "2026-01-03T00:00:00+00:00",
      reports: [
        { reportedAt: "2026-01-01T00:00:00+00:00", categories: [18, 22], comment: "older" },
        { reportedAt: "2026-01-03T00:00:00+00:00", categories: [14], comment: "newest" },
        { reportedAt: "2026-01-02T00:00:00+00:00", categories: [18, "x"], comment: null },
      ],
      ...overrides,
    },
  };
}

describe("lookupAbuseIp", () => {
  beforeEach(() => vi.stubEnv("ABUSEIPDB_API_KEY", TEST_KEY));

  it("is not applicable when there is no IP, without a request", async () => {
    const { stub } = mockFetch(unexpected);
    expect((await lookupAbuseIp([])).status).toBe("not_applicable");
    expect(stub).not.toHaveBeenCalled();
  });

  it("is inconclusive without a key", async () => {
    vi.stubEnv("ABUSEIPDB_API_KEY", "");
    const { stub } = mockFetch(unexpected);
    expect(await lookupAbuseIp(["8.8.8.8"])).toEqual({ status: "inconclusive", reason: "AbuseIPDB is not configured." });
    expect(stub).not.toHaveBeenCalled();
  });

  it("passes AbuseIPDB's own score and counts through and sorts reports newest first", async () => {
    const { calls } = mockFetch(url => url.pathname === "/api/v2/check" ? json(report(url.searchParams.get("ipAddress")!)) : unexpected(url));
    const result = await lookupAbuseIp(["8.8.8.8"], FAST);
    expect(result.status).toBe("complete");
    const entry = result.data!.ips[0];
    expect(entry).toMatchObject({
      ip: "8.8.8.8", abuseConfidenceScore: 55, isp: "Example ISP", country: "NL",
      totalReports: 3, numDistinctUsers: 2, isWhitelisted: false, reportUrl: "https://www.abuseipdb.com/check/8.8.8.8",
    });
    expect(entry.reports!.map(r => r.comment)).toEqual(["newest", "", "older"]);
    expect(entry.reports![1].categories).toEqual([18]);
    expect(entry.reportCategories).toEqual([14, 18, 22]);
    expect(calls[0].url.searchParams.get("maxAgeInDays")).toBe("90");
    expect(headerOf(calls[0].init, "Key")).toBe(TEST_KEY);
  });

  it("encodes the address as a query parameter", async () => {
    const { calls } = mockFetch(() => json(report("2606:4700:4700::1111")));
    await lookupAbuseIp(["2606:4700:4700::1111"], FAST);
    expect(calls[0].url.searchParams.get("ipAddress")).toBe("2606:4700:4700::1111");
  });

  it("caps addresses, reports and comment length", async () => {
    const many = Array.from({ length: 40 }, (_, i) => ({ reportedAt: `2026-01-01T00:00:${String(i).padStart(2, "0")}Z`, categories: [], comment: "x".repeat(5000) }));
    const { calls } = mockFetch(url => json(report(url.searchParams.get("ipAddress")!, { reports: many })));
    const ips = Array.from({ length: 15 }, (_, i) => `198.51.100.${i}`);
    const result = await lookupAbuseIp(ips, FAST);
    expect(calls).toHaveLength(MAX_IPS);
    expect(result.data!.ips[0].reports).toHaveLength(MAX_REPORTS);
    expect(result.data!.ips[0].reports![0].comment).toHaveLength(MAX_COMMENT_LENGTH);
  });

  it("is an error when any lookup fails, without leaking the body", async () => {
    mockFetch(() => json({ errors: [{ detail: "internal detail" }] }, 422));
    expect(await lookupAbuseIp(["8.8.8.8"], FAST)).toEqual({ status: "error", reason: "AbuseIPDB request could not be completed." });
  });

  it("is inconclusive on timeout", async () => {
    mockFetch(() => { throw new DOMException("timed out", "TimeoutError"); });
    expect((await lookupAbuseIp(["8.8.8.8"], FAST)).status).toBe("inconclusive");
  });
});
