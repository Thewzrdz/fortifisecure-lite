import { beforeEach, describe, expect, it, vi } from "vitest";
import { scanWithUrlscan } from "../server/urlscan";
import { FAST, headerOf, json, mockFetch, unexpected } from "./helpers";

// Synthetic fixture. The UUID is random test data, not a real scan.
const TEST_KEY = "test-urlscan-key";
const UUID = "0b0e1a2c-3d4e-4f50-8a6b-7c8d9e0f1a2b";
const resultBody = {
  verdicts: { overall: { score: 42, malicious: true, categories: ["phishing"], brands: ["ExampleBrand"], tags: ["test"] } },
  lists: { ips: ["93.184.216.34"], domains: ["example.com"], countries: ["US"] },
  task: { screenshotURL: "https://evil.example/not-used.png" },
};

describe("scanWithUrlscan", () => {
  beforeEach(() => vi.stubEnv("URLSCAN_API_KEY", TEST_KEY));

  it("is inconclusive without a key and makes no request", async () => {
    vi.stubEnv("URLSCAN_API_KEY", "");
    const { stub } = mockFetch(unexpected);
    expect(await scanWithUrlscan("https://example.com/")).toEqual({ status: "inconclusive", reason: "urlscan is not configured." });
    expect(stub).not.toHaveBeenCalled();
  });

  it("submits as unlisted, polls past 404 and passes urlscan's own fields through", async () => {
    let polls = 0;
    const { calls } = mockFetch((url, init) => {
      if (url.pathname === "/api/v1/scan/") {
        expect(JSON.parse(String(init?.body))).toEqual({ url: "https://example.com/", visibility: "unlisted" });
        return json({ uuid: UUID });
      }
      if (url.pathname === `/api/v1/result/${UUID}/`) {
        polls += 1;
        return polls === 1 ? json({ message: "not ready" }, 404) : json(resultBody);
      }
      return unexpected(url);
    });
    const result = await scanWithUrlscan("https://example.com/", FAST);
    expect(result.status).toBe("complete");
    expect(result.data).toEqual({
      overall: { score: 42, malicious: true, categories: ["phishing"], brands: ["ExampleBrand"], tags: ["test"] },
      screenshot: `https://urlscan.io/screenshots/${UUID}.png`,
      resolvedIps: ["93.184.216.34"], domains: ["example.com"], countries: ["US"],
      reportUrl: `https://urlscan.io/result/${UUID}/`,
    });
    expect(headerOf(calls[0].init, "API-Key")).toBe(TEST_KEY);
  });

  it("builds the screenshot URL from the scan ID and ignores the one in the body", async () => {
    mockFetch(url => url.pathname === "/api/v1/scan/" ? json({ uuid: UUID }) : json(resultBody));
    const result = await scanWithUrlscan("https://example.com/", FAST);
    expect(result.data?.screenshot).not.toContain("evil.example");
  });

  it("rejects a scan ID that is not a UUID", async () => {
    const { calls } = mockFetch(() => json({ uuid: "../../admin" }));
    expect(await scanWithUrlscan("https://example.com/", FAST)).toEqual({ status: "error", reason: "urlscan did not return a valid scan ID." });
    expect(calls).toHaveLength(1);
  });

  it("drops wrongly typed fields and caps list length", async () => {
    mockFetch(url => url.pathname === "/api/v1/scan/" ? json({ uuid: UUID }) : json({
      verdicts: { overall: { score: "high", malicious: "yes", categories: [1, "x"] } },
      lists: { ips: Array.from({ length: 80 }, (_, i) => `198.51.100.${i}`) },
    }));
    const result = await scanWithUrlscan("https://example.com/", FAST);
    expect(result.data?.overall).toEqual({ score: undefined, malicious: undefined, categories: ["x"], brands: [], tags: [] });
    expect(result.data?.resolvedIps).toHaveLength(50);
  });

  it("reports a failed submission by status code only", async () => {
    mockFetch(() => json({ message: "detail that should not leak" }, 400));
    expect(await scanWithUrlscan("https://example.com/", FAST)).toEqual({ status: "error", reason: "urlscan submission failed (HTTP 400)." });
  });

  it("is inconclusive when the result never appears", async () => {
    mockFetch(url => url.pathname === "/api/v1/scan/" ? json({ uuid: UUID }) : json({}, 404));
    const result = await scanWithUrlscan("https://example.com/", { timeoutMs: 100, pollIntervalMs: 5, deadlineMs: 30 });
    expect(result.status).toBe("inconclusive");
  });

  it("is an error on a network failure", async () => {
    mockFetch(() => { throw new TypeError("fetch failed"); });
    expect(await scanWithUrlscan("https://example.com/", FAST)).toEqual({ status: "error", reason: "urlscan request could not be completed." });
  });
});
