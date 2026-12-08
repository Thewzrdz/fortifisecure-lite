import { describe, expect, it } from "vitest";
import type { ThreatScan } from "@shared/types";
import { providerSummary } from "../client/src/lib/summary";

const scan: ThreatScan = {
  id: "id", target: "example.com", targetType: "domain", createdAt: "2026-06-01T00:00:00.000Z", expiresAt: "2026-06-01T00:30:00.000Z",
  status: "complete",
  providers: {
    virusTotal: { status: "complete", reason: "ok", data: { stats: { malicious: 1, harmless: 9 } } },
    urlscan: { status: "complete", reason: "ok", data: { overall: { score: 0, malicious: false }, reportUrl: "https://urlscan.io/result/x/" } },
    abuseIPDB: { status: "inconclusive", reason: "AbuseIPDB is not configured." },
  },
};

describe("providerSummary", () => {
  it("restates each provider's own fields and statuses", () => {
    expect(providerSummary(scan).split("\n")).toEqual([
      "FortifiSecure Lite lookup",
      "Target: example.com",
      "Type: domain",
      "Status: complete",
      "Created: 2026-06-01T00:00:00.000Z",
      "",
      "VirusTotal: malicious 1, harmless 9",
      "urlscan: malicious no, score 0, https://urlscan.io/result/x/",
      "AbuseIPDB: inconclusive (AbuseIPDB is not configured.)",
    ]);
  });
});
