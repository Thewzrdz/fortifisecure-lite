/**
 * Characterization test for the live scoring and verdict logic in server/routes.ts.
 *
 * It feeds fixed synthetic provider results through the scoring functions and
 * snapshots every output (status, verdict, confidence, evidence, partial
 * evidence flag, contributing providers and the per-provider scores). It was
 * written and committed before any security fix touched the server, and must
 * keep passing, unchanged, after every later commit: any change to the
 * scoring behaviour fails this file.
 *
 * Do not update this file or its snapshot to make a later change pass.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { AbuseIpData, ProviderResult, ThreatScan, UrlscanData, VirusTotalData } from "@shared/types";
import { abuseScore, evidenceLine, refreshOverall, urlscanScore, virusTotalScore } from "../server/routes";

const NOW = Date.parse("2026-12-01T12:00:00.000Z");
const HOURS_AGO = (hours: number) => new Date(NOW - hours * 60 * 60 * 1000).toISOString();

type Providers = ThreatScan["providers"];
type Detection = NonNullable<VirusTotalData["detections"]>[number];
type AbuseEntry = AbuseIpData["ips"][number];
type Overall = NonNullable<NonNullable<UrlscanData["verdicts"]>["overall"]>;

const NA = (reason = "Not applicable."): ProviderResult<any> => ({ status: "not_applicable", reason });
const PENDING = (reason = "Queued."): ProviderResult<any> => ({ status: "pending", reason });
const ERROR = (reason = "Request failed (500)."): ProviderResult<any> => ({ status: "error", reason });
const INCONCLUSIVE = (reason = "Not configured."): ProviderResult<any> => ({ status: "inconclusive", reason });

function det(engine: string, category: string, result?: string): Detection {
  return { engine, category, result, method: "blacklist" };
}

function clean(count: number): Detection[] {
  return Array.from({ length: count }, (_, index) => det(`CleanEngine${index}`, index % 2 ? "harmless" : "undetected", index % 2 ? "clean" : "unrated"));
}

function vt(detections: Detection[], stats?: Record<string, number>): ProviderResult<VirusTotalData> {
  return { status: "complete", reason: "VirusTotal existing report loaded.", data: { detections, stats, permalink: "https://www.virustotal.com/gui/ip-address/203.0.113.10" } };
}

function urlscan(overall?: Overall): ProviderResult<UrlscanData> {
  return { status: "complete", reason: "urlscan analysis completed.", data: { verdicts: overall ? { overall } : undefined, scores: overall?.score } };
}

function abuse(...ips: Array<Partial<AbuseEntry>>): ProviderResult<AbuseIpData> {
  return {
    status: "complete",
    reason: "AbuseIPDB lookup completed.",
    data: { ips: ips.map((item, index) => ({ ip: `198.51.100.${index + 1}`, reportUrl: `https://www.abuseipdb.com/check/198.51.100.${index + 1}`, ...item })) },
  };
}

function makeScan(providers: Partial<Providers>): ThreatScan {
  return {
    id: "characterization",
    target: "example.com",
    targetType: "domain",
    createdAt: new Date(NOW).toISOString(),
    expiresAt: new Date(NOW + 30 * 60 * 1000).toISOString(),
    status: "pending",
    verdict: "unknown",
    confidence: null,
    evidence: "Waiting for all applicable providers to finish.",
    partialEvidence: false,
    contributingProviders: [],
    providers: { virusTotal: NA(), urlscan: NA(), abuseIPDB: NA(), ...providers },
  };
}

const STATS = { malicious: 0, suspicious: 0, undetected: 20, harmless: 70, timeout: 0 };

const CASES: Array<[string, Partial<Providers>]> = [
  ["all providers pending", { virusTotal: PENDING(), urlscan: PENDING(), abuseIPDB: PENDING() }],
  ["virustotal pending with an existing report, others complete", {
    virusTotal: { ...vt([det("Kaspersky", "malicious", "phishing")], { ...STATS, malicious: 1 }), status: "pending" },
    urlscan: urlscan({ score: 0, malicious: false }),
    abuseIPDB: abuse({ confidence: 0, totalReports: 0 }),
  }],
  ["virustotal clean only", { virusTotal: vt(clean(6), STATS) }],
  ["virustotal one suspicious", { virusTotal: vt([...clean(4), det("SomeEngine", "suspicious", "suspicious")], { ...STATS, suspicious: 1 }) }],
  ["virustotal three suspicious", { virusTotal: vt([det("A", "suspicious", "spam"), det("B", "suspicious"), det("C", "suspicious", "unwanted")], { ...STATS, suspicious: 3 }) }],
  ["virustotal ten suspicious caps at 55", { virusTotal: vt(Array.from({ length: 10 }, (_, i) => det(`S${i}`, "suspicious", "suspicious site")), { ...STATS, suspicious: 10 }) }],
  ["virustotal one malicious low-reputation engine", { virusTotal: vt([det("Quttera", "malicious", "malicious site"), ...clean(3)], { ...STATS, malicious: 1 }) }],
  ["virustotal one malicious high-reputation engine", { virusTotal: vt([det("Kaspersky", "malicious", "phishing")], { ...STATS, malicious: 1 }) }],
  ["virustotal two malicious high-reputation engines (name normalization)", { virusTotal: vt([det("Google Safebrowsing", "malicious", "phishing"), det("Trend-Micro", "malicious")], { ...STATS, malicious: 2 }) }],
  ["virustotal engine name not in the list after normalization", { virusTotal: vt([det("Palo Alto Networks", "malicious", "malware")], { ...STATS, malicious: 1 }) }],
  ["virustotal malicious and suspicious mix capped at 100", { virusTotal: vt([
    det("ESET", "malicious", "phishing"), det("Fortinet", "malicious", "Phishing"), det("Sophos", "malicious", "phishing"),
    det("BitDefender", "malicious", "phishing"), det("CrowdStrike", "malicious"), det("X", "suspicious"), det("Y", "suspicious"),
  ], { ...STATS, malicious: 5, suspicious: 2 }) }],
  ["virustotal complete without stats", { virusTotal: vt([det("Microsoft", "malicious", "Trojan:Win32")]) }],
  ["abuseipdb zero confidence", { abuseIPDB: abuse({ confidence: 0, totalReports: 0 }) }],
  ["abuseipdb whitelisted with high confidence", { abuseIPDB: abuse({ confidence: 80, totalReports: 12, isWhitelisted: true, lastReportedAt: HOURS_AGO(1), recentCategories: [18] }) }],
  ["abuseipdb confidence 14 old report", { abuseIPDB: abuse({ confidence: 14, totalReports: 1, lastReportedAt: HOURS_AGO(72) }) }],
  ["abuseipdb confidence 15 old report", { abuseIPDB: abuse({ confidence: 15, totalReports: 2, lastReportedAt: HOURS_AGO(72) }) }],
  ["abuseipdb confidence 30 reported within 24 hours", { abuseIPDB: abuse({ confidence: 30, totalReports: 3, lastReportedAt: HOURS_AGO(2) }) }],
  ["abuseipdb confidence 30 recent with high-abuse category", { abuseIPDB: abuse({ confidence: 30, totalReports: 3, lastReportedAt: HOURS_AGO(2), recentCategories: [14, 18] }) }],
  ["abuseipdb newest date taken from the report list", { abuseIPDB: abuse({ confidence: 50, totalReports: 2, lastReportedAt: null, reports: [{ reportedAt: HOURS_AGO(100), categories: [14] }, { reportedAt: HOURS_AGO(3), categories: [22] }], recentCategories: [14, 22] }) }],
  ["abuseipdb 95 recent high category capped at 100", { abuseIPDB: abuse({ confidence: 95, totalReports: 400, lastReportedAt: HOURS_AGO(1), recentCategories: [4] }) }],
  ["abuseipdb several addresses, highest wins", { abuseIPDB: abuse(
    { confidence: 10, totalReports: 1, lastReportedAt: HOURS_AGO(200) },
    { confidence: 60, totalReports: 7, lastReportedAt: HOURS_AGO(30), recentCategories: [3] },
    { confidence: 0, totalReports: 0 },
  ) }],
  ["abuseipdb missing confidence and unparseable dates", { abuseIPDB: abuse({ totalReports: 1, lastReportedAt: "not a date", reports: [{ reportedAt: "also not a date" }] }) }],
  ["urlscan clean", { urlscan: urlscan({ score: 0, malicious: false, tags: [], categories: [], brands: [] }) }],
  ["urlscan malicious flag with zero score", { urlscan: urlscan({ score: 0, malicious: true }) }],
  ["urlscan score 30 with phishing tag", { urlscan: urlscan({ score: 30, malicious: false, tags: ["phishing"] }) }],
  ["urlscan brand that does not match a keyword", { urlscan: urlscan({ score: 10, malicious: false, brands: ["PayPal"] }) }],
  ["urlscan impersonation category", { urlscan: urlscan({ score: 10, malicious: false, categories: ["Brand Impersonation"] }) }],
  ["urlscan score above 100", { urlscan: urlscan({ score: 120, malicious: false }) }],
  ["urlscan negative score", { urlscan: urlscan({ score: -10, malicious: false }) }],
  ["urlscan without verdicts", { urlscan: urlscan(undefined) }],
  ["partial evidence and every score zero", { virusTotal: vt(clean(4), STATS), urlscan: ERROR(), abuseIPDB: abuse({ confidence: 0, totalReports: 0 }) }],
  ["partial evidence with a positive score", { virusTotal: vt([det("Fortinet", "malicious", "Malware")], { ...STATS, malicious: 1 }), urlscan: INCONCLUSIVE(), abuseIPDB: ERROR() }],
  ["no provider completed, one error", { virusTotal: ERROR(), urlscan: INCONCLUSIVE(), abuseIPDB: NA() }],
  ["no provider completed, all inconclusive", { virusTotal: INCONCLUSIVE(), urlscan: INCONCLUSIVE(), abuseIPDB: INCONCLUSIVE() }],
  ["every provider not applicable", {}],
  ["two corroborating providers", {
    virusTotal: vt([det("Quttera", "malicious", "malicious")], { ...STATS, malicious: 1 }),
    urlscan: urlscan({ score: 45, malicious: false }),
    abuseIPDB: abuse({ confidence: 5, totalReports: 1, lastReportedAt: HOURS_AGO(500) }),
  }],
  ["three corroborating providers", {
    virusTotal: vt([det("Quttera", "malicious", "malicious")], { ...STATS, malicious: 1 }),
    urlscan: urlscan({ score: 45, malicious: false }),
    abuseIPDB: abuse({ confidence: 40, totalReports: 9, lastReportedAt: HOURS_AGO(500) }),
  }],
  ["boundary 39 stays low risk", { abuseIPDB: abuse({ confidence: 39, totalReports: 4, lastReportedAt: HOURS_AGO(48) }) }],
  ["boundary 40 is suspicious", { abuseIPDB: abuse({ confidence: 40, totalReports: 4, lastReportedAt: HOURS_AGO(48) }) }],
  ["boundary 69 stays suspicious", { abuseIPDB: abuse({ confidence: 69, totalReports: 4, lastReportedAt: HOURS_AGO(48) }) }],
  ["boundary 70 is malicious", { abuseIPDB: abuse({ confidence: 70, totalReports: 4, lastReportedAt: HOURS_AGO(48) }) }],
  ["single report wording", { abuseIPDB: abuse({ confidence: 20, totalReports: 1 }) }],
];

function characterize(providers: Partial<Providers>) {
  const scan = makeScan(structuredClone(providers));
  const scores = {
    virusTotal: virusTotalScore(scan),
    urlscan: urlscanScore(scan),
    abuseIPDB: abuseScore(scan),
  };
  const evidenceBefore = evidenceLine(scan);
  refreshOverall(scan);
  return {
    status: scan.status,
    verdict: scan.verdict,
    confidence: scan.confidence,
    evidence: scan.evidence,
    partialEvidence: scan.partialEvidence,
    contributingProviders: scan.contributingProviders,
    scores,
    evidenceLine: evidenceBefore,
  };
}

describe("live scoring characterization", () => {
  beforeAll(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(NOW);
  });
  afterAll(() => {
    vi.useRealTimers();
  });

  it("covers at least 25 cases", () => {
    expect(CASES.length).toBeGreaterThanOrEqual(25);
  });

  it.each(CASES)("%s", (_name, providers) => {
    expect(characterize(providers)).toMatchSnapshot();
  });

  // Hand-computed anchors, so a regenerated snapshot cannot silently hide a change.
  it("matches hand-computed values for key cases", () => {
    const byName = Object.fromEntries(CASES);
    expect(characterize(byName["virustotal one malicious high-reputation engine"])).toMatchObject({ verdict: "suspicious", confidence: 65 });
    expect(characterize(byName["virustotal two malicious high-reputation engines (name normalization)"])).toMatchObject({ verdict: "malicious", confidence: 75 });
    expect(characterize(byName["virustotal ten suspicious caps at 55"])).toMatchObject({ verdict: "suspicious", confidence: 55 });
    expect(characterize(byName["abuseipdb whitelisted with high confidence"])).toMatchObject({ verdict: "no_threats_detected", confidence: 0 });
    expect(characterize(byName["abuseipdb confidence 30 recent with high-abuse category"])).toMatchObject({ verdict: "suspicious", confidence: 50 });
    expect(characterize(byName["urlscan malicious flag with zero score"])).toMatchObject({ verdict: "malicious", confidence: 90 });
    expect(characterize(byName["three corroborating providers"])).toMatchObject({ verdict: "malicious", confidence: 75 });
    expect(characterize(byName["partial evidence and every score zero"])).toMatchObject({ status: "inconclusive", verdict: "inconclusive", confidence: null });
    expect(characterize(byName["boundary 70 is malicious"])).toMatchObject({ verdict: "malicious", confidence: 70 });
    expect(characterize(byName["all providers pending"])).toMatchObject({ status: "pending", verdict: "unknown", confidence: null });
  });
});
