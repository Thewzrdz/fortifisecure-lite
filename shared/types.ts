import { z } from "zod";

export type TargetType = "ipv4" | "ipv6" | "domain" | "url" | "md5" | "sha1" | "sha256";
export type ProviderStatus = "pending" | "complete" | "inconclusive" | "error" | "not_applicable";
export type ScanStatus = "pending" | "complete" | "inconclusive" | "error";
export type ThreatVerdict = "malicious" | "suspicious" | "low_risk" | "no_threats_detected" | "inconclusive" | "unknown";

export interface ProviderResult<T = unknown> {
  status: ProviderStatus;
  reason: string;
  data?: T;
}

export interface VirusTotalData {
  stats?: Record<string, number>;
  detections?: Array<{ engine: string; category?: string; result?: string; method?: string }>;
  categories?: Record<string, string>;
  permalink?: string;
  lastAnalysisDate?: string;
}

export interface UrlscanData {
  verdicts?: {
    overall?: {
      score?: number;
      malicious?: boolean;
      categories?: string[];
      brands?: string[];
      tags?: string[];
    };
    [key: string]: unknown;
  };
  scores?: number;
  screenshot?: string;
  resolvedIps?: string[];
  domains?: string[];
  countries?: string[];
  reportUrl?: string;
}

export interface AbuseIpData {
  ips: Array<{
    ip: string;
    confidence?: number;
    isp?: string | null;
    usageType?: string | null;
    country?: string | null;
    totalReports?: number;
    isWhitelisted?: boolean;
    lastReportedAt?: string | null;
    recentCategories?: number[];
    reports?: Array<{ reportedAt?: string; categories?: number[]; comment?: string }>;
    reportUrl: string;
  }>;
}

export interface ThreatScan {
  id: string;
  target: string;
  targetType: TargetType;
  createdAt: string;
  expiresAt: string;
  status: ScanStatus;
  verdict: ThreatVerdict;
  confidence: number | null;
  evidence: string;
  partialEvidence: boolean;
  contributingProviders: string[];
  providers: {
    virusTotal: ProviderResult<VirusTotalData>;
    urlscan: ProviderResult<UrlscanData>;
    abuseIPDB: ProviderResult<AbuseIpData>;
  };
}

export const providerStatusSchema = z.enum(["pending", "complete", "inconclusive", "error", "not_applicable"]);
export const scanStatusSchema = z.enum(["pending", "complete", "inconclusive", "error"]);
export const threatVerdictSchema = z.enum(["malicious", "suspicious", "low_risk", "no_threats_detected", "inconclusive", "unknown"]);