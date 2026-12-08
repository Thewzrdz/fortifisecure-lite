export type TargetType = "ipv4" | "ipv6" | "domain" | "url" | "md5" | "sha1" | "sha256";
export type ProviderStatus = "pending" | "complete" | "inconclusive" | "error" | "not_applicable";
/** "pending" while any applicable provider is still running, "complete" once every provider has settled. */
export type ScanStatus = "pending" | "complete";

export interface ProviderResult<T = unknown> {
  status: ProviderStatus;
  reason: string;
  data?: T;
}

export interface VirusTotalData {
  /** Engine counts by category, exactly as VirusTotal reports them. */
  stats?: Record<string, number>;
  /** Engines that returned a malicious or suspicious category. */
  detections?: Array<{ engine: string; category?: string; result?: string }>;
  categories?: Record<string, string>;
  permalink?: string;
  lastAnalysisDate?: string;
}

export interface UrlscanData {
  /** urlscan's own overall verdict fields, passed through unchanged. */
  overall?: {
    score?: number;
    malicious?: boolean;
    categories?: string[];
    brands?: string[];
    tags?: string[];
  };
  screenshot?: string;
  resolvedIps?: string[];
  domains?: string[];
  countries?: string[];
  reportUrl?: string;
}

export interface AbuseIpEntry {
  ip: string;
  /** AbuseIPDB's own abuse confidence score (0 to 100). */
  abuseConfidenceScore?: number;
  isp?: string | null;
  usageType?: string | null;
  country?: string | null;
  totalReports?: number;
  numDistinctUsers?: number;
  isWhitelisted?: boolean;
  lastReportedAt?: string | null;
  reportCategories?: number[];
  reports?: Array<{ reportedAt?: string; categories?: number[]; comment?: string }>;
  reportUrl: string;
}

export interface AbuseIpData {
  ips: AbuseIpEntry[];
}

export interface ThreatScan {
  id: string;
  target: string;
  targetType: TargetType;
  createdAt: string;
  expiresAt: string;
  status: ScanStatus;
  providers: {
    virusTotal: ProviderResult<VirusTotalData>;
    urlscan: ProviderResult<UrlscanData>;
    abuseIPDB: ProviderResult<AbuseIpData>;
  };
}
