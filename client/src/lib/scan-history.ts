import type { TargetType, ThreatScan } from "@shared/types";

export type ScanHistoryItem = {
  target: string;
  targetType: TargetType;
  verdict: ThreatScan["verdict"];
  timestamp: string;
  resultId: string;
  result?: ThreatScan;
};

export const HISTORY_KEY = "fortifisecure.scan-history";
export const HISTORY_LIMIT = 25;

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === "object");
}

function isStoredScan(value: unknown): value is ThreatScan {
  if (!isRecord(value)) return false;
  if (
    typeof value.id !== "string" ||
    typeof value.target !== "string" ||
    typeof value.targetType !== "string" ||
    typeof value.status !== "string" ||
    typeof value.verdict !== "string" ||
    typeof value.evidence !== "string" ||
    !Array.isArray(value.contributingProviders) ||
    !isRecord(value.providers)
  ) {
    return false;
  }
  const providers = value.providers;
  return isRecord(providers.virusTotal) && isRecord(providers.urlscan) && isRecord(providers.abuseIPDB);
}

function validItems(value: unknown): ScanHistoryItem[] {
  return Array.isArray(value)
    ? value.filter((item): item is ScanHistoryItem =>
        isRecord(item) &&
        typeof item.resultId === "string" &&
        typeof item.target === "string" &&
        typeof item.targetType === "string" &&
        typeof item.verdict === "string" &&
        typeof item.timestamp === "string" &&
        (item.result === undefined || isStoredScan(item.result)))
    : [];
}

export function readHistory(): ScanHistoryItem[] {
  try {
    return validItems(JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]")).slice(0, HISTORY_LIMIT);
  } catch {
    return [];
  }
}

export function findStoredResult(id: string): ThreatScan | undefined {
  const result = readHistory().find(item => item.resultId === id)?.result;
  return isStoredScan(result) ? result : undefined;
}

export function saveHistoryItem(item: ScanHistoryItem): boolean {
  let items = [item, ...readHistory().filter(existing => existing.resultId !== item.resultId)]
    .slice(0, HISTORY_LIMIT);
  while (items.length) {
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(items));
      return true;
    } catch {
      items = items.slice(0, -1);
    }
  }
  return false;
}

export function saveScan(scan: ThreatScan): boolean {
  const terminal = scan.status !== "pending";
  return saveHistoryItem({
    target: scan.target,
    targetType: scan.targetType,
    verdict: scan.verdict,
    timestamp: scan.createdAt,
    resultId: scan.id,
    result: terminal ? scan : undefined,
  });
}

export function clearHistory(): void {
  try {
    localStorage.removeItem(HISTORY_KEY);
  } catch {
    // Storage may be disabled by the browser.
  }
}