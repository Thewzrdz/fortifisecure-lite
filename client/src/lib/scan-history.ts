import type { TargetType, ThreatScan } from "@shared/types";

export type ScanHistoryItem = {
  target: string;
  targetType: TargetType;
  status: ThreatScan["status"];
  timestamp: string;
  resultId: string;
  result?: ThreatScan;
};

export const HISTORY_KEY = "fortifisecure-lite.scan-history";
export const HISTORY_LIMIT = 25;

function validItems(value: unknown): ScanHistoryItem[] {
  return Array.isArray(value)
    ? value.filter((item): item is ScanHistoryItem =>
        Boolean(item && typeof item === "object" && typeof item.resultId === "string" && typeof item.target === "string"))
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
  return result && typeof result === "object" && result.providers ? result : undefined;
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
  const settled = scan.status !== "pending";
  return saveHistoryItem({
    target: scan.target,
    targetType: scan.targetType,
    status: scan.status,
    timestamp: scan.createdAt,
    resultId: scan.id,
    result: settled ? scan : undefined,
  });
}

export function clearHistory(): void {
  try {
    localStorage.removeItem(HISTORY_KEY);
  } catch {
    // Storage may be disabled by the browser.
  }
}
