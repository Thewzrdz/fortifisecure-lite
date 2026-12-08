import type { ThreatScan } from "@shared/types";

export interface ScanStore {
  get(id: string): ThreatScan | undefined;
  add(scan: ThreatScan): void;
  size(): number;
}

/**
 * Anonymous in-memory cache used only for polling and short-lived result links.
 * Entries expire after ttlMs and the oldest entries are evicted beyond maxEntries.
 */
export function createScanStore({ maxEntries = 500, now = Date.now }: { maxEntries?: number; now?: () => number } = {}): ScanStore {
  const scans = new Map<string, ThreatScan>();

  function prune(): void {
    const at = now();
    for (const [id, scan] of scans) if (Date.parse(scan.expiresAt) <= at) scans.delete(id);
  }

  return {
    get(id) {
      prune();
      return scans.get(id);
    },
    add(scan) {
      prune();
      while (scans.size >= maxEntries) scans.delete(scans.keys().next().value!);
      scans.set(scan.id, scan);
    },
    size: () => scans.size,
  };
}
