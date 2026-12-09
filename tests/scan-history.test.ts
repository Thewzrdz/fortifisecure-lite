import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { findStoredResult, HISTORY_KEY, readHistory } from "../client/src/lib/scan-history";

function createMemoryStorage() {
  const store = new Map<string, string>();
  return {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => {
      store.set(key, value);
    },
    removeItem: (key: string) => {
      store.delete(key);
    },
    clear: () => {
      store.clear();
    },
  };
}

describe("scan-history localStorage resilience", () => {
  const original = globalThis.localStorage;

  beforeEach(() => {
    Object.defineProperty(globalThis, "localStorage", {
      value: createMemoryStorage(),
      configurable: true,
      writable: true,
    });
  });

  afterEach(() => {
    Object.defineProperty(globalThis, "localStorage", {
      value: original,
      configurable: true,
      writable: true,
    });
  });

  it("filters out legacy or malformed history entries that lack required strings", () => {
    localStorage.setItem(
      HISTORY_KEY,
      JSON.stringify([
        { resultId: "broken-no-verdict", target: "8.8.8.8" },
        { resultId: "broken-null-verdict", target: "8.8.8.8", targetType: "ipv4", verdict: null, timestamp: "2026-01-01T00:00:00Z" },
        {
          resultId: "valid-1",
          target: "8.8.8.8",
          targetType: "ipv4",
          verdict: "no_threats_detected",
          timestamp: "2026-01-01T00:00:00Z",
        },
      ]),
    );

    const items = readHistory();
    expect(items).toHaveLength(1);
    expect(items[0].resultId).toBe("valid-1");
  });

  it("ignores malformed embedded result payloads in findStoredResult", () => {
    localStorage.setItem(
      HISTORY_KEY,
      JSON.stringify([
        {
          resultId: "bad-result",
          target: "8.8.8.8",
          targetType: "ipv4",
          verdict: "no_threats_detected",
          timestamp: "2026-01-01T00:00:00Z",
          result: { id: "bad-result" },
        },
      ]),
    );

    expect(readHistory()).toEqual([]);
    expect(findStoredResult("bad-result")).toBeUndefined();
  });

  it("returns empty history on invalid JSON", () => {
    localStorage.setItem(HISTORY_KEY, "{not-json");
    expect(readHistory()).toEqual([]);
  });
});
