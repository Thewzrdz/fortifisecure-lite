import net from "node:net";

export interface RateLimiter {
  /** Records a hit for the key and returns false when the key is over its limit. */
  take(key: string): boolean;
  /** Number of keys currently tracked. */
  size(): number;
}

export interface RateLimiterOptions {
  limit: number;
  windowMs: number;
  /** Upper bound on tracked keys so a flood of distinct clients cannot grow memory without limit. */
  maxKeys?: number;
  now?: () => number;
}

export function createRateLimiter({ limit, windowMs, maxKeys = 10_000, now = Date.now }: RateLimiterOptions): RateLimiter {
  const hits = new Map<string, number[]>();

  function sweep(at: number): void {
    Array.from(hits.entries()).forEach(([key, times]) => {
      if (!times.length || at - times[times.length - 1] >= windowMs) hits.delete(key);
    });
  }

  return {
    take(key: string): boolean {
      const at = now();
      if (!hits.has(key) && hits.size >= maxKeys) {
        sweep(at);
        while (hits.size >= maxKeys) hits.delete(hits.keys().next().value!);
      }
      const times = (hits.get(key) ?? []).filter(time => at - time < windowMs);
      if (times.length >= limit) {
        hits.set(key, times);
        return false;
      }
      times.push(at);
      hits.set(key, times);
      return true;
    },
    size: () => hits.size,
  };
}

function expandIpv6(address: string): string[] {
  let value = address.toLowerCase();
  const v4 = value.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const parts = v4[1].split(".").map(Number);
    value = value.slice(0, -v4[1].length) + `${((parts[0] << 8) | parts[1]).toString(16)}:${((parts[2] << 8) | parts[3]).toString(16)}`;
  }
  const [head, tail] = value.split("::");
  const left = head ? head.split(":") : [];
  const right = tail !== undefined && tail !== "" ? tail.split(":") : [];
  const fill = tail === undefined ? [] : Array(8 - left.length - right.length).fill("0");
  return [...left, ...fill, ...right];
}

/**
 * Rate-limit key for a client address. IPv4-mapped IPv6 addresses count as
 * their IPv4 form, and IPv6 clients are grouped by /64 because a single
 * subscriber usually controls a whole /64.
 */
export function clientKey(address: string | undefined): string {
  if (!address) return "unknown";
  const mapped = address.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mapped) return mapped[1];
  if (net.isIPv6(address)) return `${expandIpv6(address.split("%")[0]).slice(0, 4).map(part => part.padStart(4, "0")).join(":")}::/64`;
  return address;
}
