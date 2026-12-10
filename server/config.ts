import net from "node:net";
import { trustMeasuredProxies } from "./proxy-trust";

/** Express "trust proxy" value: a hop count, a comma-separated list of proxy addresses/CIDRs, or a trust function. */
export type TrustProxy = number | string | ((address: string, index: number) => boolean);

export interface AppConfig {
  /** Decides which address req.ip (and so the per-client rate limit) uses. */
  trustProxy: TrustProxy;
  /** Extra origins allowed to call the API from a browser. Same-origin calls never need CORS. */
  allowedOrigins: string[];
  /** Scan creations allowed per client per minute. */
  perClientLimit: number;
  /** Scan creations allowed per minute across all clients, to protect provider quotas. */
  globalLimit: number;
  /**
   * Shared secret the CDN sends in X-Origin-Auth. When set, requests that reach the app any other
   * way are turned away (see origin-auth.ts). null means the check is off.
   */
  originAuthSecret: string | null;
  /** Public address that refused page requests are redirected to. */
  canonicalOrigin: string;
  /**
   * Who sends Strict-Transport-Security. "app": this server does, with max-age=63072000 and
   * includeSubDomains. "platform": this server sends none, for hosts whose front end adds its own.
   */
  hstsMode: HstsMode;
}

export type HstsMode = "app" | "platform";

/**
 * Used when TRUST_PROXY is unset or blank, which is the production setup (the deployment has no
 * TRUST_PROXY variable). It is the measured policy in proxy-trust.ts: trust the socket peer and
 * the platform's three forwarded hops, then one more entry only if it is a Cloudflare edge.
 * That yields the real visitor on fortifisecure.com (through Cloudflare) and on
 * fortifisecure.replit.app (direct), and ignores anything a client puts in X-Forwarded-For.
 * TRUST_PROXY, when set, replaces this policy entirely; see parseTrustProxy.
 */
export const DEFAULT_TRUST_PROXY: TrustProxy = trustMeasuredProxies;
export const DEFAULT_PER_CLIENT_LIMIT = 10;
export const DEFAULT_GLOBAL_LIMIT = 60;
export const DEFAULT_CANONICAL_ORIGIN = "https://fortifisecure.com";
export const MIN_ORIGIN_AUTH_SECRET_LENGTH = 32;
export const DEFAULT_HSTS_MODE: HstsMode = "app";
/** Two years, in seconds. */
export const HSTS_MAX_AGE = 63072000;

type Warn = (message: string) => void;

function positiveInt(value: string | undefined, fallback: number, name: string, warn: Warn): number {
  if (value === undefined || value.trim() === "") return fallback;
  const parsed = Number(value.trim());
  if (Number.isInteger(parsed) && parsed >= 1) return parsed;
  warn(`${name} must be a positive integer; using ${fallback}.`);
  return fallback;
}

const NAMED_RANGES = new Set(["loopback", "linklocal", "uniquelocal"]);

function isAddressOrCidr(item: string): boolean {
  if (NAMED_RANGES.has(item)) return true;
  const [address, prefix, extra] = item.split("/");
  const version = net.isIP(address);
  if (!version || extra !== undefined) return false;
  if (prefix === undefined) return true;
  if (!/^\d{1,3}$/.test(prefix)) return false;
  return Number(prefix) <= (version === 4 ? 32 : 128);
}

/**
 * TRUST_PROXY is an explicit override of the default policy above. It accepts a hop count
 * ("0", "1", "2", ...; "false" means 0, trust nothing) or a comma-separated list of proxy
 * addresses / CIDR ranges (and Express's names loopback, linklocal, uniquelocal).
 * "true" is refused because it would let any client choose its own address via
 * X-Forwarded-For. Unset or blank means the default policy. Anything invalid falls back to
 * the default policy with a warning, so a typo cannot take the site down.
 */
export function parseTrustProxy(value: string | undefined, warn: Warn = console.warn): TrustProxy {
  const raw = (value ?? "").trim();
  if (raw === "") return DEFAULT_TRUST_PROXY;
  if (raw === "false") return 0;
  if (/^\d{1,2}$/.test(raw)) return Number(raw);
  const items = raw.split(",").map(item => item.trim()).filter(Boolean);
  if (items.length && items.every(isAddressOrCidr)) return items.join(", ");
  warn(raw === "true"
    ? "TRUST_PROXY=true would trust any client-supplied X-Forwarded-For header; using the default proxy policy."
    : "TRUST_PROXY must be a hop count or a comma-separated list of addresses/CIDRs; using the default proxy policy.");
  return DEFAULT_TRUST_PROXY;
}

export function parseAllowedOrigins(value: string | undefined): string[] {
  const origins = (value ?? "")
    .split(",")
    .map(item => item.trim())
    .filter(Boolean)
    .flatMap(item => {
      try {
        const url = new URL(item);
        return url.protocol === "https:" || url.protocol === "http:" ? [url.origin] : [];
      } catch {
        return [];
      }
    });
  return Array.from(new Set(origins));
}

/**
 * ORIGIN_AUTH_SECRET turns on origin authentication. Unset or blank means off. Surrounding
 * whitespace is dropped, because a pasted secret often carries a trailing newline that the CDN
 * would not send. A value shorter than MIN_ORIGIN_AUTH_SECRET_LENGTH, or one with characters a
 * header cannot carry unchanged (anything outside printable ASCII), is refused with a warning and
 * the check stays off. The warning never contains the value.
 */
export function parseOriginAuthSecret(value: string | undefined, warn: Warn = console.warn): string | null {
  const raw = (value ?? "").trim();
  if (raw === "") return null;
  if (raw.length < MIN_ORIGIN_AUTH_SECRET_LENGTH) {
    warn(`ORIGIN_AUTH_SECRET must be at least ${MIN_ORIGIN_AUTH_SECRET_LENGTH} characters; origin authentication is off.`);
    return null;
  }
  if (!/^[\x20-\x7e]+$/.test(raw)) {
    warn("ORIGIN_AUTH_SECRET must contain printable ASCII characters only; origin authentication is off.");
    return null;
  }
  return raw;
}

/**
 * CANONICAL_ORIGIN is the public address refused page requests are sent to. It must be a bare
 * http(s) origin (no path, query, fragment or credentials); anything else falls back to the
 * default with a warning.
 */
export function parseCanonicalOrigin(value: string | undefined, warn: Warn = console.warn): string {
  const raw = (value ?? "").trim();
  if (raw === "") return DEFAULT_CANONICAL_ORIGIN;
  try {
    const url = new URL(raw);
    const bare = url.pathname === "/" && !url.search && !url.hash && !url.username && !url.password;
    if ((url.protocol === "https:" || url.protocol === "http:") && bare) return url.origin;
  } catch {
    // Falls through to the warning below.
  }
  warn(`CANONICAL_ORIGIN must be a bare http(s) origin such as ${DEFAULT_CANONICAL_ORIGIN}; using the default.`);
  return DEFAULT_CANONICAL_ORIGIN;
}

/**
 * HSTS_MODE is "app" (the default; the server sends Strict-Transport-Security) or "platform" (the
 * server sends none because the hosting platform adds its own). Case and surrounding whitespace
 * are ignored. Any other value falls back to "app" with a warning, so a typo cannot silently
 * remove the header.
 */
export function parseHstsMode(value: string | undefined, warn: Warn = console.warn): HstsMode {
  const raw = (value ?? "").trim().toLowerCase();
  if (raw === "") return DEFAULT_HSTS_MODE;
  if (raw === "app" || raw === "platform") return raw;
  warn(`HSTS_MODE must be app or platform; using ${DEFAULT_HSTS_MODE}.`);
  return DEFAULT_HSTS_MODE;
}

/** Every setting has a safe default, so no environment variable is required. */
export function readConfig(env: NodeJS.ProcessEnv = process.env, warn: Warn = console.warn): AppConfig {
  return {
    trustProxy: parseTrustProxy(env.TRUST_PROXY, warn),
    allowedOrigins: parseAllowedOrigins(env.ALLOWED_ORIGINS),
    perClientLimit: positiveInt(env.SCAN_RATE_LIMIT_PER_MINUTE, DEFAULT_PER_CLIENT_LIMIT, "SCAN_RATE_LIMIT_PER_MINUTE", warn),
    globalLimit: positiveInt(env.SCAN_GLOBAL_LIMIT_PER_MINUTE, DEFAULT_GLOBAL_LIMIT, "SCAN_GLOBAL_LIMIT_PER_MINUTE", warn),
    originAuthSecret: parseOriginAuthSecret(env.ORIGIN_AUTH_SECRET, warn),
    canonicalOrigin: parseCanonicalOrigin(env.CANONICAL_ORIGIN, warn),
    hstsMode: parseHstsMode(env.HSTS_MODE, warn),
  };
}
