export interface AppConfig {
  /** Express "trust proxy" value. false means req.ip is the socket address. */
  trustProxy: false | number | string;
  /** Extra origins allowed to call the API from a browser. Same-origin calls never need CORS. */
  allowedOrigins: string[];
  /** Scan creations allowed per client per minute. */
  perClientLimit: number;
  /** Scan creations allowed per minute across all clients, to protect provider quotas. */
  globalLimit: number;
}

function positiveInt(value: string | undefined, fallback: number, name: string): number {
  if (value === undefined || value.trim() === "") return fallback;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 1) throw new Error(`${name} must be a positive integer.`);
  return parsed;
}

export function parseTrustProxy(value: string | undefined): false | number | string {
  const raw = (value ?? "").trim();
  if (raw === "" || raw === "false" || raw === "0") return false;
  if (/^\d+$/.test(raw)) return Number(raw);
  if (raw === "true") {
    throw new Error("TRUST_PROXY=true would trust any client-supplied X-Forwarded-For header. Set the number of proxy hops (for example 1) or the proxy addresses instead.");
  }
  return raw;
}

export function parseAllowedOrigins(value: string | undefined): string[] {
  return (value ?? "")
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
}

export function readConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  return {
    trustProxy: parseTrustProxy(env.TRUST_PROXY),
    allowedOrigins: parseAllowedOrigins(env.ALLOWED_ORIGINS),
    perClientLimit: positiveInt(env.SCAN_RATE_LIMIT_PER_MINUTE, 10, "SCAN_RATE_LIMIT_PER_MINUTE"),
    globalLimit: positiveInt(env.SCAN_GLOBAL_LIMIT_PER_MINUTE, 60, "SCAN_GLOBAL_LIMIT_PER_MINUTE"),
  };
}
