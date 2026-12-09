import { timingSafeEqual } from "node:crypto";
import type { RequestHandler } from "express";
import { TRUSTED_FORWARDED_HOPS } from "./proxy-trust";

/** Header the CDN adds to every request it forwards to this app. Never echoed, logged or removed. */
export const ORIGIN_AUTH_HEADER = "x-origin-auth";

export const REFUSED_API_MESSAGE = "This address is not a public entry point. Use https://fortifisecure.com.";

/**
 * Fewest X-Forwarded-For entries a public request can carry. The hosting platform appends
 * TRUSTED_FORWARDED_HOPS entries (hosting hop, Google front end, Google load balancer; measured
 * in proxy-trust.ts) to every request on either public domain, so any public request has at
 * least this many whatever the client sends. A request with fewer did not come through the
 * public edge: it is the platform's health check on its local port forward, or local tooling
 * inside the workspace. Those are let through without the header. If the platform ever changes
 * its hop count, TRUSTED_FORWARDED_HOPS is re-measured and this follows it.
 */
export const MIN_PUBLIC_FORWARDED_ENTRIES = TRUSTED_FORWARDED_HOPS;

/** Counts the non-empty comma-separated entries across every X-Forwarded-For value; none counts as 0. */
export function forwardedEntryCount(value: string | string[] | undefined): number {
  const values = value === undefined ? [] : Array.isArray(value) ? value : [value];
  return values.flatMap(item => item.split(",")).filter(entry => entry.trim() !== "").length;
}

/** True only for a single header value that equals the secret. Never throws. */
function headerMatches(value: string | string[] | undefined, secret: Buffer): boolean {
  if (typeof value !== "string") return false;
  const given = Buffer.from(value, "utf8");
  if (given.length !== secret.length) return false;
  return timingSafeEqual(given, secret);
}

/**
 * Redirect target built only from the request path and query, so it always stays on the
 * canonical host. A target that is not a plain path (absolute-form URLs, "*", "//host",
 * anything with a backslash, which some browsers read as "/") goes to the bare origin.
 */
export function canonicalLocation(canonicalOrigin: string, originalUrl: string): string {
  const plainPath = originalUrl.startsWith("/") && !originalUrl.startsWith("//") && !originalUrl.includes("\\");
  return plainPath ? `${canonicalOrigin}${originalUrl}` : canonicalOrigin;
}

const API_PATH = /^\/api(\/|$)/i;

export interface OriginAuthOptions {
  secret: string;
  canonicalOrigin: string;
}

/**
 * Serves requests that carry the CDN's X-Origin-Auth secret, and those with fewer forwarded
 * entries than any public request has (health check, local tooling). Everything else is
 * refused: page requests (GET/HEAD outside /api) get a 308 to the canonical site, the rest a
 * 403 JSON error. Refusals are never cached.
 */
export function originAuth({ secret, canonicalOrigin }: OriginAuthOptions): RequestHandler {
  const expected = Buffer.from(secret, "utf8");
  return (req, res, next) => {
    if (headerMatches(req.headers[ORIGIN_AUTH_HEADER], expected)) return next();
    if (forwardedEntryCount(req.headers["x-forwarded-for"]) < MIN_PUBLIC_FORWARDED_ENTRIES) return next();
    res.set("Cache-Control", "no-store");
    if ((req.method === "GET" || req.method === "HEAD") && !API_PATH.test(req.path)) {
      return res.redirect(308, canonicalLocation(canonicalOrigin, req.originalUrl));
    }
    return res.status(403).json({ error: REFUSED_API_MESSAGE });
  };
}
