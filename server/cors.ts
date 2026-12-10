import type { RequestHandler } from "express";

/**
 * Minimal CORS for the API. Same-origin requests need no headers. A cross-origin
 * browser call is allowed only from an origin listed in ALLOWED_ORIGINS, and
 * credentials are never allowed.
 */
export function apiCors(allowedOrigins: string[]): RequestHandler {
  const allowed = new Set(allowedOrigins);
  return (req, res, next) => {
    res.vary("Origin");
    const origin = req.headers.origin;
    if (!origin || !allowed.has(origin)) return next();
    // Reviewed: origin is reflected only after the exact allowlist match above.
    // nosemgrep: javascript.express.security.cors-misconfiguration.cors-misconfiguration
    res.set("Access-Control-Allow-Origin", origin);
    if (req.method === "OPTIONS") {
      res.set("Access-Control-Allow-Methods", "GET, POST");
      res.set("Access-Control-Allow-Headers", "Content-Type");
      res.set("Access-Control-Max-Age", "600");
      return res.status(204).end();
    }
    return next();
  };
}
