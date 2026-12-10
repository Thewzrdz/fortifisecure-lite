import express, { type ErrorRequestHandler } from "express";
import helmet from "helmet";
import { HSTS_MAX_AGE, readConfig, type AppConfig } from "./config";
import { apiCors } from "./cors";
import { originAuth } from "./origin-auth";
import { registerRoutes, type RouteDeps } from "./routes";

export interface CreateAppOptions extends RouteDeps {
  /** Production enables helmet's Content-Security-Policy (off in development because Vite injects inline scripts). */
  isProduction?: boolean;
  /** Defaults to readConfig(process.env); every setting has a safe default. */
  config?: AppConfig;
}

/** JSON errors instead of Express's HTML page for unreadable, malformed or oversized request bodies. */
const errorHandler: ErrorRequestHandler = (error, _req, res, _next) => {
  const type = (error as { type?: string })?.type;
  if (type === "entity.too.large") return res.status(413).json({ error: "Request body is too large." });
  if (type === "entity.parse.failed") return res.status(400).json({ error: "Request body must be valid JSON." });
  if (type) return res.status(400).json({ error: "Request body could not be read." });
  // Express throws a URIError when a path parameter has a malformed percent-encoding; that is a client error.
  if (error instanceof URIError) return res.status(400).json({ error: "Request URL is malformed." });
  // Log the error class only: request bodies and provider details stay out of logs.
  console.error(`Unhandled error: ${error instanceof Error ? error.name : "unknown"}`);
  return res.status(500).json({ error: "Internal server error." });
};

/** Builds the Express app with security middleware and the API routes. Static files and Vite are added by the caller. */
export function createApp(options: CreateAppOptions = {}): express.Express {
  const config = options.config ?? readConfig();
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", config.trustProxy);
  // Strict-Transport-Security: the app sends one policy by default. With HSTS_MODE=platform it sends
  // none, for hosts whose front end already adds its own (two policies on one response is a finding).
  app.use(helmet({
    contentSecurityPolicy: options.isProduction ? undefined : false,
    crossOriginResourcePolicy: { policy: "same-origin" },
    strictTransportSecurity: config.hstsMode === "platform"
      ? false
      : { maxAge: HSTS_MAX_AGE, includeSubDomains: true, preload: false },
  }));
  app.use((_req, res, next) => {
    res.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
    next();
  });
  // Origin authentication, only when ORIGIN_AUTH_SECRET is configured. It sits after the security
  // headers, so refusals carry them, and before CORS, body parsing, the routes and the static
  // files index.ts adds, so a refused request reaches none of them (nor the rate limiter).
  if (config.originAuthSecret) {
    app.use(originAuth({ secret: config.originAuthSecret, canonicalOrigin: config.canonicalOrigin }));
  }
  // Same-origin by default; cross-origin browser calls only from ALLOWED_ORIGINS, never with credentials.
  app.use("/api", apiCors(config.allowedOrigins));
  app.use(express.json({ limit: "16kb" }));
  registerRoutes(app, { ...options, perClientLimit: config.perClientLimit, globalLimit: config.globalLimit });
  app.use("/api", (_req, res) => res.status(404).json({ error: "API endpoint not found." }));
  app.use(errorHandler);
  return app;
}
