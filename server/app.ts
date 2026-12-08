import express, { type ErrorRequestHandler } from "express";
import helmet from "helmet";
import type { AppConfig } from "./config";
import { apiCors } from "./cors";
import { registerRoutes, type RouteDeps } from "./routes";

export interface CreateAppOptions extends Omit<RouteDeps, "config"> {
  config: AppConfig;
  /** Enables the Content-Security-Policy header. Off in development because Vite injects inline scripts. */
  contentSecurityPolicy?: boolean;
}

const errorHandler: ErrorRequestHandler = (error, _req, res, _next) => {
  const type = (error as { type?: string })?.type;
  if (type === "entity.too.large") return res.status(413).json({ error: "Request body is too large." });
  if (type === "entity.parse.failed") return res.status(400).json({ error: "Request body must be valid JSON." });
  if (type) return res.status(400).json({ error: "Request body could not be read." });
  // Log the error class only: request bodies and provider details stay out of logs.
  console.error(`Unhandled error: ${error instanceof Error ? error.name : "unknown"}`);
  return res.status(500).json({ error: "Internal server error." });
};

/** Builds the Express app with security middleware and the API routes. Static files are added by the caller. */
export function createApp(options: CreateAppOptions): express.Express {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", options.config.trustProxy);
  app.use(helmet({
    contentSecurityPolicy: options.contentSecurityPolicy ? {
      useDefaults: false,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "https://fonts.googleapis.com"],
        fontSrc: ["'self'", "https://fonts.gstatic.com"],
        imgSrc: ["'self'", "data:"],
        connectSrc: ["'self'"],
        manifestSrc: ["'self'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
      },
    } : false,
    crossOriginResourcePolicy: { policy: "same-origin" },
  }));
  app.use((_req, res, next) => {
    res.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
    next();
  });
  app.use("/api", apiCors(options.config.allowedOrigins));
  app.use(express.json({ limit: "16kb" }));
  registerRoutes(app, options);
  app.use("/api", (_req, res) => res.status(404).json({ error: "API endpoint not found." }));
  app.use(errorHandler);
  return app;
}
