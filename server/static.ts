import express, { type Express } from "express";
import path from "node:path";

const NO_EXTENSION_FALLBACK_PREFIX = "/assets/";

// A request is for a file (not a client-side route) when it is under /assets/
// or its last path segment has an extension.
export function looksLikeFile(urlPath: string): boolean {
  if (urlPath.startsWith(NO_EXTENSION_FALLBACK_PREFIX)) return true;
  const last = urlPath.slice(urlPath.lastIndexOf("/") + 1);
  return path.extname(last) !== "";
}

export function registerStatic(app: Express, publicDir: string): void {
  const assetsDir = path.join(publicDir, "assets") + path.sep;
  app.use(
    express.static(publicDir, {
      setHeaders(res, filePath) {
        const base = path.basename(filePath);
        if (base === "service-worker.js") {
          res.setHeader("Cache-Control", "no-cache");
        } else if (base === "index.html") {
          res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
        } else if (filePath.startsWith(assetsDir)) {
          res.setHeader("Cache-Control", "public, max-age=31536000, immutable");
        }
      },
    }),
  );
  app.get("*", (req, res) => {
    if (looksLikeFile(req.path)) {
      res.status(404).set("Cache-Control", "no-store").type("text/plain").send("Not found");
      return;
    }
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    // Reviewed: the path is fixed (publicDir/index.html); no request input reaches it.
    // nosemgrep: javascript.express.security.audit.express-res-sendfile.express-res-sendfile
    res.sendFile(path.join(publicDir, "index.html"));
  });
}
