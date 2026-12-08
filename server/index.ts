import express from "express";
import helmet from "helmet";
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { registerRoutes } from "./routes";

const app = express();
const httpServer = createServer(app);

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: process.env.NODE_ENV === "production" ? undefined : false, crossOriginResourcePolicy: { policy: "same-origin" } }));
app.use(express.json({ limit: "16kb" }));
registerRoutes(app);
app.use("/api", (_req, res) => res.status(404).json({ error: "API endpoint not found." }));

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// The production build replaces NODE_ENV with a constant, so this check must stay inline.
if (process.env.NODE_ENV === "production") {
  const publicDir = path.join(__dirname, "public");
  app.use(express.static(publicDir));
  app.get("*", (_req, res) => res.sendFile(path.join(publicDir, "index.html")));
} else {
  // Loaded lazily so the production bundle does not import Vite.
  const { setupVite } = await import("./vite");
  await setupVite(app, httpServer);
}

const port = Number(process.env.PORT ?? 5000);
httpServer.listen(port, "0.0.0.0", () => console.log(`Server listening on ${port}`));
export { app };
