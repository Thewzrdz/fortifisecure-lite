import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createApp } from "./app";
import { listenHost } from "./listen";
import { registerStatic } from "./static";
import { setupVite } from "./vite";

const isProduction = process.env.NODE_ENV === "production";
const app = createApp({ isProduction });
const httpServer = createServer(app);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
if (isProduction) {
  const publicDir = path.join(__dirname, "public");
  registerStatic(app, publicDir);
} else {
  setupVite(app, httpServer);
}

// An empty PORT counts as unset (Number("") would be 0, a random port).
const port = Number(process.env.PORT || 5000);
const host = listenHost();
httpServer.listen(port, host, () => console.log(`Server listening on http://${host}:${port}`));
export { app };
