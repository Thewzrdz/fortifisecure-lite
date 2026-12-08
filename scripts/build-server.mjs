// Bundles the Express server into dist/index.js.
// NODE_ENV is fixed to "production" at build time, so the Vite dev middleware
// branch is removed from the bundle and the built server does not import Vite.
import { build } from "esbuild";

await build({
  entryPoints: ["server/index.ts"],
  outfile: "dist/index.js",
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  packages: "external",
  define: { "process.env.NODE_ENV": JSON.stringify("production") },
  logLevel: "info",
});
