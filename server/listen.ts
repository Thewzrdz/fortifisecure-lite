/**
 * Address the HTTP server listens on. HOST wins when it is set. Otherwise production listens on
 * all interfaces, because the hosting platform routes traffic to the app, and development listens
 * only on 127.0.0.1, so the Vite dev server and the source files it serves are not reachable
 * from the local network. An empty HOST counts as unset.
 */
export function listenHost(env: Record<string, string | undefined> = process.env): string {
  if (env.HOST) return env.HOST;
  return env.NODE_ENV === "production" ? "0.0.0.0" : "127.0.0.1";
}
