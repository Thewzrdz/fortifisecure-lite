import { DEFAULT_TIMEOUT_MS, readLimited } from "./http";

export const SCREENSHOT_MAX_BYTES = 5 * 1024 * 1024;
const ALLOWED_TYPES = new Set(["image/png", "image/jpeg", "image/webp"]);
const SCREENSHOT_PATH = /^\/screenshots\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.png$/i;

/**
 * Returns the URL only if it is exactly an urlscan.io screenshot:
 * https, host urlscan.io, default port, no credentials, no query, and a
 * /screenshots/<uuid>.png path. Anything else is refused.
 */
export function allowedScreenshotUrl(value: unknown): URL | null {
  if (typeof value !== "string") return null;
  let url: URL;
  try { url = new URL(value); } catch { return null; }
  if (url.protocol !== "https:" || url.hostname !== "urlscan.io" || url.port !== "") return null;
  if (url.username || url.password || url.search || url.hash) return null;
  return SCREENSHOT_PATH.test(url.pathname) ? url : null;
}

export type ScreenshotResult =
  | { ok: true; contentType: string; body: Buffer }
  | { ok: false; status: number; error: string };

/** Fetches an allowlisted screenshot. Redirects are refused, and type and size are checked. */
export async function fetchScreenshot(url: URL, { timeoutMs = DEFAULT_TIMEOUT_MS, maxBytes = SCREENSHOT_MAX_BYTES } = {}): Promise<ScreenshotResult> {
  try {
    const response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
    const contentType = (response.headers.get("content-type") ?? "").split(";")[0].trim().toLowerCase();
    if (!response.ok || !ALLOWED_TYPES.has(contentType)) {
      await response.body?.cancel().catch(() => undefined);
      return { ok: false, status: 502, error: "Screenshot could not be fetched." };
    }
    const body = await readLimited(response, maxBytes);
    return { ok: true, contentType, body };
  } catch (error) {
    const timedOut = error instanceof Error && error.name === "TimeoutError";
    return timedOut
      ? { ok: false, status: 504, error: "Screenshot request timed out." }
      : { ok: false, status: 502, error: "Screenshot could not be fetched." };
  }
}
