/** Shared helpers for outbound provider requests. */

export const DEFAULT_TIMEOUT_MS = 12_000;
export const MAX_JSON_BYTES = 2 * 1024 * 1024;

export interface ProviderOptions {
  /** Per-request timeout. */
  timeoutMs?: number;
  /** Delay between polls for asynchronous analyses. */
  pollIntervalMs?: number;
  /** Total time to wait for an asynchronous analysis. */
  deadlineMs?: number;
}

export class BodyTooLargeError extends Error {
  constructor() {
    super("Response body exceeded the size limit.");
    this.name = "BodyTooLargeError";
  }
}

export const wait = (milliseconds: number) => new Promise(resolve => setTimeout(resolve, milliseconds));

/** Reads a response body into memory, stopping once maxBytes is exceeded. */
export async function readLimited(response: Response, maxBytes: number): Promise<Buffer> {
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
    throw new BodyTooLargeError();
  }
  if (!response.body) return Buffer.alloc(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new BodyTooLargeError();
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

/** Parses a JSON response body with a size cap. */
export async function readJson(response: Response, maxBytes = MAX_JSON_BYTES): Promise<any> {
  const body = await readLimited(response, maxBytes);
  return JSON.parse(body.toString("utf8"));
}

export function isTimeout(error: unknown): boolean {
  return error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError");
}

export function stringList(value: unknown, max: number): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string").slice(0, max) : [];
}
