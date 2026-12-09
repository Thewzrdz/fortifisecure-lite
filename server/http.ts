/** Shared helpers for outbound provider requests. */

export const DEFAULT_TIMEOUT_MS = 12_000;
/**
 * Default cap for provider JSON bodies. Generous on purpose: the cap exists to stop a
 * runaway or hostile response from exhausting memory, not to trim normal results, so the
 * data that reaches the scoring is the same as before.
 */
export const MAX_JSON_BYTES = 5 * 1024 * 1024;

export class BodyTooLargeError extends Error {
  constructor() {
    super("Response body exceeded the size limit.");
    this.name = "BodyTooLargeError";
  }
}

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

/** Parses a JSON response body with a size cap. Same errors as response.json() for bad JSON. */
export async function readJson(response: Response, maxBytes = MAX_JSON_BYTES): Promise<any> {
  const body = await readLimited(response, maxBytes);
  return JSON.parse(body.toString("utf8"));
}
