import { vi } from "vitest";

export type Route = (url: URL, init: RequestInit | undefined) => Response | Promise<Response>;

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

/**
 * Replaces global fetch with a stub. Any request the test did not expect fails the test,
 * so no test can reach the network.
 */
export function mockFetch(route: Route) {
  const calls: Array<{ url: URL; init?: RequestInit }> = [];
  const stub = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    calls.push({ url, init });
    return route(url, init);
  });
  vi.stubGlobal("fetch", stub);
  return { stub, calls };
}

export function unexpected(url: URL): never {
  throw new Error(`Unexpected request in test: ${url.href}`);
}

export function headerOf(init: RequestInit | undefined, name: string): string | undefined {
  const headers = new Headers(init?.headers);
  return headers.get(name) ?? undefined;
}

/** Lets queued provider promises settle. */
export const flush = () => new Promise(resolve => setTimeout(resolve, 0));
