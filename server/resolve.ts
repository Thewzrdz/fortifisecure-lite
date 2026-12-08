import { Resolver } from "node:dns/promises";
import net from "node:net";
import { isPublicAddress } from "./ip-policy";

export const MAX_RESOLVED_ADDRESSES = 10;

/**
 * Resolves A and AAAA records with a bounded timeout and returns only public
 * addresses. Uses the DNS protocol resolver (not getaddrinfo), so the hosts
 * file is not consulted and slow lookups do not tie up the libuv thread pool.
 */
export async function resolvePublicAddresses(hostname: string, timeoutMs = 3_000): Promise<string[]> {
  if (net.isIP(hostname)) return isPublicAddress(hostname) ? [hostname] : [];
  const resolver = new Resolver({ timeout: timeoutMs, tries: 1 });
  const [v4, v6] = await Promise.allSettled([resolver.resolve4(hostname), resolver.resolve6(hostname)]);
  const addresses = [
    ...(v4.status === "fulfilled" ? v4.value : []),
    ...(v6.status === "fulfilled" ? v6.value : []),
  ];
  return Array.from(new Set(addresses)).filter(isPublicAddress).slice(0, MAX_RESOLVED_ADDRESSES);
}
