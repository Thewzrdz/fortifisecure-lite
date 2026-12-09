import proxyaddr from "proxy-addr";
import { CLOUDFLARE_RANGES } from "./cloudflare-ips";

/**
 * X-Forwarded-For entries appended by the hosting platform on every request, whichever public
 * domain it came in on. Measured on production in December 2026: the socket peer is always
 * 127.0.0.1 and, reading X-Forwarded-For from the right, the last three entries are
 *   1. a hosting infrastructure address that rotates per request (136.85.253.212, 34.16.170.249, 34.16.241.33 seen),
 *   2. a Google front end (35.191.x.x),
 *   3. a Google load balancer (34.111.179.208 behind Cloudflare, 34.117.33.233 on fortifisecure.replit.app).
 * Next comes the visitor on fortifisecure.replit.app, or a Cloudflare edge address and then the
 * visitor on fortifisecure.com. Anything further left was sent by the client and is never trusted.
 */
export const TRUSTED_FORWARDED_HOPS = 3;

const isCloudflare = proxyaddr.compile([...CLOUDFLARE_RANGES]);

/**
 * Express "trust proxy" function. proxy-addr calls it with index 0 for the socket peer and then
 * 1, 2, 3, ... for X-Forwarded-For entries from right to left; req.ip is the first address it
 * does not trust. The socket peer and the platform's hops are trusted unconditionally, the next
 * entry only when it is a Cloudflare edge, and nothing beyond that, so a client-supplied
 * X-Forwarded-For prefix is never reached on either path.
 */
export function trustMeasuredProxies(address: string, index: number): boolean {
  if (index <= TRUSTED_FORWARDED_HOPS) return true;
  return index === TRUSTED_FORWARDED_HOPS + 1 && isCloudflare(address, index);
}
