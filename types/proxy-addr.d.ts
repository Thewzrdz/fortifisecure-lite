// Minimal types for proxy-addr (installed with Express, declared in package.json).
// Kept outside server/ so the esbuild entry glob does not emit an empty file for it.
declare module "proxy-addr" {
  import type { IncomingMessage } from "node:http";

  /** index 0 is the socket peer, then X-Forwarded-For entries from right to left. */
  type TrustFunction = (address: string, index: number) => boolean;

  function proxyaddr(req: IncomingMessage, trust: TrustFunction | string | string[]): string;

  namespace proxyaddr {
    /** Every address from the socket peer leftwards, stopping after the first untrusted one. */
    function all(req: IncomingMessage, trust?: TrustFunction | string | string[]): string[];
    /** Compiles addresses, CIDR ranges and the names loopback, linklocal, uniquelocal into a matcher. */
    function compile(value: string | string[]): TrustFunction;
  }

  export = proxyaddr;
}
