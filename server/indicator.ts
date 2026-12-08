import net from "node:net";
import type { TargetType } from "@shared/types";
import { isPublicAddress } from "./ip-policy";

export interface ParsedTarget {
  /** Normalized value that is stored and sent to providers. */
  target: string;
  type: TargetType;
  /** URL submitted for URL analysis (URL and domain targets only). */
  scanUrl?: string;
  /** Host to resolve for IP reputation (URL and domain targets only). */
  hostname?: string;
}

export type ParseResult = { ok: true; value: ParsedTarget } | { ok: false; error: string };

const MAX_LENGTH = 2048;
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;
/** Special-use and internal-only names (RFC 6761, RFC 6762, RFC 9476, ICANN .internal). */
const SPECIAL_USE_TLDS = new Set(["localhost", "local", "internal", "invalid", "test", "example", "onion", "arpa", "alt"]);

const NON_PUBLIC_IP = "Private, loopback, link-local and other reserved addresses are not looked up.";
const UNSUPPORTED = "Target must be exactly an IPv4, IPv6, domain, HTTP(S) URL, MD5, SHA-1, or SHA-256 value.";

function fail(error: string): ParseResult {
  return { ok: false, error };
}

/** True for a public DNS name: at least two labels, an alphabetic or IDN top-level label, not special-use. */
export function isPublicDomainName(value: string): boolean {
  const name = value.toLowerCase();
  if (name.length === 0 || name.length > 253) return false;
  const labels = name.split(".");
  if (labels.length < 2 || !labels.every(label => LABEL.test(label))) return false;
  const tld = labels[labels.length - 1];
  return TLD.test(tld) && !SPECIAL_USE_TLDS.has(tld);
}

/**
 * Classifies and normalizes a user-supplied indicator. Pure: no network or DNS access.
 * Hashes are lowercased, domains are lowercased without a trailing dot, URLs are
 * normalized by the WHATWG URL parser. Non-public IPs and internal names are rejected.
 */
export function parseTarget(input: string): ParseResult {
  if (typeof input !== "string") return fail(UNSUPPORTED);
  const value = input.trim();
  if (!value) return fail("Target is empty.");
  if (value.length > MAX_LENGTH) return fail("Target is too long.");
  if (/[\u0000-\u001f\u007f\s]/.test(value)) return fail("Target must not contain spaces or control characters.");

  if (/^[a-f0-9]{32}$/i.test(value)) return { ok: true, value: { target: value.toLowerCase(), type: "md5" } };
  if (/^[a-f0-9]{40}$/i.test(value)) return { ok: true, value: { target: value.toLowerCase(), type: "sha1" } };
  if (/^[a-f0-9]{64}$/i.test(value)) return { ok: true, value: { target: value.toLowerCase(), type: "sha256" } };

  const ipVersion = net.isIP(value);
  if (ipVersion !== 0) {
    if (!isPublicAddress(value)) return fail(NON_PUBLIC_IP);
    return { ok: true, value: { target: value.toLowerCase(), type: ipVersion === 4 ? "ipv4" : "ipv6" } };
  }

  if (/^https?:\/\//i.test(value)) {
    let parsed: URL;
    try { parsed = new URL(value); } catch { return fail("Target must be a valid HTTP or HTTPS URL."); }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return fail("Only HTTP and HTTPS URLs are supported.");
    if (parsed.username || parsed.password) return fail("URLs with embedded credentials are not accepted.");
    const host = parsed.hostname.replace(/^\[(.*)\]$/, "$1");
    if (net.isIP(host)) {
      if (!isPublicAddress(host)) return fail(NON_PUBLIC_IP);
    } else if (!isPublicDomainName(host.replace(/\.$/, ""))) {
      return fail("URL host must be a public domain name or a public IP address.");
    }
    return { ok: true, value: { target: parsed.href, type: "url", scanUrl: parsed.href, hostname: host.replace(/\.$/, "") } };
  }

  const domain = value.toLowerCase().replace(/\.$/, "");
  if (isPublicDomainName(domain)) {
    return { ok: true, value: { target: domain, type: "domain", scanUrl: `https://${domain}/`, hostname: domain } };
  }
  if (/^[a-z0-9.-]+$/i.test(domain) && domain.includes(".")) {
    return fail("Domain must be a public DNS name. Internal, special-use and numeric-only names are not looked up.");
  }
  return fail(UNSUPPORTED);
}
