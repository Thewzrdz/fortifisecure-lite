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

const MAX_LENGTH = 2048;
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const TLD = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/i;
/**
 * Special-use and internal-only top-level names: RFC 6761 (localhost, invalid,
 * test, example), RFC 6762 (local), RFC 7686 (onion), RFC 9476 (alt), .arpa,
 * ICANN's reserved .internal, and never-delegated names that are common on
 * private networks (home, corp, lan, ...). None of them is a public DNS name.
 */
const INTERNAL_TLDS = new Set([
  "localhost", "local", "internal", "invalid", "test", "example", "onion", "arpa", "alt",
  "home", "corp", "lan", "localdomain", "intranet", "private", "mail",
]);

export const NON_PUBLIC_IP = "Private, loopback, link-local and other reserved addresses are not looked up.";
export const NON_PUBLIC_NAME = "Internal and special-use host names are not looked up. Enter a public domain name.";
const UNSUPPORTED = "Target must be exactly an IPv4, IPv6, domain, HTTP(S) URL, MD5, SHA-1, or SHA-256 value.";

/** Syntax check used by the live code: at least two labels of letters, digits and inner hyphens. */
function isDomain(value: string): boolean {
  if (value.length > 253 || value.includes("..")) return false;
  const labels = value.split(".");
  return labels.length >= 2 && labels.every(label => LABEL.test(label));
}

/** True for a name that can exist in public DNS: alphabetic or IDN top-level label that is not internal or special-use. */
export function isPublicDomainName(value: string): boolean {
  const name = value.toLowerCase().replace(/\.$/, "");
  if (!isDomain(name)) return false;
  const tld = name.slice(name.lastIndexOf(".") + 1);
  return TLD.test(tld) && !INTERNAL_TLDS.has(tld);
}

/**
 * Classifies and normalizes a user-supplied indicator. Pure: no network or DNS access.
 * Normalization is the same as before this check was added (hashes and domains are
 * lowercased, URLs go through the WHATWG URL parser); what is new is that private,
 * loopback, link-local, CGNAT, reserved and metadata addresses and internal-only
 * host names are rejected. Throws an Error with a user-facing message.
 */
export function parseTarget(input: string): ParsedTarget {
  if (typeof input !== "string") throw new Error(UNSUPPORTED);
  const value = input.trim();
  if (!value) throw new Error("Target is empty.");
  if (value.length > MAX_LENGTH) throw new Error("Target is too long.");
  if (/[\u0000-\u001f\u007f]/.test(value)) throw new Error("Target must not contain control characters.");

  if (/^[a-fA-F0-9]{32}$/.test(value)) return { target: value.toLowerCase(), type: "md5" };
  if (/^[a-fA-F0-9]{40}$/.test(value)) return { target: value.toLowerCase(), type: "sha1" };
  if (/^[a-fA-F0-9]{64}$/.test(value)) return { target: value.toLowerCase(), type: "sha256" };

  const ipVersion = net.isIP(value);
  if (ipVersion !== 0) {
    if (!isPublicAddress(value)) throw new Error(NON_PUBLIC_IP);
    return { target: value, type: ipVersion === 4 ? "ipv4" : "ipv6" };
  }

  if (/^https?:\/\//i.test(value)) {
    let parsed: URL;
    try { parsed = new URL(value); } catch { throw new Error("Target must be a valid HTTP or HTTPS URL."); }
    if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname || parsed.username || parsed.password) {
      throw new Error("Target must be a valid HTTP or HTTPS URL without credentials.");
    }
    // The URL parser has already turned numeric shorthands such as 0x7f.1 or 2130706433 into dotted IPv4.
    const host = parsed.hostname.replace(/^\[(.*)\]$/, "$1");
    if (net.isIP(host)) {
      if (!isPublicAddress(host)) throw new Error(NON_PUBLIC_IP);
    } else if (!isPublicDomainName(host)) {
      throw new Error(NON_PUBLIC_NAME);
    }
    return { target: parsed.toString(), type: "url", scanUrl: parsed.toString(), hostname: parsed.hostname };
  }

  if (isDomain(value)) {
    if (!isPublicDomainName(value)) throw new Error(NON_PUBLIC_NAME);
    return { target: value.toLowerCase(), type: "domain", scanUrl: `https://${value}/`, hostname: value };
  }
  throw new Error(UNSUPPORTED);
}
