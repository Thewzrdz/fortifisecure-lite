import { describe, expect, it } from "vitest";
import { isPublicDomainName, parseTarget } from "../server/indicator";
import { isPublicAddress } from "../server/ip-policy";

const ok = (input: string) => {
  const result = parseTarget(input);
  if (!result.ok) throw new Error(`expected ${input} to parse, got: ${result.error}`);
  return result.value;
};

describe("parseTarget: valid indicators", () => {
  it.each([
    ["8.8.8.8", "ipv4", "8.8.8.8"],
    ["  1.1.1.1  ", "ipv4", "1.1.1.1"],
    ["2606:4700:4700::1111", "ipv6", "2606:4700:4700::1111"],
    ["2A00:1450:4001::1", "ipv6", "2a00:1450:4001::1"],
    ["example.com", "domain", "example.com"],
    ["Sub.Example.COM.", "domain", "sub.example.com"],
    ["xn--bcher-kva.de", "domain", "xn--bcher-kva.de"],
    ["https://example.com/path?q=1#frag", "url", "https://example.com/path?q=1#frag"],
    ["HTTP://EXAMPLE.com", "url", "http://example.com/"],
    ["http://8.8.8.8:8080/x", "url", "http://8.8.8.8:8080/x"],
    ["https://[2606:4700:4700::1111]/", "url", "https://[2606:4700:4700::1111]/"],
    ["D41D8CD98F00B204E9800998ECF8427E", "md5", "d41d8cd98f00b204e9800998ecf8427e"],
    ["da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709"],
    ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  ])("%s is %s", (input, type, target) => {
    const value = ok(input);
    expect(value.type).toBe(type);
    expect(value.target).toBe(target);
  });

  it("gives domains a scan URL and a host to resolve", () => {
    expect(ok("example.org")).toEqual({ target: "example.org", type: "domain", scanUrl: "https://example.org/", hostname: "example.org" });
  });

  it("gives URLs a host to resolve and no host for IP or hash targets", () => {
    expect(ok("https://example.net/a").hostname).toBe("example.net");
    expect(ok("https://[2606:4700:4700::1111]/").hostname).toBe("2606:4700:4700::1111");
    expect(ok("8.8.8.8").hostname).toBeUndefined();
    expect(ok("d41d8cd98f00b204e9800998ecf8427e").scanUrl).toBeUndefined();
  });

  it("classifies hashes by length only", () => {
    expect(ok("a".repeat(32)).type).toBe("md5");
    expect(ok("a".repeat(40)).type).toBe("sha1");
    expect(ok("a".repeat(64)).type).toBe("sha256");
    expect(parseTarget("a".repeat(33)).ok).toBe(false);
    expect(parseTarget("g".repeat(32)).ok).toBe(false);
  });
});

describe("parseTarget: hostile and invalid input", () => {
  it.each([
    ["", "empty"],
    ["   ", "whitespace only"],
    ["10.0.0.1", "RFC 1918"],
    ["192.168.1.1", "RFC 1918"],
    ["172.16.0.1", "RFC 1918"],
    ["127.0.0.1", "loopback"],
    ["0.0.0.0", "unspecified"],
    ["169.254.169.254", "cloud metadata link-local"],
    ["100.64.0.1", "CGNAT"],
    ["192.0.2.10", "documentation"],
    ["224.0.0.1", "multicast"],
    ["255.255.255.255", "broadcast"],
    ["::1", "IPv6 loopback"],
    ["::", "IPv6 unspecified"],
    ["::ffff:127.0.0.1", "IPv4-mapped loopback"],
    ["::ffff:8.8.8.8", "IPv4-mapped (ambiguous)"],
    ["fd00::1", "unique local"],
    ["fe80::1", "link-local"],
    ["fe80::1%eth0", "zone id"],
    ["2001:db8::1", "IPv6 documentation"],
    ["http://127.0.0.1/", "loopback URL"],
    ["http://[::1]:80/", "IPv6 loopback URL"],
    ["http://169.254.169.254/latest/meta-data/", "metadata URL"],
    ["http://0x7f.1/", "hex IPv4 shorthand"],
    ["http://2130706433/", "decimal IPv4"],
    ["http://0177.0.0.1/", "octal IPv4"],
    ["http://localhost:3000/", "localhost URL"],
    ["localhost", "bare localhost"],
    ["metadata.google.internal", "internal TLD"],
    ["printer.local", "mDNS name"],
    ["foo.test", "test TLD"],
    ["1.2.3", "short IPv4"],
    ["010.1.1.1", "leading zero IPv4"],
    ["0x7f.1", "numeric-only name"],
    ["https://user:pass@example.com/", "credentials in URL"],
    ["https://:pass@example.com/", "password only"],
    ["javascript:alert(1)", "javascript scheme"],
    ["file:///etc/passwd", "file scheme"],
    ["ftp://example.com/", "ftp scheme"],
    ["gopher://example.com/", "gopher scheme"],
    ["data:text/html,<script>alert(1)</script>", "data URL"],
    ["//example.com/", "scheme-relative"],
    ["a b.com", "space"],
    ["example.com\r\nX-Injected: 1", "CRLF"],
    ["exa\u0000mple.com", "NUL"],
    ["http://example.com\tx", "tab"],
    ["-example.com", "leading hyphen label"],
    ["example-.com", "trailing hyphen label"],
    ["ex..ample.com", "empty label"],
    [`${"a".repeat(64)}.com`, "label over 63"],
    ["example.c0m", "numeric TLD"],
    ["<script>alert(1)</script>", "markup"],
    ["' OR 1=1 --", "SQL"],
    ["foo", "single label"],
    [`https://example.com/${"a".repeat(2100)}`, "over length"],
  ])("%j is rejected (%s)", input => {
    const result = parseTarget(input);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.length).toBeGreaterThan(0);
  });

  it("does not echo the input back in the error", () => {
    const result = parseTarget("<img src=x onerror=alert(1)>");
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error).not.toContain("<img");
  });

  it("rejects non-string input defensively", () => {
    expect(parseTarget(42 as unknown as string).ok).toBe(false);
  });
});

describe("isPublicAddress", () => {
  it.each(["8.8.8.8", "1.1.1.1", "172.32.0.1", "2606:4700:4700::1111", "2a00:1450:4001::1"])("%s is public", ip => {
    expect(isPublicAddress(ip)).toBe(true);
  });
  it.each(["10.1.1.1", "172.31.255.255", "192.168.0.1", "100.127.255.255", "198.18.0.1", "203.0.113.5", "240.0.0.1", "fc00::1", "ff02::1", "64:ff9b:1::1", "not-an-ip"])("%s is not public", ip => {
    expect(isPublicAddress(ip)).toBe(false);
  });
});

describe("isPublicDomainName", () => {
  it("accepts ordinary and IDN names", () => {
    expect(isPublicDomainName("a.co")).toBe(true);
    expect(isPublicDomainName("xn--80ak6aa92e.com")).toBe(true);
  });
  it("rejects names over 253 characters", () => {
    expect(isPublicDomainName(`${"a.".repeat(127)}com`)).toBe(false);
  });
});
