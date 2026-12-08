import net from "node:net";

/**
 * Address ranges that are never looked up or reported: private, loopback,
 * link-local, carrier-grade NAT, documentation, benchmarking, multicast and
 * other special-purpose blocks (IANA special-purpose registries).
 */
// Separate lists per family: a single BlockList also matches IPv4 addresses
// against IPv6 rules in their IPv4-mapped form, which would block every IPv4.
const blockedV4 = new net.BlockList();
const blockedV6 = new net.BlockList();
for (const [network, prefix] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
  ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) blockedV4.addSubnet(network, prefix, "ipv4");
for (const [network, prefix] of [
  ["::", 96], ["::ffff:0:0", 96], ["64:ff9b:1::", 48], ["100::", 64], ["2001::", 23], ["2001:db8::", 32],
  ["2002::", 16], ["3fff::", 20], ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8],
] as const) blockedV6.addSubnet(network, prefix, "ipv6");

/** True only for a syntactically valid, globally routable unicast address. */
export function isPublicAddress(address: string): boolean {
  const version = net.isIP(address);
  if (version === 0 || address.includes("%")) return false;
  return version === 4 ? !blockedV4.check(address, "ipv4") : !blockedV6.check(address, "ipv6");
}
