import { isIPv4, isIPv6 } from "node:net";

export type IpClassification = {
  address: string;
  family: 4 | 6;
  /** True when this address must never be connected to. */
  blocked: boolean;
  /** Human-readable reason, present when blocked=true. */
  reason?: string;
};

type Ipv4Range = { base: number; bits: number; reason: string };

/**
 * Matches ONLY a canonical decimal IPv4 octet: "0", or "1".."255" with no
 * leading zero. This is deliberately strict (defense-in-depth): in the real
 * pipeline, every string reaching classifyIpv4 has already been through
 * WHATWG `URL` (which fully normalizes octal/hex/decimal-integer/shorthand
 * IPv4 obfuscation - see docs/HARDENING_REVIEW.md) or `dns.lookup` (which
 * always returns canonical dotted-decimal). Rejecting anything else here
 * means that IF a future code path ever fed classifyIpv4 an unsanitized
 * string directly, an obfuscated octet (e.g. "010" meaning octal 8, or a
 * value JS's own `Number()` would otherwise coerce) fails closed instead of
 * being silently misclassified.
 */
const CANONICAL_OCTET = /^(0|[1-9]\d{0,2})$/;

function ipv4ToInt(addr: string): number {
  const parts = addr.split(".");
  if (parts.length !== 4 || parts.some((p) => !CANONICAL_OCTET.test(p))) {
    throw new Error(`Invalid (non-canonical) IPv4 address: ${addr}`);
  }
  const octets = parts.map((s) => Number(s));
  if (octets.some((o) => o > 255)) {
    throw new Error(`Invalid IPv4 address: ${addr}`);
  }
  const [a, b, c, d] = octets as [number, number, number, number];
  return ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
}

function cidr4(cidr: string, reason: string): Ipv4Range {
  const [base, bitsStr] = cidr.split("/");
  return { base: ipv4ToInt(base as string), bits: Number(bitsStr), reason };
}

function matchesIpv4Range(ipInt: number, range: Ipv4Range): boolean {
  if (range.bits === 0) return true;
  const mask = range.bits === 32 ? 0xffffffff : (0xffffffff << (32 - range.bits)) >>> 0;
  return (ipInt & mask) === (range.base & mask);
}

/**
 * IPv4 destinations that must never be reached by the scanner.
 * Sources: IANA IPv4 Special-Purpose Address Registry + common cloud
 * metadata endpoints (169.254.169.254 falls under link-local below).
 */
const IPV4_BLOCKED_RANGES: Ipv4Range[] = [
  cidr4("0.0.0.0/8", "\"this network\" (RFC 791)"),
  cidr4("10.0.0.0/8", "private-use (RFC 1918)"),
  cidr4("100.64.0.0/10", "shared address space / CGNAT (RFC 6598)"),
  cidr4("127.0.0.0/8", "loopback (RFC 1122)"),
  cidr4("169.254.0.0/16", "link-local, includes cloud metadata services (RFC 3927)"),
  cidr4("172.16.0.0/12", "private-use (RFC 1918)"),
  cidr4("192.0.0.0/24", "IETF protocol assignments (RFC 6890)"),
  cidr4("192.0.2.0/24", "documentation TEST-NET-1 (RFC 5737)"),
  cidr4("192.88.99.0/24", "6to4 relay anycast (RFC 3068)"),
  cidr4("192.168.0.0/16", "private-use (RFC 1918)"),
  cidr4("198.18.0.0/15", "benchmarking (RFC 2544)"),
  cidr4("198.51.100.0/24", "documentation TEST-NET-2 (RFC 5737)"),
  cidr4("203.0.113.0/24", "documentation TEST-NET-3 (RFC 5737)"),
  cidr4("224.0.0.0/4", "multicast (RFC 5771)"),
  cidr4("240.0.0.0/4", "reserved for future use (RFC 1112)"),
  cidr4("255.255.255.255/32", "limited broadcast (RFC 8190)")
];

export function classifyIpv4(address: string): IpClassification {
  const ipInt = ipv4ToInt(address);
  for (const range of IPV4_BLOCKED_RANGES) {
    if (matchesIpv4Range(ipInt, range)) {
      return { address, family: 4, blocked: true, reason: range.reason };
    }
  }
  return { address, family: 4, blocked: false };
}

/** Expands a valid IPv6 literal (optionally with a zone id) into 8 hextet numbers (0..0xffff). */
function expandIpv6(address: string): number[] {
  let addr = address;
  const zoneIdx = addr.indexOf("%");
  if (zoneIdx !== -1) addr = addr.slice(0, zoneIdx);

  // Embedded IPv4 tail, e.g. "::ffff:192.168.1.1"
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const octets = tail.split(".").map(Number);
    if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
      throw new Error(`Invalid embedded IPv4 in: ${address}`);
    }
    const [a, b, c, d] = octets as [number, number, number, number];
    const hi = (a << 8) | b;
    const lo = (c << 8) | d;
    addr = `${addr.slice(0, lastColon + 1)}${hi.toString(16)}:${lo.toString(16)}`;
  }

  const doubleColonCount = (addr.match(/::/g) ?? []).length;
  if (doubleColonCount > 1) throw new Error(`Invalid IPv6 address: ${address}`);

  let groups: number[];
  if (doubleColonCount === 1) {
    const [headStr, tailStr] = addr.split("::");
    const head = headStr ? headStr.split(":").filter((g) => g.length > 0) : [];
    const rest = tailStr ? tailStr.split(":").filter((g) => g.length > 0) : [];
    const missing = 8 - (head.length + rest.length);
    if (missing < 0) throw new Error(`Invalid IPv6 address: ${address}`);
    groups = [...head, ...Array(missing).fill("0"), ...rest].map((h) => parseInt(h, 16));
  } else {
    const parts = addr.split(":");
    if (parts.length !== 8) throw new Error(`Invalid IPv6 address: ${address}`);
    groups = parts.map((h) => parseInt(h, 16));
  }

  if (groups.length !== 8 || groups.some((g) => Number.isNaN(g) || g < 0 || g > 0xffff)) {
    throw new Error(`Invalid IPv6 address: ${address}`);
  }
  return groups;
}

function groupsToIpv4(hi: number, lo: number): string {
  return [hi >> 8, hi & 0xff, lo >> 8, lo & 0xff].join(".");
}

/**
 * IPv6 destinations that must never be reached, plus unwrapping of
 * transition mechanisms (IPv4-mapped, IPv4-compatible, 6to4, NAT64) so the
 * embedded IPv4 address is classified against the same IPv4 policy - a
 * well-known SSRF bypass otherwise (e.g. `::ffff:127.0.0.1`).
 */
export function classifyIpv6(address: string): IpClassification {
  let groups: number[];
  try {
    groups = expandIpv6(address);
  } catch {
    return { address, family: 6, blocked: true, reason: "unparsable IPv6 literal" };
  }
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups as [
    number, number, number, number, number, number, number, number
  ];

  // ::/128 unspecified
  if (groups.every((g) => g === 0)) {
    return { address, family: 6, blocked: true, reason: "unspecified address (::)" };
  }
  // ::1/128 loopback
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 1) {
    return { address, family: 6, blocked: true, reason: "loopback (::1)" };
  }
  // ::ffff:0:0/96 IPv4-mapped
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    const embedded = classifyIpv4(groupsToIpv4(g6, g7));
    return embedded.blocked
      ? { address, family: 6, blocked: true, reason: `IPv4-mapped address embeds blocked IPv4: ${embedded.reason}` }
      : { address, family: 6, blocked: false };
  }
  // 64:ff9b::/96 NAT64 well-known prefix
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    const embedded = classifyIpv4(groupsToIpv4(g6, g7));
    return embedded.blocked
      ? { address, family: 6, blocked: true, reason: `NAT64 address embeds blocked IPv4: ${embedded.reason}` }
      : { address, family: 6, blocked: false };
  }
  // ::0.0.0.0/96 deprecated IPv4-compatible (excluding :: and ::1 already handled)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    const embedded = classifyIpv4(groupsToIpv4(g6, g7));
    return embedded.blocked
      ? { address, family: 6, blocked: true, reason: `IPv4-compatible address embeds blocked IPv4: ${embedded.reason}` }
      : { address, family: 6, blocked: false };
  }
  // 2002::/16 6to4 - embeds IPv4 in the next 32 bits
  if (g0 === 0x2002) {
    const embedded = classifyIpv4(groupsToIpv4(g1, g2));
    return embedded.blocked
      ? { address, family: 6, blocked: true, reason: `6to4 address embeds blocked IPv4: ${embedded.reason}` }
      : { address, family: 6, blocked: false };
  }
  // 100::/64 discard-only (RFC 6666)
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) {
    return { address, family: 6, blocked: true, reason: "discard-only prefix (100::/64)" };
  }
  // fc00::/7 unique local addresses (ULA)
  if ((g0 & 0xfe00) === 0xfc00) {
    return { address, family: 6, blocked: true, reason: "unique local address (fc00::/7)" };
  }
  // fe80::/10 link-local
  if ((g0 & 0xffc0) === 0xfe80) {
    return { address, family: 6, blocked: true, reason: "link-local (fe80::/10)" };
  }
  // 2001:db8::/32 documentation
  if (g0 === 0x2001 && g1 === 0x0db8) {
    return { address, family: 6, blocked: true, reason: "documentation prefix (2001:db8::/32)" };
  }
  // ff00::/8 multicast
  if ((g0 & 0xff00) === 0xff00) {
    return { address, family: 6, blocked: true, reason: "multicast (ff00::/8)" };
  }

  return { address, family: 6, blocked: false };
}

/** Classifies any IPv4 or IPv6 literal. Throws if the string is not a valid IP address. */
export function classifyIp(address: string): IpClassification {
  if (isIPv4(address)) return classifyIpv4(address);
  if (isIPv6(address)) return classifyIpv6(address);
  throw new Error(`Not a valid IP address: ${address}`);
}
