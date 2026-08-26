import type { ScanTarget } from "@owasp-web-auditor/contracts";
import { InvalidTargetError } from "../errors.js";

const ALLOWED_PROTOCOLS = new Set(["http:", "https:"]);

function defaultPortFor(protocol: "http:" | "https:"): number {
  return protocol === "https:" ? 443 : 80;
}

/** Strips the surrounding `[...]` brackets WHATWG URL uses for IPv6 literals in `.hostname`. */
function stripIpv6Brackets(hostname: string): string {
  if (hostname.startsWith("[") && hostname.endsWith("]")) {
    return hostname.slice(1, -1);
  }
  return hostname;
}

function isIpv6(hostname: string): boolean {
  return hostname.includes(":");
}

/**
 * Parses and normalizes a user-supplied target string into a ScanTarget.
 *
 * Normalization rules (spec #6):
 *  - Missing scheme defaults to `https:` (matches modern browser upgrade
 *    behavior; "example.com" and "https://example.com" are the same target).
 *  - Only http/https are accepted.
 *  - Hostname is lowercased (WHATWG URL already does this) and IPv6 literals
 *    are stored WITHOUT brackets.
 *  - Default ports (80 for http, 443 for https) are omitted from `origin`,
 *    so "https://example.com" and "https://example.com:443" produce an
 *    identical origin.
 *  - Trailing slash / path / query / fragment on the input are ignored for
 *    the purposes of the target identity (the scanner always requests root).
 *
 * This function performs NO network I/O and NO safety validation - it only
 * establishes what the caller *asked for*. Safety validation happens in
 * target/policy.ts and target/resolve.ts, which must run before any connection.
 */
export function normalizeTarget(input: string): ScanTarget {
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    throw new InvalidTargetError("Target must not be empty.");
  }

  const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;

  let url: URL;
  try {
    url = new URL(candidate);
  } catch {
    throw new InvalidTargetError(`"${input}" is not a valid URL.`);
  }

  if (!ALLOWED_PROTOCOLS.has(url.protocol)) {
    throw new InvalidTargetError(
      `Unsupported protocol "${url.protocol}". Only http: and https: are supported.`
    );
  }
  const protocol = url.protocol as "http:" | "https:";

  let hostname = stripIpv6Brackets(url.hostname).toLowerCase();
  // A single trailing dot denotes the DNS root and is semantically identical
  // to the same name without it ("example.com." resolves exactly like
  // "example.com") - strip it so both forms normalize to the same origin
  // and the same finding fingerprint. Never strip for an IPv6 literal
  // (brackets already removed above) or the lone "." itself.
  if (hostname.length > 1 && hostname.endsWith(".") && !isIpv6(hostname.slice(0, -1))) {
    hostname = hostname.slice(0, -1);
  }
  if (hostname.length === 0) {
    throw new InvalidTargetError(`"${input}" does not contain a hostname.`);
  }

  const port = url.port ? Number(url.port) : defaultPortFor(protocol);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new InvalidTargetError(`"${input}" has an invalid port.`);
  }

  const hostForOrigin = isIpv6(hostname) ? `[${hostname}]` : hostname;
  const portSuffix = port === defaultPortFor(protocol) ? "" : `:${port}`;
  const origin = `${protocol}//${hostForOrigin}${portSuffix}`;

  return {
    input,
    origin,
    protocol,
    hostname,
    port
  };
}
