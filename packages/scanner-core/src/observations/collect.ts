import { isIPv4, isIPv6 } from "node:net";
import type { ScanObservations, ScanTarget } from "@owasp-web-auditor/contracts";
import { toSafeError } from "../errors.js";
import { fetchWithRedirects, type FetchOptions } from "../http/fetch.js";
import type { NetworkLimits } from "../http/limits.js";
import { resolveSafely } from "../target/resolve.js";
import { inspectTlsCertificate } from "../tls/inspect.js";
import { inspectDnsCaa } from "../dns/inspect.js";

/**
 * TLS-specific extras that don't belong on the general-purpose `FetchOptions`
 * shape: an injectable clock for deterministic certificate time-boundary
 * tests (spec #13). `now` is TEST-ONLY - `scan()` never passes it.
 */
export type CollectObservationsOptions = FetchOptions & { now?: () => number };

/**
 * Acquisition orchestration. Every step is independently fault-tolerant:
 * a failure in one (e.g. TLS inspection) never discards observations that
 * DID succeed (e.g. HTTP headers) - see INVARIANT in docs/SECURITY_MODEL.md.
 * Interpretation of these facts happens exclusively in security-rules.
 *
 * `options.allowedTestOrigins` is a TEST-ONLY escape hatch (see http/fetch.ts)
 * - `scan()` never passes it, so it is unreachable from the CLI or the public
 * API. `options.signal` and body-consumption policy ARE real, production
 * behavior: none of the 8 V1 rules need body content, so this is the one
 * place that decides `consumeBody: false` for every request the scanner
 * issues (spec #49) - a compressed response can never behave like a zip
 * bomb here because no bytes past the headers are ever read from the socket.
 */
export async function collectObservations(
  target: ScanTarget,
  limits: NetworkLimits,
  options?: CollectObservationsOptions
): Promise<ScanObservations> {
  const observations: ScanObservations = {};
  const fetchOptions: FetchOptions = { ...options, consumeBody: options?.consumeBody ?? false };

  try {
    observations.http = await fetchWithRedirects(target.origin + "/", limits, fetchOptions);
  } catch (err) {
    observations.httpError = toSafeError(err);
  }

  // WEB-HTTPS-001 needs to know what plain HTTP does at this host, regardless
  // of which scheme the user asked for. Reuse the primary observation when
  // it already IS the http probe; otherwise perform one dedicated request.
  if (target.protocol === "http:") {
    if (observations.http) observations.httpProbe = observations.http;
    if (observations.httpError) observations.httpProbeError = observations.httpError;
  } else {
    try {
      observations.httpProbe = await fetchWithRedirects(
        `http://${bracketIfIpv6(target.hostname)}/`,
        limits,
        fetchOptions
      );
    } catch (err) {
      observations.httpProbeError = toSafeError(err);
    }
  }

  const finalProtocol = observations.http?.finalProtocol;
  if (finalProtocol === "https:") {
    try {
      const finalUrl = new URL(observations.http!.finalUrl);
      const finalHostname = finalUrl.hostname.replace(/^\[/, "").replace(/\]$/, "");
      const finalPort = finalUrl.port ? Number(finalUrl.port) : 443;
      const skipPolicyCheck = options?.allowedTestOrigins?.has(finalUrl.host) ?? false;
      const resolution = await resolveSafely(finalHostname, limits.dnsTimeoutMs, {
        skipPolicyCheck,
        ...(options?.signal ? { signal: options.signal } : {})
      });
      observations.tls = await inspectTlsCertificate(finalHostname, finalPort, resolution.pinned, limits.connectTimeoutMs, {
        ...(options?.signal ? { signal: options.signal } : {}),
        ...(options?.now ? { now: options.now } : {})
      });
    } catch (err) {
      observations.tlsError = toSafeError(err);
    }
  }

  // DNS posture (V1.4): independent of the http/tls acquisition above - a
  // CAA lookup is a property of the domain name itself, not of what it
  // happens to serve over HTTP this scan, so it runs unconditionally
  // (never gated on `finalProtocol`/HTTP success) and never shares code
  // with the SSRF-safe resolver above (see dns/inspect.ts's own doc
  // comment). Skipped entirely - not even attempted - for a bare IP
  // literal target: CAA has no meaning without a domain name to query.
  if (!isIPv4(target.hostname) && !isIPv6(target.hostname)) {
    try {
      observations.dnsCaa = await inspectDnsCaa(target.hostname, limits.dnsTimeoutMs, {
        ...(options?.signal ? { signal: options.signal } : {})
      });
    } catch (err) {
      observations.dnsCaaError = toSafeError(err);
    }
  }

  return observations;
}

function bracketIfIpv6(hostname: string): string {
  return hostname.includes(":") ? `[${hostname}]` : hostname;
}
