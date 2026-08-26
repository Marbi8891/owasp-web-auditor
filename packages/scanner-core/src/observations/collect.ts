import type { ScanObservations, ScanTarget } from "@owasp-web-auditor/contracts";
import { toSafeError } from "../errors.js";
import { fetchWithRedirects, type FetchTestOptions } from "../http/fetch.js";
import type { NetworkLimits } from "../http/limits.js";
import { resolveSafely } from "../target/resolve.js";
import { inspectTlsCertificate } from "../tls/inspect.js";

/**
 * Acquisition orchestration. Every step is independently fault-tolerant:
 * a failure in one (e.g. TLS inspection) never discards observations that
 * DID succeed (e.g. HTTP headers) - see INVARIANT in docs/SECURITY_MODEL.md.
 * Interpretation of these facts happens exclusively in security-rules.
 *
 * `testOptions` is a TEST-ONLY escape hatch (see http/fetch.ts) - `scan()`
 * never passes it, so it is unreachable from the CLI or the public API.
 */
export async function collectObservations(
  target: ScanTarget,
  limits: NetworkLimits,
  testOptions?: FetchTestOptions
): Promise<ScanObservations> {
  const observations: ScanObservations = {};

  try {
    observations.http = await fetchWithRedirects(target.origin + "/", limits, testOptions);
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
        testOptions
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
      const skipPolicyCheck = testOptions?.allowedTestOrigins?.has(finalUrl.host) ?? false;
      const resolution = await resolveSafely(finalHostname, limits.dnsTimeoutMs, { skipPolicyCheck });
      observations.tls = await inspectTlsCertificate(finalHostname, finalPort, resolution.pinned, limits.connectTimeoutMs);
    } catch (err) {
      observations.tlsError = toSafeError(err);
    }
  }

  return observations;
}

function bracketIfIpv6(hostname: string): string {
  return hostname.includes(":") ? `[${hostname}]` : hostname;
}
