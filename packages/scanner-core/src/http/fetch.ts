import type { HttpObservation, RedirectObservation } from "@owasp-web-auditor/contracts";
import { BlockedTargetError, LimitExceededError, NetworkAcquisitionError } from "../errors.js";
import { resolveSafely } from "../target/resolve.js";
import { parseCookieObservations } from "./cookies.js";
import type { NetworkLimits } from "./limits.js";
import { redactHeaders } from "./redact.js";
import { performSingleRequest } from "./request.js";

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

export type FetchOptions = {
  /**
   * TEST-ONLY: set of exact `host:port` origins (e.g. "127.0.0.1:8443")
   * allowed to bypass the safe-target policy for that hop specifically.
   * Used exclusively by the test-suite's local fixture servers, which have
   * to listen on loopback. A hop whose `host` is NOT in this set is always
   * validated normally - this is what lets a redirect-to-private-IP test
   * assert the redirect target still gets blocked even though the fixture
   * server issuing the redirect is itself reachable. NEVER exposed via
   * `scan()` or the CLI. See docs/SECURITY_MODEL.md.
   */
  allowedTestOrigins?: Set<string>;
  /**
   * Whether to read response bodies. Defaults to true HERE (this is a
   * general-purpose safe fetcher). `observations/collect.ts` - the actual
   * acquisition path `scan()` uses - explicitly passes `false`, because
   * none of the 8 V1 rules need body content (spec #49).
   */
  consumeBody?: boolean;
  /** External cancellation - see `scan({ signal })`. */
  signal?: AbortSignal;
};

/** @deprecated kept as an alias for the pre-cancellation name; use FetchOptions. */
export type FetchTestOptions = FetchOptions;

/**
 * Fetches `startUrl`, following redirects up to `limits.maxRedirects`.
 *
 * REDIRECT SAFETY (spec #10): every hop - including the very first request -
 * goes through the full pipeline again: URL parsing (`new URL(location)`),
 * DNS resolution, IP validation, and only then a pinned connection. A
 * public site redirecting to `http://127.0.0.1` is blocked at the second
 * hop's resolution step, before any request is sent to it.
 */
export async function fetchWithRedirects(
  startUrl: string,
  limits: NetworkLimits,
  options?: FetchOptions
): Promise<HttpObservation> {
  let currentUrl = new URL(startUrl);
  const requestedUrl = currentUrl.toString();
  const redirects: RedirectObservation[] = [];

  for (let hop = 0; ; hop++) {
    if (options?.signal?.aborted) {
      throw new NetworkAcquisitionError("Scan aborted by caller.", "ABORTED");
    }
    const skipPolicyCheck = options?.allowedTestOrigins?.has(currentUrl.host) ?? false;
    const resolution = await resolveSafely(currentUrl.hostname, limits.dnsTimeoutMs, {
      skipPolicyCheck,
      ...(options?.signal ? { signal: options.signal } : {})
    });
    const response = await performSingleRequest(currentUrl, resolution.pinned, limits, {
      consumeBody: options?.consumeBody ?? true,
      ...(options?.signal ? { signal: options.signal } : {})
    });

    const isRedirect = REDIRECT_STATUS_CODES.has(response.statusCode);
    const location = response.headers.location;

    if (!isRedirect || !location) {
      return {
        requestedUrl,
        finalUrl: currentUrl.toString(),
        statusCode: response.statusCode,
        // Cookie structure is captured BEFORE redaction strips set-cookie
        // out of `headers` below - see cookies.ts's own doc comment for why
        // this ordering matters and what is/isn't kept.
        cookies: parseCookieObservations(response.headers),
        headers: redactHeaders(response.headers),
        redirects,
        finalProtocol: currentUrl.protocol as "http:" | "https:"
      };
    }

    if (hop >= limits.maxRedirects) {
      throw new LimitExceededError(`Exceeded maximum of ${limits.maxRedirects} redirects.`);
    }

    let nextUrl: URL;
    try {
      nextUrl = new URL(location, currentUrl);
    } catch {
      throw new BlockedTargetError(`Redirect to unparsable location "${location}" was rejected.`);
    }

    if (nextUrl.protocol !== "http:" && nextUrl.protocol !== "https:") {
      throw new BlockedTargetError(`Redirect to unsupported protocol "${nextUrl.protocol}" was rejected.`);
    }

    redirects.push({
      fromUrl: currentUrl.toString(),
      toUrl: nextUrl.toString(),
      statusCode: response.statusCode
    });

    currentUrl = nextUrl;
    // Loop continues: the top of the next iteration re-resolves and
    // re-validates `currentUrl.hostname` before connecting anywhere.
  }
}
