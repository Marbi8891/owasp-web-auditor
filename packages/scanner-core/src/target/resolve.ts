import dns from "node:dns";
import { isIPv4, isIPv6 } from "node:net";
import { classifyIp } from "./ip-classify.js";
import { BlockedTargetError, NetworkAcquisitionError } from "../errors.js";

export type ResolvedAddress = {
  address: string;
  family: 4 | 6;
};

export type SafeResolution = {
  hostname: string;
  /** The single address the connection MUST be pinned to (see http/pinned-lookup.ts). */
  pinned: ResolvedAddress;
  /** Every address considered during resolution, for diagnostics and tests. */
  candidates: ResolvedAddress[];
};

function withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new NetworkAcquisitionError(message, "DNS_TIMEOUT")), ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err: unknown) => {
        clearTimeout(timer);
        reject(err as Error);
      }
    );
  });
}

/**
 * Races `promise` against `signal`, rejecting with a discriminated `ABORTED`
 * `NetworkAcquisitionError` the moment the signal fires (or immediately if it
 * is already aborted). A no-op pass-through when `signal` is undefined.
 */
function raceWithAbort<T>(promise: Promise<T>, signal: AbortSignal | undefined, message: string): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(new NetworkAcquisitionError(message, "ABORTED"));
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => reject(new NetworkAcquisitionError(message, "ABORTED"));
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (err: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(err as Error);
      }
    );
  });
}

/**
 * Resolves `hostname` and validates EVERY returned address against the safe
 * target policy (see target/ip-classify.ts) before returning anything.
 *
 * DNS REBINDING STRATEGY (see docs/SECURITY_MODEL.md for the full writeup):
 * This function performs exactly one resolution. Its result - a single
 * pinned IP address - is what the HTTP layer connects to directly (via a
 * `lookup` override that never calls DNS again for this request, see
 * http/pinned-lookup.ts). There is therefore no time-of-check/time-of-use
 * gap in which a second, attacker-controlled resolution could substitute a
 * private address after validation passed. Every redirect hop calls this
 * function again from scratch, so a redirect target gets the same guarantee
 * (see http/fetch.ts).
 *
 * If ANY resolved candidate is blocked, the ENTIRE resolution is rejected -
 * even if a different candidate would have been safe - because retry /
 * happy-eyeballs behavior elsewhere could otherwise end up using it.
 */
export type ResolveSafelyOptions = {
  /**
   * TEST-ONLY escape hatch: skips the blocked-IP check while still
   * performing real resolution. NEVER wired to the CLI or the public
   * `scan()` API - it exists solely so the test-suite's fixture HTTP
   * servers (which necessarily listen on loopback) can be reached, while
   * production code always enforces the policy. See docs/SECURITY_MODEL.md.
   */
  skipPolicyCheck?: boolean;
  /**
   * External cancellation, e.g. from `scan({ signal })`. Checked before any
   * work begins and races the DNS lookup itself, so an abort during a slow
   * or hanging resolution stops waiting immediately rather than only being
   * noticed after the fact.
   */
  signal?: AbortSignal;
};

export async function resolveSafely(
  hostname: string,
  dnsTimeoutMs: number,
  options?: ResolveSafelyOptions
): Promise<SafeResolution> {
  if (options?.signal?.aborted) {
    throw new NetworkAcquisitionError("DNS resolution aborted by caller.", "ABORTED");
  }
  if (isIPv4(hostname) || isIPv6(hostname)) {
    const classification = classifyIp(hostname);
    if (classification.blocked && !options?.skipPolicyCheck) {
      throw new BlockedTargetError(`Target IP ${hostname} is blocked: ${classification.reason}`);
    }
    return {
      hostname,
      pinned: { address: hostname, family: classification.family },
      candidates: [{ address: hostname, family: classification.family }]
    };
  }

  let records: dns.LookupAddress[];
  try {
    records = await raceWithAbort(
      withTimeout(
        dns.promises.lookup(hostname, { all: true, verbatim: true }),
        dnsTimeoutMs,
        `DNS resolution for "${hostname}" timed out after ${dnsTimeoutMs}ms.`
      ),
      options?.signal,
      "DNS resolution aborted by caller."
    );
  } catch (err) {
    if (err instanceof NetworkAcquisitionError) throw err;
    throw new NetworkAcquisitionError(
      `DNS resolution for "${hostname}" failed: ${err instanceof Error ? err.message : String(err)}`,
      "DNS_RESOLUTION_FAILED"
    );
  }

  if (records.length === 0) {
    throw new NetworkAcquisitionError(`DNS resolution for "${hostname}" returned no addresses.`, "DNS_RESOLUTION_FAILED");
  }

  const candidates: ResolvedAddress[] = records.map((r) => ({
    address: r.address,
    family: r.family as 4 | 6
  }));

  if (!options?.skipPolicyCheck) {
    for (const candidate of candidates) {
      const classification = classifyIp(candidate.address);
      if (classification.blocked) {
        throw new BlockedTargetError(
          `"${hostname}" resolves to ${candidate.address}, which is blocked: ${classification.reason}`
        );
      }
    }
  }

  const chosen = candidates.find((c) => c.family === 4) ?? candidates[0];
  if (!chosen) {
    throw new NetworkAcquisitionError(`DNS resolution for "${hostname}" returned no usable addresses.`, "DNS_RESOLUTION_FAILED");
  }
  return { hostname, pinned: chosen, candidates };
}
