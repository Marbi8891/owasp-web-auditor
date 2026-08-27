import dns from "node:dns";
import { isIPv4, isIPv6 } from "node:net";
import { parse as parsePsl } from "psl";
import type { DnsCaaObservation } from "@owasp-web-auditor/contracts";
import { NetworkAcquisitionError } from "../errors.js";

/**
 * Safety bound on the parent-domain climb below. Real-world hostnames never
 * come close to this many labels before reaching a registrable domain (DNS's
 * own 253-char/label-length limits make more than a handful of labels
 * exceedingly rare) - this exists purely so a pathological or malformed
 * hostname can never turn one CAA check into an unbounded number of DNS
 * queries, not because it is expected to ever bind in practice.
 */
const MAX_CLIMB_HOPS = 8;

/**
 * Builds the RFC 8659 SS3 CAA lookup chain for `hostname`: the exact
 * hostname first, then each successive parent label dropped, down to and
 * including the registrable domain (public-suffix-plus-one, e.g.
 * "example.com" or "example.co.uk") as determined by the Public Suffix
 * List (the `psl` package - static data, no network calls of its own).
 * This is the difference between a correct CAA check and a naive one: a
 * huge fraction of real scan targets are subdomains (`www.example.com`)
 * that correctly rely on a CAA record set published at their parent
 * (`example.com`) rather than republishing it themselves - a rule that
 * only queried the exact hostname would flag every one of those as
 * "missing CAA" even though the domain owner did everything right. Never
 * climbs past the registrable domain (querying the public suffix itself,
 * e.g. "com" or "co.uk", would be meaningless - nobody owns that CAA
 * policy on behalf of anyone else's domain).
 *
 * DELIBERATE LIMITATION: when `hostname` is not a recognized, listed
 * public-suffix name (a bare single-label name like "localhost", an
 * unlisted/private TLD, or anything PSL cannot parse), no climbing
 * happens at all - only the exact hostname is checked. This is
 * conservative by design (never climbs into guessed territory it cannot
 * ground in real suffix data) at the cost of a known false-negative for
 * CAA policies published on an unlisted-TLD parent - recorded in
 * docs/BACKLOG.md rather than worked around with a guess.
 */
export function buildCaaLookupChain(hostname: string): string[] {
  const normalized = hostname.toLowerCase().replace(/\.$/, "");
  const parsed = parsePsl(normalized);

  if ("error" in parsed || !parsed.domain || !parsed.listed) {
    return [normalized];
  }

  const registrable = parsed.domain;
  const chain: string[] = [];
  let current = normalized;
  for (;;) {
    chain.push(current);
    if (current === registrable || chain.length >= MAX_CLIMB_HOPS) break;
    const dotIndex = current.indexOf(".");
    if (dotIndex === -1) break;
    current = current.slice(dotIndex + 1);
  }
  return chain;
}

export type InspectDnsCaaOptions = {
  signal?: AbortSignal;
  /**
   * Injectable resolver, defaulting to `dns.promises.resolveCaa`. Tests
   * ALWAYS override this (spec: automated tests never depend on the
   * internet or a live DNS server) - see test/golden/dns-caa.test.ts and
   * the real-socket fixture coverage that instead stubs Node's `dns`
   * module at a lower level.
   */
  resolveCaa?: (hostname: string) => Promise<dns.CaaRecord[]>;
};

function isDnsNoRecordsError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return code === "ENODATA" || code === "ENOTFOUND" || code === "ENOTIMP";
}

/**
 * Performs the CAA lookup chain and returns the first non-empty RRset
 * found, or an empty one if none of `checkedHostnames` publishes CAA at
 * all. Deliberately independent of `target/resolve.ts`'s SSRF-safe
 * resolver: a CAA lookup never determines an address this scanner
 * connects to, so none of that resolver's IP-blocking policy applies, and
 * this function never calls into it (nor vice versa) - see
 * `ScanObservations.dnsCaa`'s own doc comment in contracts/observation.ts.
 *
 * A genuine DNS failure (timeout, SERVFAIL, refused, network error) at ANY
 * step aborts the whole check and rejects - per this project's own
 * invariant, "no CAA record found because the climb failed partway" must
 * never be reported as the same thing as "no CAA record found because the
 * climb completed and genuinely found none" (see the FAILED/NOT_APPLICABLE
 * distinction in `security-rules/src/dns/caa.ts`). Only the specific
 * "this name has no CAA records" DNS outcomes (`ENODATA`/`ENOTFOUND`/
 * `ENOTIMP`) are treated as "keep climbing", never a generic catch-all.
 */
export async function inspectDnsCaa(hostname: string, timeoutMs: number, options: InspectDnsCaaOptions = {}): Promise<DnsCaaObservation> {
  if (options.signal?.aborted) {
    throw new NetworkAcquisitionError("DNS CAA lookup aborted by caller.", "ABORTED");
  }
  if (isIPv4(hostname) || isIPv6(hostname)) {
    // Never reached in practice - callers check this first (CAA has no meaning for a bare IP target) -
    // but kept as a defensive guard so this function is safe to call directly, e.g. from a future rule.
    return { checkedHostnames: [], records: [] };
  }

  const resolveCaa = options.resolveCaa ?? dns.promises.resolveCaa;
  const chain = buildCaaLookupChain(hostname);
  const checkedHostnames: string[] = [];

  for (const name of chain) {
    if (options.signal?.aborted) {
      throw new NetworkAcquisitionError("DNS CAA lookup aborted by caller.", "ABORTED");
    }
    checkedHostnames.push(name);

    let records: dns.CaaRecord[];
    try {
      records = await raceTimeoutAndAbort(resolveCaa(name), timeoutMs, options.signal, name);
    } catch (err) {
      if (err instanceof NetworkAcquisitionError) throw err;
      if (isDnsNoRecordsError(err)) continue;
      throw new NetworkAcquisitionError(
        `CAA lookup for "${name}" failed: ${err instanceof Error ? err.message : String(err)}`,
        "DNS_RESOLUTION_FAILED"
      );
    }

    if (records.length > 0) {
      return {
        checkedHostnames,
        records: records.map((r) => ({
          critical: Boolean(r.critical),
          ...(r.issue !== undefined ? { issue: r.issue } : {}),
          ...(r.issuewild !== undefined ? { issuewild: r.issuewild } : {}),
          ...(r.iodef !== undefined ? { iodef: r.iodef } : {}),
          ...(r.contactemail !== undefined ? { contactemail: r.contactemail } : {}),
          ...(r.contactphone !== undefined ? { contactphone: r.contactphone } : {})
        }))
      };
    }
  }

  return { checkedHostnames, records: [] };
}

function raceTimeoutAndAbort<T>(promise: Promise<T>, timeoutMs: number, signal: AbortSignal | undefined, name: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new NetworkAcquisitionError(`CAA lookup for "${name}" timed out after ${timeoutMs}ms.`, "DNS_TIMEOUT"));
    }, timeoutMs);

    function onAbort(): void {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new NetworkAcquisitionError("DNS CAA lookup aborted by caller.", "ABORTED"));
    }

    function cleanup(): void {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    }

    signal?.addEventListener("abort", onAbort, { once: true });

    promise.then(
      (value) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(value);
      },
      (err: unknown) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err as Error);
      }
    );
  });
}
