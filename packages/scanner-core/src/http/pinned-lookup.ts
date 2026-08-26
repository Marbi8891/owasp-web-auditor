import type { LookupOneOptions, LookupAllOptions, LookupAddress } from "node:dns";
import type { ResolvedAddress } from "../target/resolve.js";

type NodeLookupCallback = (
  err: NodeJS.ErrnoException | null,
  address: string | LookupAddress[],
  family?: number
) => void;

/**
 * Builds a `lookup` implementation for `http.request`/`https.request` that
 * ALWAYS returns the given pre-validated address, ignoring whatever
 * hostname Node asks it to resolve.
 *
 * This is the mechanism that closes the DNS-rebinding TOCTOU window: once
 * `resolveSafely()` has validated a hostname's address, the actual TCP
 * connection is forced to use that exact address - Node's connection
 * machinery never performs an independent second DNS lookup for this
 * request. Safe to use ONLY when called immediately after resolveSafely()
 * for the same hostname within the same request attempt (see http/fetch.ts).
 */
export function pinnedLookup(resolved: ResolvedAddress) {
  return (
    _hostname: string,
    options: LookupOneOptions | LookupAllOptions | number,
    callback: NodeLookupCallback
  ): void => {
    const wantsAll = typeof options === "object" && options !== null && "all" in options && options.all === true;
    if (wantsAll) {
      callback(null, [{ address: resolved.address, family: resolved.family }]);
    } else {
      callback(null, resolved.address, resolved.family);
    }
  };
}
