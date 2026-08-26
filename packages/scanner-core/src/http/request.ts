import http from "node:http";
import https from "node:https";
import { LimitExceededError, NetworkAcquisitionError } from "../errors.js";
import type { ResolvedAddress } from "../target/resolve.js";
import type { NetworkLimits } from "./limits.js";
import { USER_AGENT } from "./limits.js";
import { pinnedLookup } from "./pinned-lookup.js";

export type RawHttpResponse = {
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  bodyBytesRead: number;
};

export type PerformRequestOptions = {
  /**
   * Whether to actually read the response body. Defaults to true.
   * `http/fetch.ts` passes `false` for the real acquisition path used by
   * `scan()`: none of the 8 V1 rules look at body content (headers + TLS
   * only), so the real scanner never downloads a body at all - not "cap it
   * small", genuinely zero bytes read past the status line and headers
   * (spec #49). This also means a compressed response can never behave
   * like a zip bomb here: no decompression ever happens, and no bytes
   * beyond the headers are even requested from the socket.
   * Kept togglable (rather than deleted outright) so the byte-cap
   * enforcement machinery stays implemented and independently testable for
   * any future rule that DOES need body content.
   */
  consumeBody?: boolean;
  /** External cancellation, e.g. from `scan({ signal })`. Combined with the internal total-timeout deadline. */
  signal?: AbortSignal;
};

/**
 * Issues exactly one GET request to `url`, over a connection forced to
 * `pinned.address` (see pinned-lookup.ts). Never follows redirects itself -
 * that is orchestrated by http/fetch.ts, one safety-revalidated hop at a
 * time.
 *
 * Enforces all four network limits from the centralized NetworkLimits
 * config: connect timeout, read (idle) timeout, total timeout, and (when
 * `consumeBody` is true) a hard cap on response bytes.
 */
export function performSingleRequest(
  url: URL,
  pinned: ResolvedAddress,
  limits: NetworkLimits,
  options: PerformRequestOptions = {}
): Promise<RawHttpResponse> {
  const consumeBody = options.consumeBody ?? true;
  const isHttps = url.protocol === "https:";
  const transport = isHttps ? https : http;
  const hostnameNoBrackets = url.hostname.replace(/^\[/, "").replace(/\]$/, "");

  if (options.signal?.aborted) {
    // Never open a connection for an already-aborted request.
    return Promise.reject(new NetworkAcquisitionError("Request aborted by caller.", "ABORTED"));
  }

  return new Promise<RawHttpResponse>((resolve, reject) => {
    let settled = false;
    let connectTimer: ReturnType<typeof setTimeout> | undefined;
    const totalTimer = setTimeout(() => {
      // BUG FIX (spec #30): every other error path here destroys `req`
      // before rejecting; this one didn't, leaking the underlying socket
      // (and the server-visible connection) for the lifetime of the process
      // whenever a request ran past its total deadline. Found via a real
      // socket-count assertion in resource-exhaustion.test.ts, not by
      // inspection - see that test for the reproduction.
      req.destroy();
      finish(() => reject(new NetworkAcquisitionError(`Total request timeout of ${limits.totalTimeoutMs}ms exceeded.`, "TOTAL_TIMEOUT")));
    }, limits.totalTimeoutMs);

    function finish(action: () => void): void {
      if (settled) return;
      settled = true;
      clearTimeout(totalTimer);
      if (connectTimer) clearTimeout(connectTimer);
      options.signal?.removeEventListener("abort", onAbort);
      action();
    }

    function onAbort(): void {
      req.destroy();
      finish(() => reject(new NetworkAcquisitionError("Request aborted by caller.", "ABORTED")));
    }

    options.signal?.addEventListener("abort", onAbort, { once: true });

    const req = transport.request(
      {
        protocol: url.protocol,
        hostname: hostnameNoBrackets,
        port: url.port ? Number(url.port) : isHttps ? 443 : 80,
        path: `${url.pathname}${url.search}`,
        method: "GET",
        headers: {
          "User-Agent": USER_AGENT,
          Accept: "*/*",
          Connection: "close",
          Host: url.host
        },
        lookup: pinnedLookup(pinned),
        // Chain trust is inspected separately and explicitly (tls/inspect.ts).
        // Header analysis must not silently depend on chain validity.
        rejectUnauthorized: false,
        timeout: limits.readTimeoutMs
      } as https.RequestOptions,
      (res) => {
        if (!consumeBody) {
          // Headers already fully parsed at this point - nothing else to wait for.
          const result = { statusCode: res.statusCode ?? 0, headers: res.headers, bodyBytesRead: 0 };
          res.destroy();
          finish(() => resolve(result));
          return;
        }

        let bytesRead = 0;
        const cap = limits.maxResponseBytes;

        res.on("data", (chunk: Buffer) => {
          bytesRead += chunk.length;
          if (bytesRead > cap) {
            req.destroy();
            finish(() => reject(new LimitExceededError(`Response body exceeded ${cap} bytes.`)));
          }
        });
        res.on("end", () => {
          finish(() =>
            resolve({
              statusCode: res.statusCode ?? 0,
              headers: res.headers,
              bodyBytesRead: bytesRead
            })
          );
        });
        res.on("error", (err) => {
          finish(() => reject(new NetworkAcquisitionError(`Response stream error: ${err.message}`, "RESPONSE_STREAM_ERROR")));
        });
      }
    );

    req.on("socket", (socket) => {
      connectTimer = setTimeout(() => {
        req.destroy();
        finish(() => reject(new NetworkAcquisitionError(`Connect timeout of ${limits.connectTimeoutMs}ms exceeded.`, "CONNECT_TIMEOUT")));
      }, limits.connectTimeoutMs);
      const connectEvent = isHttps ? "secureConnect" : "connect";
      socket.once(connectEvent, () => {
        if (connectTimer) clearTimeout(connectTimer);
      });
    });

    req.on("timeout", () => {
      req.destroy();
      finish(() => reject(new NetworkAcquisitionError(`Idle timeout of ${limits.readTimeoutMs}ms exceeded.`, "READ_TIMEOUT")));
    });

    req.on("error", (err) => {
      finish(() => reject(new NetworkAcquisitionError(`Request failed: ${err.message}`)));
    });

    req.end();
  });
}
