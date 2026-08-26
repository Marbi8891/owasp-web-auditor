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

/**
 * Issues exactly one GET request to `url`, over a connection forced to
 * `pinned.address` (see pinned-lookup.ts). Never follows redirects itself -
 * that is orchestrated by http/fetch.ts, one safety-revalidated hop at a
 * time.
 *
 * Enforces all four network limits from the centralized NetworkLimits
 * config: connect timeout, read (idle) timeout, total timeout, and a hard
 * cap on response bytes.
 */
export function performSingleRequest(
  url: URL,
  pinned: ResolvedAddress,
  limits: NetworkLimits
): Promise<RawHttpResponse> {
  const isHttps = url.protocol === "https:";
  const transport = isHttps ? https : http;
  const hostnameNoBrackets = url.hostname.replace(/^\[/, "").replace(/\]$/, "");

  return new Promise<RawHttpResponse>((resolve, reject) => {
    let settled = false;
    let connectTimer: ReturnType<typeof setTimeout> | undefined;
    const totalTimer = setTimeout(() => {
      finish(() => reject(new NetworkAcquisitionError(`Total request timeout of ${limits.totalTimeoutMs}ms exceeded.`)));
    }, limits.totalTimeoutMs);

    function finish(action: () => void): void {
      if (settled) return;
      settled = true;
      clearTimeout(totalTimer);
      if (connectTimer) clearTimeout(connectTimer);
      action();
    }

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
          finish(() => reject(new NetworkAcquisitionError(`Response stream error: ${err.message}`)));
        });
      }
    );

    req.on("socket", (socket) => {
      connectTimer = setTimeout(() => {
        req.destroy();
        finish(() => reject(new NetworkAcquisitionError(`Connect timeout of ${limits.connectTimeoutMs}ms exceeded.`)));
      }, limits.connectTimeoutMs);
      const connectEvent = isHttps ? "secureConnect" : "connect";
      socket.once(connectEvent, () => {
        if (connectTimer) clearTimeout(connectTimer);
      });
    });

    req.on("timeout", () => {
      req.destroy();
      finish(() => reject(new NetworkAcquisitionError(`Idle timeout of ${limits.readTimeoutMs}ms exceeded.`)));
    });

    req.on("error", (err) => {
      finish(() => reject(new NetworkAcquisitionError(`Request failed: ${err.message}`)));
    });

    req.end();
  });
}
