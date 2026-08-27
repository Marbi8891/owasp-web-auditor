import tls from "node:tls";
import type { TlsCertificateObservation } from "@owasp-web-auditor/contracts";
import { NetworkAcquisitionError } from "../errors.js";
import type { ResolvedAddress } from "../target/resolve.js";

type CertName = { CN?: string; O?: string; C?: string };

function formatCertName(name: CertName | undefined): string | undefined {
  if (!name) return undefined;
  const parts: string[] = [];
  if (name.CN) parts.push(`CN=${name.CN}`);
  if (name.O) parts.push(`O=${name.O}`);
  if (name.C) parts.push(`C=${name.C}`);
  return parts.length > 0 ? parts.join(", ") : undefined;
}

export type InspectTlsOptions = {
  /**
   * External cancellation, e.g. from `scan({ signal })`. Checked before
   * connecting and again while the handshake is in flight; an abort mid-
   * handshake destroys the socket rather than leaving it dangling.
   */
  signal?: AbortSignal;
  /**
   * Injectable clock for `daysUntilExpiration`, defaulting to `Date.now`.
   * Exists so certificate time-boundary tests (expires now / in 1s /
   * already expired / valid-from-future) can assert exact, deterministic
   * values instead of racing the real system clock (spec #13).
   */
  now?: () => number;
};

/**
 * Connects over TLS (to the already-validated pinned address, never
 * re-resolving) and observes certificate FACTS only. Connects with
 * `rejectUnauthorized: false` so an invalid/expired/self-signed/mismatched
 * certificate can still be *observed* - Node still computes
 * `socket.authorized` / `socket.authorizationError` correctly regardless of
 * that flag, it just won't abort the handshake. Trust-worthiness judgment
 * (is this OK or not) belongs entirely to TLS-CERT-001, not here.
 *
 * Never throws synchronously and never leaves the socket open: every path
 * (success, handshake failure, connection error, timeout, abort) settles
 * exactly once and tears the socket down. A malformed/unparsable certificate
 * surfaces as a rejected NetworkAcquisitionError (a SCANNER failure), never
 * as a fabricated TlsCertificateObservation (which would look like a TARGET
 * finding) - see docs/SECURITY_MODEL.md.
 */
export function inspectTlsCertificate(
  hostname: string,
  port: number,
  pinned: ResolvedAddress,
  timeoutMs: number,
  options: InspectTlsOptions = {}
): Promise<TlsCertificateObservation> {
  const now = options.now ?? Date.now;

  if (options.signal?.aborted) {
    return Promise.reject(new NetworkAcquisitionError("TLS inspection aborted by caller.", "ABORTED"));
  }

  return new Promise<TlsCertificateObservation>((resolve, reject) => {
    let settled = false;

    function finish(action: () => void): void {
      if (settled) return;
      settled = true;
      options.signal?.removeEventListener("abort", onAbort);
      action();
    }

    function onAbort(): void {
      socket.destroy();
      finish(() => reject(new NetworkAcquisitionError("TLS inspection aborted by caller.", "ABORTED")));
    }

    options.signal?.addEventListener("abort", onAbort, { once: true });

    const socket = tls.connect(
      {
        host: pinned.address,
        port,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: timeoutMs,
        // Purely observational: offering ALPN does not change which
        // certificate is presented or which protocol/cipher gets picked -
        // it only lets `socket.alpnProtocol` report a value when the server
        // participates in ALPN at all (V1.3.1). Never acted upon beyond
        // capturing it as evidence.
        ALPNProtocols: ["h2", "http/1.1"]
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(true);
          if (!cert || Object.keys(cert).length === 0) {
            finish(() => resolve({ present: false }));
            return;
          }

          const hostnameMatchError = tls.checkServerIdentity(hostname, cert);
          const validFrom = cert.valid_from ? new Date(cert.valid_from).toISOString() : undefined;
          const validUntil = cert.valid_to ? new Date(cert.valid_to).toISOString() : undefined;
          const daysUntilExpiration = cert.valid_to
            ? Math.floor((new Date(cert.valid_to).getTime() - now()) / 86_400_000)
            : undefined;
          const issuer = formatCertName(cert.issuer as CertName);
          const subject = formatCertName(cert.subject as CertName);
          const authorizationError = socket.authorized ? undefined : String(socket.authorizationError ?? "unknown");

          const protocol = socket.getProtocol();
          const cipher = socket.getCipher();
          // `alpnProtocol` is `null` pre-handshake, `false` when ALPN was
          // offered but nothing was selected, or the protocol string.
          const alpn = socket.alpnProtocol;

          // Identify the key algorithm only from fields that are exclusive
          // to that algorithm family - never guessed from `bits` alone
          // (see TlsKeyType's own doc comment: anything else stays "unknown").
          let keyType: TlsCertificateObservation["keyType"];
          if (cert.modulus !== undefined) keyType = "RSA";
          else if (cert.asn1Curve !== undefined || cert.nistCurve !== undefined) keyType = "EC";
          else if (cert.bits !== undefined) keyType = "unknown";

          const observation: TlsCertificateObservation = {
            present: true,
            ...(validFrom !== undefined ? { validFrom } : {}),
            ...(validUntil !== undefined ? { validUntil } : {}),
            hostnameMatch: hostnameMatchError === undefined,
            ...(issuer !== undefined ? { issuer } : {}),
            ...(subject !== undefined ? { subject } : {}),
            ...(daysUntilExpiration !== undefined ? { daysUntilExpiration } : {}),
            authorized: socket.authorized,
            ...(authorizationError !== undefined ? { authorizationError } : {}),
            ...(protocol !== null ? { protocol } : {}),
            ...(cipher?.name !== undefined ? { cipherName: cipher.name } : {}),
            ...(cipher?.standardName ? { cipherStandardName: cipher.standardName } : {}),
            ...(typeof alpn === "string" ? { alpnProtocol: alpn } : {}),
            ...(keyType !== undefined ? { keyType } : {}),
            ...(cert.bits !== undefined ? { keyBits: cert.bits } : {})
          };
          finish(() => resolve(observation));
        } catch (err) {
          finish(() =>
            reject(new NetworkAcquisitionError(`TLS inspection failed: ${err instanceof Error ? err.message : String(err)}`, "TLS_HANDSHAKE_FAILED"))
          );
        } finally {
          socket.end();
        }
      }
    );

    socket.on("error", (err) => {
      finish(() => reject(new NetworkAcquisitionError(`TLS connection failed: ${err.message}`, "TLS_HANDSHAKE_FAILED")));
    });
    socket.on("timeout", () => {
      socket.destroy();
      finish(() => reject(new NetworkAcquisitionError(`TLS connection timed out after ${timeoutMs}ms.`, "TLS_TIMEOUT")));
    });
  });
}
