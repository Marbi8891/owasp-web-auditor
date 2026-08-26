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

/**
 * Connects over TLS (to the already-validated pinned address, never
 * re-resolving) and observes certificate FACTS only. Connects with
 * `rejectUnauthorized: false` so an invalid/expired/self-signed/mismatched
 * certificate can still be *observed* - Node still computes
 * `socket.authorized` / `socket.authorizationError` correctly regardless of
 * that flag, it just won't abort the handshake. Trust-worthiness judgment
 * (is this OK or not) belongs entirely to TLS-CERT-001, not here.
 */
export function inspectTlsCertificate(
  hostname: string,
  port: number,
  pinned: ResolvedAddress,
  timeoutMs: number
): Promise<TlsCertificateObservation> {
  return new Promise<TlsCertificateObservation>((resolve, reject) => {
    let settled = false;
    const socket = tls.connect(
      {
        host: pinned.address,
        port,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: timeoutMs
      },
      () => {
        if (settled) return;
        settled = true;
        try {
          const cert = socket.getPeerCertificate(true);
          if (!cert || Object.keys(cert).length === 0) {
            resolve({ present: false });
            return;
          }

          const hostnameMatchError = tls.checkServerIdentity(hostname, cert);
          const validFrom = cert.valid_from ? new Date(cert.valid_from).toISOString() : undefined;
          const validUntil = cert.valid_to ? new Date(cert.valid_to).toISOString() : undefined;
          const daysUntilExpiration = cert.valid_to
            ? Math.floor((new Date(cert.valid_to).getTime() - Date.now()) / 86_400_000)
            : undefined;
          const issuer = formatCertName(cert.issuer as CertName);
          const subject = formatCertName(cert.subject as CertName);
          const authorizationError = socket.authorized ? undefined : String(socket.authorizationError ?? "unknown");

          resolve({
            present: true,
            ...(validFrom !== undefined ? { validFrom } : {}),
            ...(validUntil !== undefined ? { validUntil } : {}),
            hostnameMatch: hostnameMatchError === undefined,
            ...(issuer !== undefined ? { issuer } : {}),
            ...(subject !== undefined ? { subject } : {}),
            ...(daysUntilExpiration !== undefined ? { daysUntilExpiration } : {}),
            authorized: socket.authorized,
            ...(authorizationError !== undefined ? { authorizationError } : {})
          });
        } catch (err) {
          reject(new NetworkAcquisitionError(`TLS inspection failed: ${err instanceof Error ? err.message : String(err)}`));
        } finally {
          socket.end();
        }
      }
    );

    socket.on("error", (err) => {
      if (settled) return;
      settled = true;
      reject(new NetworkAcquisitionError(`TLS connection failed: ${err.message}`));
    });
    socket.on("timeout", () => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(new NetworkAcquisitionError(`TLS connection timed out after ${timeoutMs}ms.`));
    });
  });
}
