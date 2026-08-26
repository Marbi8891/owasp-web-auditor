import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import path from "node:path";

export type RequestHandler = (req: IncomingMessage, res: ServerResponse) => void;

export type FixtureServer = {
  port: number;
  origin: string;
  hostPort: string; // "127.0.0.1:PORT" - for allowedTestOrigins
  close: () => Promise<void>;
};

/** Starts a plain-HTTP fixture server on loopback with a random free port. */
export function startHttpServer(handler: RequestHandler): Promise<FixtureServer> {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (address === null || typeof address === "string") throw new Error("Unexpected server address");
      const port = address.port;
      resolve({
        port,
        origin: `http://127.0.0.1:${port}`,
        hostPort: `127.0.0.1:${port}`,
        close: () => new Promise((res) => server.close(() => res()))
      });
    });
  });
}

let cachedCert: { key: Buffer; cert: Buffer } | undefined;

function getSelfSignedCert(): { key: Buffer; cert: Buffer } {
  if (cachedCert) return cachedCert;
  const dir = mkdtempSync(path.join(tmpdir(), "owasp-web-auditor-cert-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  execFileSync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-keyout",
    keyPath,
    "-out",
    certPath,
    "-days",
    "1",
    "-nodes",
    "-subj",
    "/CN=127.0.0.1"
  ]);
  cachedCert = { key: readFileSync(keyPath), cert: readFileSync(certPath) };
  return cachedCert;
}

/** Starts an HTTPS fixture server on loopback with a fresh self-signed cert. */
export function startHttpsServer(handler: RequestHandler): Promise<FixtureServer> {
  return new Promise((resolve) => {
    const { key, cert } = getSelfSignedCert();
    const server = https.createServer({ key, cert }, handler);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (address === null || typeof address === "string") throw new Error("Unexpected server address");
      const port = address.port;
      resolve({
        port,
        origin: `https://127.0.0.1:${port}`,
        hostPort: `127.0.0.1:${port}`,
        close: () => new Promise((res) => server.close(() => res()))
      });
    });
  });
}
