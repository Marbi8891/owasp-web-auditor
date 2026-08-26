import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import net from "node:net";
import { isIP } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import tls from "node:tls";

export type RequestHandler = (req: IncomingMessage, res: ServerResponse) => void;

export type FixtureServer = {
  port: number;
  origin: string;
  hostPort: string; // "127.0.0.1:PORT" - for allowedTestOrigins
  close: () => Promise<void>;
  /** Number of currently-open sockets accepted by this server - for resource-leak assertions (spec #30). */
  activeConnectionCount: () => number;
};

/**
 * Tracks every socket a server accepts and force-destroys any still-open
 * ones when closing. A plain `server.close(cb)` only invokes `cb` once every
 * connection has fully finished on its own - fine for well-behaved HTTP
 * exchanges, but several hardening fixtures (silent peers, reset-on-connect,
 * abort-mid-handshake) deliberately leave connections in a half-torn-down
 * state, and without this a test's `afterEach` would itself hang waiting for
 * a socket that only OUR test code can decide to give up on. Also exposes a
 * live connection count, so tests can assert a client (ours) actually tore
 * its connection down promptly after an error/limit/timeout, rather than
 * only inferring it indirectly from `close()` not hanging.
 */
function trackAndForceClose(server: net.Server): { close: () => Promise<void>; activeConnectionCount: () => number } {
  const sockets = new Set<net.Socket>();
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  return {
    close: () =>
      new Promise((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
    activeConnectionCount: () => sockets.size
  };
}

function listenAndResolve<T>(
  server: net.Server,
  host: string,
  build: (port: number) => T
): Promise<T> {
  return new Promise((resolve, reject) => {
    const onError = (err: Error): void => reject(err);
    server.once("error", onError);
    server.listen(0, host, () => {
      server.removeListener("error", onError);
      const address = server.address();
      if (address === null || typeof address === "string") {
        reject(new Error("Unexpected server address"));
        return;
      }
      resolve(build(address.port));
    });
  });
}

/** Starts a plain-HTTP fixture server on loopback with a random free port. */
export function startHttpServer(handler: RequestHandler): Promise<FixtureServer> {
  const server = http.createServer(handler);
  const tracking = trackAndForceClose(server);
  return listenAndResolve(server, "127.0.0.1", (port) => ({
    port,
    origin: `http://127.0.0.1:${port}`,
    hostPort: `127.0.0.1:${port}`,
    ...tracking
  }));
}

let cachedCert: { key: Buffer; cert: Buffer } | undefined;

/** The shared default self-signed cert (CN=127.0.0.1, SAN IP:127.0.0.1, 1 day validity) used by `startHttpsServer` when no `certBundle` is given. */
export function getSelfSignedCert(): { key: Buffer; cert: Buffer } {
  if (cachedCert) return cachedCert;
  cachedCert = generateCert({ commonName: "127.0.0.1", days: 1 });
  return cachedCert;
}

export type CertBundle = { key: Buffer; cert: Buffer };

/** `subjectAltName` value matching `name`: an IP entry for an IP literal, a DNS entry otherwise. */
function sanFor(name: string): string {
  return isIP(name) ? `IP:${name}` : `DNS:${name}`;
}

/**
 * Generates a self-signed cert with a real, matching SAN (not just a CN) so
 * hostname-matching tests exercise ONLY the property under test. Modern
 * Node/OpenSSL `checkServerIdentity` does not fall back to CN for IP-literal
 * hostnames at all - a CN-only cert against an IP target always mismatches,
 * SAN or not, which would make every IP-targeted test in this fixture file
 * look like a hostname mismatch regardless of what's actually being tested.
 */
function generateCert(options: { commonName: string; days: number; faketimeAt?: string; emptySubject?: boolean }): CertBundle {
  const dir = mkdtempSync(path.join(tmpdir(), "owasp-web-auditor-cert-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  const args = [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-keyout",
    keyPath,
    "-out",
    certPath,
    "-days",
    String(options.days),
    "-nodes",
    "-subj",
    options.emptySubject ? "/" : `/CN=${options.commonName}`,
    ...(options.emptySubject ? [] : ["-addext", `subjectAltName=${sanFor(options.commonName)}`])
  ];
  if (options.faketimeAt) {
    execFileSync("faketime", [options.faketimeAt, "openssl", ...args]);
  } else {
    execFileSync("openssl", args);
  }
  return { key: readFileSync(keyPath), cert: readFileSync(certPath) };
}

/**
 * Starts an HTTPS fixture server on `host` (default loopback IPv4) with a
 * given key/cert pair, defaulting to the shared self-signed cert. Used both
 * by ordinary redirect/header tests (default cert) and by
 * tls-hardening.test.ts, which supplies deliberately expired / not-yet-valid
 * / hostname-mismatched certs to exercise real Node/OpenSSL cert validation
 * (spec #12-13) - those states are NOT something scanner-core computes
 * itself, so they can only be tested against genuinely differently-dated
 * real certificates, not an injected clock.
 */
export function startHttpsServer(
  handler: RequestHandler,
  options?: { certBundle?: CertBundle; host?: string; sniCallback?: (servername: string) => void }
): Promise<FixtureServer> {
  const { key, cert } = options?.certBundle ?? getSelfSignedCert();
  const host = options?.host ?? "127.0.0.1";
  const serverOptions: https.ServerOptions = { key, cert };
  if (options?.sniCallback) {
    serverOptions.SNICallback = (servername, cb) => {
      options.sniCallback!(servername);
      cb(null, tls.createSecureContext({ key, cert }));
    };
  }
  const server = https.createServer(serverOptions, handler);
  const tracking = trackAndForceClose(server);
  return listenAndResolve(server, host, (port) => {
    const displayHost = host.includes(":") ? `[${host}]` : host;
    return {
      port,
      origin: `https://${displayHost}:${port}`,
      hostPort: `${displayHost}:${port}`,
      ...tracking
    };
  });
}

let faketimeAvailable: boolean | undefined;

/**
 * Whether the `faketime` system utility is available. Certain TLS hardening
 * tests (genuinely expired / not-yet-valid certificates) need it to generate
 * certs with a real, non-current validity window - Node/OpenSSL compute
 * `authorized`/`authorizationError` against the true system clock, so there
 * is no way to test those specific states via dependency injection the way
 * `daysUntilExpiration` can be (see tls/inspect.ts's `now` option). Tests
 * that need it are skipped, not failed, when it's absent - see
 * docs/HARDENING_REVIEW.md and the "known limitations" section of the final
 * report.
 */
export function hasFaketime(): boolean {
  if (faketimeAvailable !== undefined) return faketimeAvailable;
  try {
    execFileSync("faketime", ["2020-01-01 00:00:00", "true"], { stdio: "ignore" });
    faketimeAvailable = true;
  } catch {
    faketimeAvailable = false;
  }
  return faketimeAvailable;
}

/**
 * Generates a self-signed cert (with a matching SAN, see `generateCert`)
 * whose validity window starts at `atIso` (an openssl/faketime-parseable
 * datetime string, e.g. "2020-01-01 00:00:00") and runs for `days` days.
 * Requires `faketime` - callers should guard with `hasFaketime()` and skip
 * otherwise.
 */
export function generateCertAt(atIso: string, days: number, commonName = "127.0.0.1"): CertBundle {
  return generateCert({ commonName, days, faketimeAt: atIso });
}

/**
 * Generates a self-signed cert with an EMPTY subject/issuer AND no SAN
 * (spec #12: "cert missing fields" - must not crash formatCertName / the
 * observation builder / checkServerIdentity).
 */
export function generateCertWithEmptySubject(): CertBundle {
  return generateCert({ commonName: "127.0.0.1", days: 1, emptySubject: true });
}

export type RawTcpServer = {
  port: number;
  hostPort: string;
  close: () => Promise<void>;
  activeConnectionCount: () => number;
};

/**
 * A plain TCP listener (no TLS at all) that immediately destroys every
 * incoming connection with an RST, before any bytes are exchanged. Used to
 * simulate a mid-handshake connection reset: a client attempting
 * `tls.connect` against it never gets a ServerHello and must fail cleanly
 * (spec #12: "handshake failure, connection reset").
 */
export function startResetOnConnectServer(): Promise<RawTcpServer> {
  const server = net.createServer((socket) => {
    socket.on("error", () => {}); // an RST on a socket we're about to destroy is expected, not a test failure
    if (socket.resetAndDestroy) socket.resetAndDestroy();
    else socket.destroy();
  });
  const tracking = trackAndForceClose(server);
  return listenAndResolve(server, "127.0.0.1", (port) => ({
    port,
    hostPort: `127.0.0.1:${port}`,
    ...tracking
  }));
}

/**
 * A plain TCP listener that accepts connections and then never sends a
 * single byte (no TLS ServerHello, ever). Used to prove `inspectTlsCertificate`
 * is bounded by its timeout rather than hanging forever on a silent peer
 * (spec #12/#30). Accepted sockets are force-destroyed on `close()` (see
 * `trackAndForceClose`) since, by design, nothing here ever closes them on
 * its own.
 */
export function startSilentServer(): Promise<RawTcpServer> {
  const server = net.createServer((socket) => {
    socket.on("error", () => {}); // a reset from the client side (our own timeout/abort) is expected here too
  });
  const tracking = trackAndForceClose(server);
  return listenAndResolve(server, "127.0.0.1", (port) => ({
    port,
    hostPort: `127.0.0.1:${port}`,
    ...tracking
  }));
}

/**
 * A raw TCP server that writes valid HTTP response bytes one character at a
 * time, `intervalMs` apart, forever - a slowloris-style peer that never
 * technically goes silent (so a naive "any data = reset the clock" idle
 * timeout could be fooled) but also never finishes. Used to prove the
 * scanner's TOTAL timeout (which is not reset by activity, unlike the idle
 * timeout) is what actually bounds this case (spec #30).
 */
export function startTrickleServer(intervalMs: number): Promise<RawTcpServer> {
  const response =
    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1000000\r\n\r\n" + "x".repeat(1_000_000);
  const server = net.createServer((socket) => {
    socket.on("error", () => {});
    let i = 0;
    const timer = setInterval(() => {
      if (socket.destroyed || i >= response.length) {
        clearInterval(timer);
        return;
      }
      socket.write(response[i] ?? "");
      i++;
    }, intervalMs);
    socket.on("close", () => clearInterval(timer));
  });
  const tracking = trackAndForceClose(server);
  return listenAndResolve(server, "127.0.0.1", (port) => ({
    port,
    hostPort: `127.0.0.1:${port}`,
    ...tracking
  }));
}
