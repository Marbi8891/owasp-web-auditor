import { afterEach, describe, expect, it } from "vitest";
import { fetchWithRedirects } from "../src/http/fetch.js";
import { DEFAULT_LIMITS } from "../src/http/limits.js";
import { NetworkAcquisitionError } from "../src/errors.js";
import { performSingleRequest } from "../src/http/request.js";
import { resolveSafely } from "../src/target/resolve.js";
import { startHttpServer, startTrickleServer, type FixtureServer, type RawTcpServer } from "./fixtures/server.js";

/**
 * Resource exhaustion / slowloris-style hardening (spec #28-30). The
 * `consumeBody: false` cases here are the PRODUCTION path (see
 * observations/collect.ts): none of the 8 V1 rules read body content, so
 * the real scanner never downloads one at all. `consumeBody: true` stays a
 * real, tested capability of the general-purpose fetcher (used directly by
 * anyone consuming scanner-core as a library, and by http-fetch.test.ts's
 * own max-size test) - both modes need their own resource-safety proof.
 */
describe("resource exhaustion and slowloris hardening (spec #28-30)", () => {
  const servers: Array<FixtureServer | RawTcpServer> = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => s.close()));
  });

  it("with consumeBody:false, a server claiming a HUGE Content-Length never gets its body actually sent for - the connection closes right after headers", async () => {
    let bytesWrittenByServer = 0;
    const server = await startHttpServer((_req, res) => {
      res.writeHead(200, { "content-length": String(500 * 1024 * 1024) }); // claims 500 MiB
      // Write in a loop until the socket tells us it's gone - if the client
      // (correctly) destroys the connection right after headers, this loop
      // stops almost immediately rather than actually producing 500 MiB.
      const chunk = Buffer.alloc(64 * 1024, "x");
      const writeMore = (): void => {
        if (res.destroyed) return;
        bytesWrittenByServer += chunk.length;
        if (bytesWrittenByServer < 500 * 1024 * 1024) {
          res.write(chunk, () => setImmediate(writeMore));
        }
      };
      writeMore();
    });
    servers.push(server);

    const obs = await fetchWithRedirects(server.origin, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort]),
      consumeBody: false
    });
    expect(obs.statusCode).toBe(200);
    // Give the server a moment to notice the socket closed and stop writing.
    await new Promise((r) => setTimeout(r, 50));
    expect(bytesWrittenByServer).toBeLessThan(500 * 1024 * 1024);
  });

  it("with consumeBody:false, bodyBytesRead is exactly 0 even when the server sends a real body - genuinely zero bytes read, not just capped small", async () => {
    const server = await startHttpServer((_req, res) => {
      res.writeHead(200);
      res.end("x".repeat(10_000));
    });
    servers.push(server);

    const target = new URL(server.origin);
    const resolution = await resolveSafely(target.hostname, DEFAULT_LIMITS.dnsTimeoutMs, { skipPolicyCheck: true });
    const raw = await performSingleRequest(target, resolution.pinned, DEFAULT_LIMITS, { consumeBody: false });
    expect(raw.statusCode).toBe(200);
    expect(raw.bodyBytesRead).toBe(0);
  });

  it("a slow-but-never-silent peer (a byte every few ms, forever) is still bounded by the TOTAL timeout, not fooled into resetting an idle timer forever", async () => {
    const server = await startTrickleServer(15);
    servers.push(server);

    const start = Date.now();
    await expect(
      fetchWithRedirects(`http://127.0.0.1:${server.port}/`, { ...DEFAULT_LIMITS, totalTimeoutMs: 300, readTimeoutMs: 5000 }, {
        allowedTestOrigins: new Set([`127.0.0.1:${server.port}`]),
        consumeBody: true
      })
    ).rejects.toThrow(NetworkAcquisitionError);
    expect(Date.now() - start).toBeLessThan(2000);
  }, 10_000);

  it("headers that trickle in slowly still complete successfully once they finish arriving, as long as it's within the timeout budget", async () => {
    const server = await startTrickleServer(2);
    servers.push(server);

    const obs = await fetchWithRedirects(`http://127.0.0.1:${server.port}/`, { ...DEFAULT_LIMITS, totalTimeoutMs: 10_000 }, {
      allowedTestOrigins: new Set([`127.0.0.1:${server.port}`]),
      consumeBody: false
    });
    expect(obs.statusCode).toBe(200);
  }, 10_000);

  it("after a body-size LimitExceededError, the connection is actually torn down - no leaked socket on the server side", async () => {
    const server = await startHttpServer((_req, res) => {
      res.writeHead(200);
      res.end("x".repeat(100_000));
    });
    servers.push(server);

    await expect(
      fetchWithRedirects(server.origin, { ...DEFAULT_LIMITS, maxResponseBytes: 10 }, {
        allowedTestOrigins: new Set([server.hostPort]),
        consumeBody: true
      })
    ).rejects.toThrow();

    // Give the server a beat to observe the client-initiated teardown.
    await new Promise((r) => setTimeout(r, 100));
    expect(server.activeConnectionCount()).toBe(0);
  });

  it("after a TOTAL_TIMEOUT rejection against a silent responder, the connection is torn down - no leaked socket", async () => {
    const server = await startTrickleServer(50);
    servers.push(server);

    await expect(
      fetchWithRedirects(`http://127.0.0.1:${server.port}/`, { ...DEFAULT_LIMITS, totalTimeoutMs: 120 }, {
        allowedTestOrigins: new Set([`127.0.0.1:${server.port}`]),
        consumeBody: true
      })
    ).rejects.toThrow();

    await new Promise((r) => setTimeout(r, 100));
    expect(server.activeConnectionCount()).toBe(0);
  });
});
