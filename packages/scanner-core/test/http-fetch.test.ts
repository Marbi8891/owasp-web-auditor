import { afterEach, describe, expect, it } from "vitest";
import { fetchWithRedirects } from "../src/http/fetch.js";
import { DEFAULT_LIMITS } from "../src/http/limits.js";
import { LimitExceededError, NetworkAcquisitionError } from "../src/errors.js";
import { startHttpServer, startHttpsServer, type FixtureServer } from "./fixtures/server.js";

describe("safe HTTP client (spec #11, #29, #43)", () => {
  const servers: FixtureServer[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => s.close()));
  });

  it("captures valid headers", async () => {
    const server = await startHttpServer((_req, res) => {
      res.writeHead(200, { "x-content-type-options": "nosniff", "content-security-policy": "default-src 'self'" });
      res.end("ok");
    });
    servers.push(server);

    const obs = await fetchWithRedirects(server.origin, DEFAULT_LIMITS, { allowedTestOrigins: new Set([server.hostPort]) });
    expect(obs.headers["x-content-type-options"]).toBe("nosniff");
    expect(obs.headers["content-security-policy"]).toBe("default-src 'self'");
  });

  it("reports missing headers as simply absent (no false 'present' value)", async () => {
    const server = await startHttpServer((_req, res) => {
      res.writeHead(200, {});
      res.end("ok");
    });
    servers.push(server);

    const obs = await fetchWithRedirects(server.origin, DEFAULT_LIMITS, { allowedTestOrigins: new Set([server.hostPort]) });
    expect(obs.headers["content-security-policy"]).toBeUndefined();
  });

  it("redacts sensitive headers (spec #29)", async () => {
    const server = await startHttpServer((_req, res) => {
      res.writeHead(200, { "set-cookie": "session=secret", authorization: "Bearer topsecret", "x-safe": "ok" });
      res.end("ok");
    });
    servers.push(server);

    const obs = await fetchWithRedirects(server.origin, DEFAULT_LIMITS, { allowedTestOrigins: new Set([server.hostPort]) });
    expect(obs.headers["set-cookie"]).toBeUndefined();
    expect(obs.headers["authorization"]).toBeUndefined();
    expect(obs.headers["x-safe"]).toBe("ok");
  });

  it("enforces the max response body size", async () => {
    const server = await startHttpServer((_req, res) => {
      res.writeHead(200);
      res.end("x".repeat(1000));
    });
    servers.push(server);

    await expect(
      fetchWithRedirects(server.origin, { ...DEFAULT_LIMITS, maxResponseBytes: 10 }, {
        allowedTestOrigins: new Set([server.hostPort])
      })
    ).rejects.toThrow(LimitExceededError);
  });

  it("enforces the total request timeout", async () => {
    const server = await startHttpServer((_req, res) => {
      setTimeout(() => {
        res.writeHead(200);
        res.end("too late");
      }, 2000);
    });
    servers.push(server);

    await expect(
      fetchWithRedirects(server.origin, { ...DEFAULT_LIMITS, totalTimeoutMs: 200, readTimeoutMs: 200 }, {
        allowedTestOrigins: new Set([server.hostPort])
      })
    ).rejects.toThrow(NetworkAcquisitionError);
  }, 10_000);

  it("connects over HTTPS and reads headers regardless of certificate trust", async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, { "strict-transport-security": "max-age=31536000" });
      res.end("ok");
    });
    servers.push(server);

    const obs = await fetchWithRedirects(server.origin, DEFAULT_LIMITS, { allowedTestOrigins: new Set([server.hostPort]) });
    expect(obs.statusCode).toBe(200);
    expect(obs.headers["strict-transport-security"]).toBe("max-age=31536000");
  });
});
