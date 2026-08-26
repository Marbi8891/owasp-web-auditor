import { afterEach, describe, expect, it } from "vitest";
import { fetchWithRedirects } from "../src/http/fetch.js";
import { DEFAULT_LIMITS } from "../src/http/limits.js";
import { BlockedTargetError, LimitExceededError } from "../src/errors.js";
import { startHttpServer, type FixtureServer } from "./fixtures/server.js";

describe("redirect safety (spec #10, #45)", () => {
  const servers: FixtureServer[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => s.close()));
  });

  it("follows a normal same-origin redirect chain", async () => {
    const server = await startHttpServer((req, res) => {
      if (req.url === "/start") {
        res.writeHead(302, { location: "/final" });
        res.end();
      } else {
        res.writeHead(200, { "x-final": "yes" });
        res.end("ok");
      }
    });
    servers.push(server);

    const obs = await fetchWithRedirects(`${server.origin}/start`, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort])
    });

    expect(obs.statusCode).toBe(200);
    expect(obs.redirects).toHaveLength(1);
    expect(obs.finalUrl).toBe(`${server.origin}/final`);
  });

  it("BLOCKS a redirect from a public-looking origin to a private target (302 -> 127.0.0.1:otherPort)", async () => {
    const targetServer = await startHttpServer((_req, res) => {
      res.writeHead(200);
      res.end("should never be reached");
    });
    servers.push(targetServer);

    const publicServer = await startHttpServer((_req, res) => {
      res.writeHead(302, { location: `http://127.0.0.1:${targetServer.port}/internal` });
      res.end();
    });
    servers.push(publicServer);

    // Only the "public" origin is allow-listed for the test - the redirect
    // target is a DIFFERENT origin (different port) and must still be
    // blocked by the real safe-target policy.
    await expect(
      fetchWithRedirects(publicServer.origin, DEFAULT_LIMITS, {
        allowedTestOrigins: new Set([publicServer.hostPort])
      })
    ).rejects.toThrow(BlockedTargetError);
  });

  it("detects a redirect loop via the max-redirects limit", async () => {
    const server = await startHttpServer((req, res) => {
      const other = req.url === "/a" ? "/b" : "/a";
      res.writeHead(302, { location: other });
      res.end();
    });
    servers.push(server);

    await expect(
      fetchWithRedirects(`${server.origin}/a`, { ...DEFAULT_LIMITS, maxRedirects: 5 }, {
        allowedTestOrigins: new Set([server.hostPort])
      })
    ).rejects.toThrow(LimitExceededError);
  });

  it("enforces maxRedirects on a long (non-looping) chain", async () => {
    const server = await startHttpServer((req, res) => {
      const n = Number(req.url?.slice(1) ?? "0");
      if (n >= 10) {
        res.writeHead(200);
        res.end("ok");
      } else {
        res.writeHead(302, { location: `/${n + 1}` });
        res.end();
      }
    });
    servers.push(server);

    await expect(
      fetchWithRedirects(`${server.origin}/0`, { ...DEFAULT_LIMITS, maxRedirects: 3 }, {
        allowedTestOrigins: new Set([server.hostPort])
      })
    ).rejects.toThrow(LimitExceededError);
  });
});
