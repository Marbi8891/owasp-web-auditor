import { afterEach, describe, expect, it } from "vitest";
import { fetchWithRedirects } from "../src/http/fetch.js";
import { DEFAULT_LIMITS } from "../src/http/limits.js";
import { BlockedTargetError, LimitExceededError } from "../src/errors.js";
import { startHttpServer, startHttpsServer, type FixtureServer } from "./fixtures/server.js";

describe("redirect chain matrix (spec #9)", () => {
  const servers: FixtureServer[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => s.close()));
  });

  it("public -> public (different fixture servers) succeeds", async () => {
    const b = await startHttpServer((_req, res) => {
      res.writeHead(200);
      res.end("final");
    });
    servers.push(b);
    const a = await startHttpServer((_req, res) => {
      res.writeHead(302, { location: b.origin + "/" });
      res.end();
    });
    servers.push(a);

    const obs = await fetchWithRedirects(a.origin, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([a.hostPort, b.hostPort])
    });
    expect(obs.statusCode).toBe(200);
    expect(obs.redirects).toHaveLength(1);
  });

  it("HTTP -> HTTPS upgrade is followed and reflected in finalProtocol", async () => {
    const httpsServer = await startHttpsServer((_req, res) => {
      res.writeHead(200);
      res.end("secure");
    });
    servers.push(httpsServer);
    const httpServer = await startHttpServer((_req, res) => {
      res.writeHead(301, { location: httpsServer.origin + "/" });
      res.end();
    });
    servers.push(httpServer);

    const obs = await fetchWithRedirects(httpServer.origin, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([httpServer.hostPort, httpsServer.hostPort])
    });
    expect(obs.finalProtocol).toBe("https:");
  });

  it("HTTPS -> HTTP downgrade is followed (not blocked) and reflected in finalProtocol", async () => {
    const httpServer = await startHttpServer((_req, res) => {
      res.writeHead(200);
      res.end("downgraded");
    });
    servers.push(httpServer);
    const httpsServer = await startHttpsServer((_req, res) => {
      res.writeHead(302, { location: httpServer.origin + "/" });
      res.end();
    });
    servers.push(httpsServer);

    const obs = await fetchWithRedirects(httpsServer.origin, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([httpsServer.hostPort, httpServer.hostPort])
    });
    expect(obs.finalProtocol).toBe("http:");
    expect(obs.finalUrl).toBe(httpServer.origin + "/");
  });

  it("a relative redirect (path only) resolves against the current URL, not the origin", async () => {
    const server = await startHttpServer((req, res) => {
      if (req.url === "/a/start") {
        res.writeHead(302, { location: "../final" }); // relative to /a/start
        res.end();
      } else {
        res.writeHead(200, { "x-path": req.url ?? "" });
        res.end();
      }
    });
    servers.push(server);

    const obs = await fetchWithRedirects(`${server.origin}/a/start`, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort])
    });
    expect(obs.headers["x-path"]).toBe("/final");
  });

  it("a protocol-relative redirect (//host/path) inherits the CURRENT scheme and is validated like any absolute redirect", async () => {
    const target = await startHttpServer((_req, res) => {
      res.writeHead(200, { "x-reached": "target" });
      res.end();
    });
    servers.push(target);
    const source = await startHttpServer((_req, res) => {
      // Protocol-relative: no scheme, just "//host:port/path"
      res.writeHead(302, { location: `//${target.hostPort}/` });
      res.end();
    });
    servers.push(source);

    const obs = await fetchWithRedirects(source.origin, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([source.hostPort, target.hostPort])
    });
    expect(obs.headers["x-reached"]).toBe("target");
  });

  it("a protocol-relative redirect to a private target is blocked exactly like an absolute one", async () => {
    const source = await startHttpServer((_req, res) => {
      res.writeHead(302, { location: "//127.0.0.1:9/" }); // port 9 (discard) on loopback, not allow-listed
      res.end();
    });
    servers.push(source);

    await expect(
      fetchWithRedirects(source.origin, DEFAULT_LIMITS, { allowedTestOrigins: new Set([source.hostPort]) })
    ).rejects.toThrow(BlockedTargetError);
  });

  it("a malformed Location header is rejected, not silently ignored or crashed on", async () => {
    const server = await startHttpServer((_req, res) => {
      // A Location value that cannot be parsed as a relative-or-absolute URL at all.
      res.writeHead(302, { location: "http://[not-a-valid-host/" });
      res.end();
    });
    servers.push(server);

    await expect(
      fetchWithRedirects(server.origin, DEFAULT_LIMITS, { allowedTestOrigins: new Set([server.hostPort]) })
    ).rejects.toThrow(BlockedTargetError);
  });

  it("a 3xx response with NO Location header is treated as a final (non-redirect) response", async () => {
    const server = await startHttpServer((_req, res) => {
      res.writeHead(302, {});
      res.end("no location");
    });
    servers.push(server);

    const obs = await fetchWithRedirects(server.origin, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort])
    });
    expect(obs.statusCode).toBe(302);
    expect(obs.redirects).toEqual([]);
  });

  it("allows a chain with EXACTLY maxRedirects hops", async () => {
    const maxRedirects = 3;
    const server = await startHttpServer((req, res) => {
      const n = Number(req.url?.slice(1) ?? "0");
      if (n >= maxRedirects) {
        res.writeHead(200);
        res.end("ok");
      } else {
        res.writeHead(302, { location: `/${n + 1}` });
        res.end();
      }
    });
    servers.push(server);

    const obs = await fetchWithRedirects(`${server.origin}/0`, { ...DEFAULT_LIMITS, maxRedirects }, {
      allowedTestOrigins: new Set([server.hostPort])
    });
    expect(obs.redirects).toHaveLength(maxRedirects);
    expect(obs.statusCode).toBe(200);
  });

  it("blocks a chain with maxRedirects + 1 hops", async () => {
    const maxRedirects = 3;
    const server = await startHttpServer((req, res) => {
      const n = Number(req.url?.slice(1) ?? "0");
      if (n >= maxRedirects + 1) {
        res.writeHead(200);
        res.end("ok");
      } else {
        res.writeHead(302, { location: `/${n + 1}` });
        res.end();
      }
    });
    servers.push(server);

    await expect(
      fetchWithRedirects(`${server.origin}/0`, { ...DEFAULT_LIMITS, maxRedirects }, {
        allowedTestOrigins: new Set([server.hostPort])
      })
    ).rejects.toThrow(LimitExceededError);
  });

  it("public -> public -> private is blocked at the third hop", async () => {
    const privateTarget = await startHttpServer((_req, res) => {
      res.writeHead(200);
      res.end("should never be reached");
    });
    servers.push(privateTarget);
    const hop2 = await startHttpServer((_req, res) => {
      res.writeHead(302, { location: `http://127.0.0.1:${privateTarget.port}/` });
      res.end();
    });
    servers.push(hop2);
    const hop1 = await startHttpServer((_req, res) => {
      res.writeHead(302, { location: hop2.origin + "/" });
      res.end();
    });
    servers.push(hop1);

    await expect(
      fetchWithRedirects(hop1.origin, DEFAULT_LIMITS, {
        allowedTestOrigins: new Set([hop1.hostPort, hop2.hostPort]) // privateTarget's own port deliberately excluded
      })
    ).rejects.toThrow(BlockedTargetError);
  });
});
