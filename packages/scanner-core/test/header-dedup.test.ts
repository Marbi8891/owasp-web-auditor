import { afterEach, describe, expect, it } from "vitest";
import { fetchWithRedirects } from "../src/http/fetch.js";
import { DEFAULT_LIMITS } from "../src/http/limits.js";
import { startHttpServer, type FixtureServer } from "./fixtures/server.js";

/**
 * Real-socket proof of Node's own header normalization behavior (spec #14:
 * "no asumas que Node interpreta todos estos formatos igual. Comprueba el
 * comportamiento real.", applied here to headers rather than IPs). Every
 * security-rules golden test that exercises "duplicate header" behavior
 * (see security-rules/test/golden/*.test.ts) does so against a SYNTHETIC
 * HttpObservation - this file is what justifies those synthetic values by
 * proving they match what an actual socket round-trip produces.
 *
 * Case-insensitivity is not tested here at all: it's not optional or
 * environment-dependent, Node's HTTP parser ALWAYS lowercases header names
 * before exposing them (`IncomingHttpHeaders` keys are lowercase by
 * construction) - there is nothing for our code to get right or wrong.
 */
describe("real HTTP header dedup/join behavior (empirically verified, not assumed)", () => {
  const servers: FixtureServer[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => s.close()));
  });

  it("two identical X-Content-Type-Options headers arrive as ONE comma-joined value, not an array or the first value alone", async () => {
    const server = await startHttpServer((_req, res) => {
      res.setHeader("X-Content-Type-Options", ["nosniff", "nosniff"]);
      res.writeHead(200);
      res.end();
    });
    servers.push(server);

    const obs = await fetchWithRedirects(server.origin, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort]),
      consumeBody: false
    });
    expect(obs.headers["x-content-type-options"]).toBe("nosniff, nosniff");
  });

  it("two Strict-Transport-Security headers arrive comma-joined, first value first", async () => {
    const server = await startHttpServer((_req, res) => {
      res.setHeader("Strict-Transport-Security", ["max-age=0", "max-age=31536000"]);
      res.writeHead(200);
      res.end();
    });
    servers.push(server);

    const obs = await fetchWithRedirects(server.origin, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort]),
      consumeBody: false
    });
    expect(obs.headers["strict-transport-security"]).toBe("max-age=0, max-age=31536000");
  });

  it("two Location headers: Node DISCARDS every value but the first - our redirect logic follows exactly that one, never an array or a joined value", async () => {
    const target = await startHttpServer((_req, res) => {
      res.writeHead(200, { "x-reached": "target" });
      res.end();
    });
    servers.push(target);
    const source = await startHttpServer((_req, res) => {
      // A second, bogus Location value that must be completely ignored.
      res.setHeader("Location", [target.origin + "/", "http://this-value-must-be-ignored.invalid/"]);
      res.writeHead(302);
      res.end();
    });
    servers.push(source);

    const obs = await fetchWithRedirects(source.origin, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([source.hostPort, target.hostPort])
    });
    expect(obs.redirects).toHaveLength(1);
    expect(obs.redirects[0]!.toUrl).toBe(target.origin + "/");
    expect(obs.headers["x-reached"]).toBe("target");
  });

  it("case-varying header NAMES from the server are always normalized to lowercase by Node, regardless of what the server sent", async () => {
    const server = await startHttpServer((_req, res) => {
      res.setHeader("X-CONTENT-TYPE-OPTIONS", "nosniff");
      res.setHeader("Content-Security-Policy", "default-src 'self'");
      res.writeHead(200);
      res.end();
    });
    servers.push(server);

    const obs = await fetchWithRedirects(server.origin, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort]),
      consumeBody: false
    });
    expect(Object.keys(obs.headers)).toContain("x-content-type-options");
    expect(Object.keys(obs.headers)).toContain("content-security-policy");
    expect(obs.headers["x-content-type-options"]).toBe("nosniff");
  });

  it("a Set-Cookie header (redacted anyway) is the one header Node keeps as a genuine array rather than joining", async () => {
    const server = await startHttpServer((_req, res) => {
      res.setHeader("Set-Cookie", ["a=1", "b=2"]);
      res.writeHead(200);
      res.end();
    });
    servers.push(server);

    const obs = await fetchWithRedirects(server.origin, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort]),
      consumeBody: false
    });
    // redactHeaders (http/redact.ts) strips set-cookie entirely - this test
    // documents WHY that's the right call: it's structurally different
    // (array-shaped) from every other header our rules read, and it's
    // exactly the kind of value that should never round-trip into output.
    expect(obs.headers["set-cookie"]).toBeUndefined();
  });

  it("a very long header value (8KB) round-trips intact and does not crash acquisition", async () => {
    // Node's HTTP parser trims trailing OWS (optional whitespace) from header
    // values per the HTTP spec - end this WITHOUT trailing whitespace so the
    // round-trip comparison isn't comparing against something Node would
    // never actually produce.
    const longValue = `default-src 'self'; ${"script-src 'self' https://cdn.example.com/very/long/path/segment "
      .repeat(120)
      .trimEnd()}`;
    const server = await startHttpServer((_req, res) => {
      res.setHeader("Content-Security-Policy", longValue);
      res.writeHead(200);
      res.end();
    });
    servers.push(server);

    const obs = await fetchWithRedirects(server.origin, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort]),
      consumeBody: false
    });
    expect(obs.headers["content-security-policy"]).toBe(longValue);
  });

  it("an empty-string header value round-trips as an empty string, not undefined or a crash", async () => {
    const server = await startHttpServer((_req, res) => {
      res.setHeader("Referrer-Policy", "");
      res.writeHead(200);
      res.end();
    });
    servers.push(server);

    const obs = await fetchWithRedirects(server.origin, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort]),
      consumeBody: false
    });
    expect(obs.headers["referrer-policy"]).toBe("");
  });
});
