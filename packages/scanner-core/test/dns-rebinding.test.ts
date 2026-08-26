import dns from "node:dns";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchWithRedirects } from "../src/http/fetch.js";
import { DEFAULT_LIMITS } from "../src/http/limits.js";
import { startHttpServer, type FixtureServer } from "./fixtures/server.js";

/**
 * Simulates the classic DNS-rebinding attack: a hostname that resolves to
 * one address at validation time, and a DIFFERENT address if it were
 * resolved again later. Proves the scanner performs exactly ONE DNS
 * resolution per connection attempt and that resolution's result is what
 * actually gets connected to - there is no window for a second answer to
 * take effect (spec #8/#58).
 */
describe("DNS rebinding (spec #8, #58)", () => {
  const servers: FixtureServer[] = [];
  const REBINDING_HOSTNAME = "rebinding-test.invalid";

  afterEach(async () => {
    vi.restoreAllMocks();
    await Promise.all(servers.splice(0).map((s) => s.close()));
  });

  it("resolves a hostname exactly once per hop, and connects using that single result - even though a second lookup would return something different", async () => {
    const server = await startHttpServer((_req, res) => {
      res.writeHead(200, { "x-fixture": "reached" });
      res.end("ok");
    });
    servers.push(server);

    const lookupSpy = vi.spyOn(dns.promises, "lookup").mockImplementationOnce(async () => [
      // "First" DNS answer: points at our safe local fixture (allow-listed for this test).
      { address: "127.0.0.1", family: 4 }
    ]);
    // Any FURTHER call (which must never happen for this single request) would
    // return a private/attacker address - if the scanner were vulnerable, it
    // would still "work" here (127.0.0.1 either way), so the real assertion
    // is the call COUNT, not just the outcome.
    lookupSpy.mockImplementation(async () => {
      throw new Error("dns.promises.lookup was called a second time for the same connection attempt - rebinding window!");
    });

    const observation = await fetchWithRedirects(`http://${REBINDING_HOSTNAME}:${server.port}/`, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([`${REBINDING_HOSTNAME}:${server.port}`])
    });

    expect(observation.headers["x-fixture"]).toBe("reached");
    expect(lookupSpy).toHaveBeenCalledTimes(1);
  });

  it("policy: if DNS returns multiple addresses and ANY is private, the whole resolution is rejected (no 'pick the public one' fallback)", async () => {
    vi.spyOn(dns.promises, "lookup").mockResolvedValueOnce([
      { address: "93.184.216.34", family: 4 }, // looks public
      { address: "127.0.0.1", family: 4 } // but a second answer is loopback
    ]);

    const { resolveSafely } = await import("../src/target/resolve.js");
    await expect(resolveSafely("mixed-answers.invalid", 2000)).rejects.toThrow(/blocked/i);
  });

  it("a rebind BETWEEN two redirect hops is still caught, because each hop re-resolves and re-validates independently", async () => {
    const targetServer = await startHttpServer((_req, res) => {
      res.writeHead(200);
      res.end("should never be reached");
    });
    servers.push(targetServer);

    const publicServer = await startHttpServer((_req, res) => {
      res.writeHead(302, { location: `http://internal-service.invalid:${targetServer.port}/` });
      res.end();
    });
    servers.push(publicServer);

    vi.spyOn(dns.promises, "lookup").mockImplementation(async (hostname: unknown) => {
      if (hostname === "public-looking.invalid") return [{ address: "127.0.0.1", family: 4 }];
      // The redirect target resolves to loopback too (simulating "was public,
      // now rebound to internal") - it must be blocked at the SECOND hop's
      // independent resolution, regardless of the first hop having been allowed.
      if (hostname === "internal-service.invalid") return [{ address: "127.0.0.1", family: 4 }];
      throw new Error(`unexpected DNS lookup for ${String(hostname)}`);
    });

    await expect(
      fetchWithRedirects(`http://public-looking.invalid:${publicServer.port}/`, DEFAULT_LIMITS, {
        allowedTestOrigins: new Set([`public-looking.invalid:${publicServer.port}`])
        // Note: "internal-service.invalid:<port>" is deliberately NOT allow-listed.
      })
    ).rejects.toThrow(/blocked/i);
  });
});
