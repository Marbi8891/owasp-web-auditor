import { getEventListeners } from "node:events";
import { afterEach, describe, expect, it } from "vitest";
import { collectObservations } from "../src/observations/collect.js";
import { runRuleset, scan } from "../src/runner/scan.js";
import { DEFAULT_LIMITS } from "../src/http/limits.js";
import { normalizeTarget } from "../src/target/normalize.js";
import { startHttpsServer, startSilentServer, type FixtureServer, type RawTcpServer } from "./fixtures/server.js";

/**
 * Cancellation (spec #46): the scanner's public, programmatic surface
 * (`collectObservations`, and `scan()` built on top of it) accepts an
 * `AbortSignal`. This matters for a future caller like a job queue that
 * needs to cancel an in-flight scan cleanly - the invariant under test here
 * is NOT "scan() throws on abort" (it deliberately doesn't: acquisition
 * failures, including cancellation, are captured as safe per-observation
 * errors, same as any other network failure - see docs/SECURITY_MODEL.md's
 * fault-tolerance invariant). The invariant IS: abort closes the actual
 * sockets rather than leaving them to time out on their own, and the caller
 * always gets a well-formed, predictable result - never a hang, never an
 * unhandled rejection.
 */
describe("cancellation: AbortSignal support (spec #46)", () => {
  const servers: Array<FixtureServer | RawTcpServer> = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => s.close()));
  });

  it("an already-aborted signal short-circuits collectObservations: no request is ever sent", async () => {
    let requestReceived = false;
    const server = await startHttpsServer((_req, res) => {
      requestReceived = true;
      res.writeHead(200);
      res.end("should never be reached");
    });
    servers.push(server);

    const controller = new AbortController();
    controller.abort();

    const target = normalizeTarget(server.origin);
    const observations = await collectObservations(target, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort]),
      signal: controller.signal
    });

    expect(observations.http).toBeUndefined();
    expect(observations.httpError?.code).toBe("ABORTED");
    expect(requestReceived).toBe(false);
  });

  it("aborting mid-request against a silent peer closes the socket and resolves (not hangs) with an ABORTED observation error", async () => {
    const server = await startSilentServer();
    servers.push(server);

    const controller = new AbortController();
    const target = normalizeTarget(`http://127.0.0.1:${server.port}/`);
    const promise = collectObservations(target, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([`127.0.0.1:${server.port}`]),
      signal: controller.signal
    });
    setTimeout(() => controller.abort(), 30);

    const observations = await promise;
    expect(observations.httpError?.code).toBe("ABORTED");
  });

  it("scan() with an already-aborted signal resolves to a well-formed, predictable ScanResult - never throws, never hangs", async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, { "content-security-policy": "default-src 'self'" });
      res.end("ok");
    });
    servers.push(server);

    const controller = new AbortController();
    controller.abort();

    // scan() itself has no test-only allowlist bypass, so this target will
    // ALSO be blocked by the safe-target policy - that's fine, the point of
    // this test is purely that an aborted signal never produces a throw, a
    // hang, or a malformed result, regardless of what else happens to fail.
    const result = await scan({ url: server.origin, signal: controller.signal });

    expect(result.status).not.toBe("COMPLETED");
    expect(result.score).toBeDefined();
    expect(typeof result.score.coverage).toBe("number");
  });

  it("collectObservations never leaves a listener attached to an aborted signal after it settles (no leak across repeated scans)", async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200);
      res.end("ok");
    });
    servers.push(server);

    const controller = new AbortController();
    const target = normalizeTarget(server.origin);
    await collectObservations(target, DEFAULT_LIMITS, {
      allowedTestOrigins: new Set([server.hostPort]),
      signal: controller.signal
    });

    // A signal reused across many scans (e.g. one AbortController per
    // process, cancelled once at shutdown) must not accumulate listeners
    // from every completed scan - Node warns loudly (MaxListenersExceeded)
    // if it does, which would itself be a resource-leak regression.
    expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
  });

  it("runRuleset over ABORTED-only observations fails closed: no rule fabricates a passing result", async () => {
    const target = normalizeTarget("https://example.com/");
    const { evaluations, findings } = runRuleset(target, {
      httpError: { code: "ABORTED", message: "Scan aborted by caller." },
      httpProbeError: { code: "ABORTED", message: "Scan aborted by caller." },
      tlsError: { code: "ABORTED", message: "TLS inspection aborted by caller." }
    });

    expect(findings).toEqual([]);
    for (const evaluation of evaluations) {
      expect(evaluation.status).not.toBe("EVALUATED");
    }
  });
});
