import { afterEach, describe, expect, it } from "vitest";
import { collectObservations } from "../src/observations/collect.js";
import { runRuleset } from "../src/runner/scan.js";
import { computeScore } from "@owasp-web-auditor/scoring";
import { RULESET } from "@owasp-web-auditor/security-rules";
import { DEFAULT_LIMITS } from "../src/http/limits.js";
import { normalizeTarget } from "../src/target/normalize.js";
import { startHttpServer, startHttpsServer, type FixtureServer } from "./fixtures/server.js";

/**
 * Determinism (spec #27) and no-duplicate-findings (spec #26) against a
 * REAL fixture - not just synthetic per-rule unit inputs. The fixture
 * deliberately combines several of the things spec #26 calls out as
 * duplicate-risk sources in one scan: duplicate/repeated response headers,
 * and a multi-hop redirect chain before the final response - proving that
 * none of that machinery causes a rule to run more than once or a finding
 * to appear more than once.
 */
describe("determinism and duplicate-finding invariants (real network, spec #26-27)", () => {
  const servers: FixtureServer[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => s.close()));
  });

  /**
   * Sets up the fixture servers ONCE (same ports/origins for the whole
   * test), returning a `run()` callable that re-does acquisition + rule
   * evaluation + scoring from scratch against that SAME fixture. This is
   * deliberate: re-creating the servers per run would give each run a
   * different random port/origin, which would legitimately (and
   * uninterestingly) change HEADER-scoped fingerprints - the point here is
   * to hold the target constant and prove the PIPELINE is what's
   * deterministic, not to prove two different origins hash differently
   * (that's already covered by fingerprint.ts's own design).
   */
  async function setupFixture() {
    const final = await startHttpsServer((_req, res) => {
      // Duplicate headers on purpose: Node comma-joins these before our code
      // ever sees them (see header-dedup.test.ts) - if anything downstream
      // were iterating raw header instances instead of the joined value,
      // this would surface it as spurious duplicate findings.
      res.setHeader("X-Content-Type-Options", ["nosniff", "nosniff"]);
      res.setHeader("Strict-Transport-Security", ["max-age=31536000", "max-age=60"]);
      res.writeHead(200, {
        "referrer-policy": "strict-origin-when-cross-origin",
        "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
        "permissions-policy": "geolocation=()"
      });
      res.end("ok");
    });
    servers.push(final);

    // Two redirect hops before the final response - proves a multi-hop
    // chain still results in exactly ONE acquisition and ONE rule pass.
    const hop2 = await startHttpServer((_req, res) => {
      res.writeHead(302, { location: final.origin + "/" });
      res.end();
    });
    servers.push(hop2);
    const hop1 = await startHttpServer((_req, res) => {
      res.writeHead(302, { location: hop2.origin + "/" });
      res.end();
    });
    servers.push(hop1);

    const target = normalizeTarget(hop1.origin);
    const testOptions = {
      allowedTestOrigins: new Set([hop1.hostPort, hop2.hostPort, final.hostPort]),
      // Fixed clock: the TLS observation's `daysUntilExpiration` is
      // otherwise computed from the real Date.now(), which - however
      // unlikely - COULD roll over a day boundary between the two pipeline
      // runs this test compares. Pinning it removes that flake entirely
      // rather than hoping it never happens (spec #13's whole point).
      now: () => Date.parse("2026-06-01T00:00:00.000Z")
    };

    return async function run() {
      const observations = await collectObservations(target, DEFAULT_LIMITS, testOptions);
      const { evaluations, findings } = runRuleset(target, observations);
      const score = computeScore(findings, evaluations);
      return { evaluations, findings, score };
    };
  }

  it("no two findings in a single scan ever share a fingerprint", async () => {
    const run = await setupFixture();
    const { findings } = await run();
    const fingerprints = findings.map((f) => f.fingerprint);
    expect(new Set(fingerprints).size).toBe(fingerprints.length);
  });

  it("each rule in RULESET contributes at most once - evaluations has exactly one entry per ruleId", async () => {
    const run = await setupFixture();
    const { evaluations } = await run();
    const ruleIds = evaluations.map((e) => e.ruleId);
    expect(new Set(ruleIds).size).toBe(ruleIds.length);
    // Asserted against RULESET.length, not a hardcoded count - this rule
    // count changes as the ruleset grows (V1 shipped 8; V1.2.1 added a
    // 9th), and hardcoding it here is exactly the kind of test that goes
    // stale silently instead of failing loudly for the right reason.
    expect(evaluations).toHaveLength(RULESET.length);
  });

  it("running the SAME target through the pipeline twice produces IDENTICAL findings, evaluations, and score (order and content) - only timestamps may differ", async () => {
    const run = await setupFixture();
    const first = await run();
    const second = await run();

    // Findings/evaluations/score contain no timestamps at all, so a full
    // deep-equal is the right (not just "close enough") assertion here.
    expect(second.findings).toEqual(first.findings);
    expect(second.evaluations).toEqual(first.evaluations);
    expect(second.score).toEqual(first.score);
  });

  it("finding order is stable across repeated runs (not just set-equal) - callers relying on array order never see spurious diffs", async () => {
    const run = await setupFixture();
    const first = await run();
    const second = await run();
    expect(second.findings.map((f) => f.fingerprint)).toEqual(first.findings.map((f) => f.fingerprint));
  });
});
