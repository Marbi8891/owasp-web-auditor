import { afterEach, describe, expect, it } from "vitest";
import { collectObservations } from "../src/observations/collect.js";
import { runRuleset } from "../src/runner/scan.js";
import { DEFAULT_LIMITS } from "../src/http/limits.js";
import { normalizeTarget } from "../src/target/normalize.js";
import { startHttpServer, type FixtureServer } from "./fixtures/server.js";

/**
 * Concurrency safety (spec #31): scanner-core must be safe for
 * `Promise.all([scan(a), scan(b), scan(c)])`. The specific failure mode this
 * guards against is shared MUTABLE state - a module-level variable, a
 * cached "current target", a singleton buffer - that one in-flight scan
 * could stomp on while another is still reading it, causing cross-
 * contamination (scan A's result contains scan B's findings, or vice
 * versa). Three DIFFERENTLY-configured fixture servers running concurrently
 * is what actually exercises that: if state leaked, at least one result
 * would show a finding profile that doesn't match its own server.
 */
describe("concurrency: concurrent scans never cross-contaminate (spec #31)", () => {
  const servers: FixtureServer[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => s.close()));
  });

  async function scanFixture(headers: Record<string, string>) {
    const server = await startHttpServer((_req, res) => {
      res.writeHead(200, headers);
      res.end("ok");
    });
    servers.push(server);

    const target = normalizeTarget(server.origin);
    return async () => {
      const observations = await collectObservations(target, DEFAULT_LIMITS, {
        allowedTestOrigins: new Set([server.hostPort])
      });
      const { findings } = runRuleset(target, observations);
      return { server, findings };
    };
  }

  it("30 concurrent scans against 3 distinct configurations each see ONLY their own server's findings", async () => {
    // A: fully hardened - should have zero findings from any header rule.
    const runA = await scanFixture({
      "strict-transport-security": "max-age=31536000; includeSubDomains",
      "x-content-type-options": "nosniff",
      "referrer-policy": "strict-origin-when-cross-origin",
      // object-src/base-uri/form-action added alongside WEB-CSP-002/
      // WEB-CSP-003 (V1.2.6) - see scan-integration.test.ts's identical
      // comment and CHANGELOG.md's V1.2.6 entry.
      "content-security-policy": "default-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'self'; form-action 'self'",
      "permissions-policy": "geolocation=()",
      "cross-origin-resource-policy": "same-origin",
      "cross-origin-opener-policy": "same-origin",
      "cross-origin-embedder-policy": "require-corp"
    });
    // B: CSP missing only.
    const runB = await scanFixture({
      "strict-transport-security": "max-age=31536000; includeSubDomains",
      "x-content-type-options": "nosniff",
      "referrer-policy": "strict-origin-when-cross-origin",
      "permissions-policy": "geolocation=()"
    });
    // C: nothing set at all - every header-based rule should fire.
    const runC = await scanFixture({});

    const rounds = 10;
    const allRuns = [
      ...Array.from({ length: rounds }, () => ({ tag: "A" as const, run: runA })),
      ...Array.from({ length: rounds }, () => ({ tag: "B" as const, run: runB })),
      ...Array.from({ length: rounds }, () => ({ tag: "C" as const, run: runC }))
    ];
    // Shuffle-ish interleaving: run every scan concurrently via Promise.all,
    // not sequentially per tag, so A/B/C acquisitions genuinely overlap.
    const results = await Promise.all(allRuns.map(({ run }) => run()));

    const tagged = results.map((r, i) => ({ tag: allRuns[i]!.tag, ruleIds: r.findings.map((f) => f.ruleId).sort() }));

    // All three fixtures are plain-HTTP servers that never upgrade to HTTPS,
    // so WEB-HTTPS-001 fires identically for every one of them (and
    // WEB-HSTS-001/TLS-CERT-001 are NOT_APPLICABLE for all three, regardless
    // of headers set) - that's a fact about the fixtures, not what this test
    // is actually probing, which is cross-contamination between concurrent
    // scans of DIFFERENT origins.
    for (const { tag, ruleIds } of tagged) {
      if (tag === "A") {
        expect(ruleIds).toEqual(["WEB-HTTPS-001"]);
      } else if (tag === "B") {
        // B has no CSP at all, so both "CSP missing" and "no frame
        // protection" (no XFO, no CSP frame-ancestors) fire, plus the 3
        // cross-origin-isolation headers it also never sets (V1.2.2-4).
        expect(ruleIds).toEqual(
          ["WEB-COEP-001", "WEB-COOP-001", "WEB-CORP-001", "WEB-CSP-001", "WEB-FRAME-001", "WEB-HTTPS-001"].sort()
        );
      } else {
        expect(ruleIds).toEqual(
          [
            "WEB-COEP-001",
            "WEB-COOP-001",
            "WEB-CORP-001",
            "WEB-CSP-001",
            "WEB-FRAME-001",
            "WEB-HTTPS-001",
            "WEB-NOSNIFF-001",
            "WEB-PERMISSIONS-001",
            "WEB-REFERRER-001"
          ].sort()
        );
      }
    }
  });

  it("collectObservations run concurrently for the SAME target twice returns two independently-correct results, not a shared/aliased object", async () => {
    const server = await startHttpServer((_req, res) => {
      res.writeHead(200, { "content-security-policy": "default-src 'self'" });
      res.end("ok");
    });
    servers.push(server);
    const target = normalizeTarget(server.origin);
    const options = { allowedTestOrigins: new Set([server.hostPort]) };

    const [first, second] = await Promise.all([
      collectObservations(target, DEFAULT_LIMITS, options),
      collectObservations(target, DEFAULT_LIMITS, options)
    ]);

    expect(first).toEqual(second);
    // Genuinely two separate objects, not the same reference reused across
    // calls (which would be a symptom of accidental module-level caching).
    expect(first).not.toBe(second);
    expect(first.http).not.toBe(second.http);
  });
});
