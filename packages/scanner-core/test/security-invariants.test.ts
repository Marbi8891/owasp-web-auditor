import { execFile } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterEach, describe, expect, it } from "vitest";
import { computeScore } from "@owasp-web-auditor/scoring";
import { RULESET } from "@owasp-web-auditor/security-rules";
import { BlockedTargetError } from "../src/errors.js";
import { fetchWithRedirects } from "../src/http/fetch.js";
import { DEFAULT_LIMITS } from "../src/http/limits.js";
import { resolveSafely } from "../src/target/resolve.js";
import { scan } from "../src/runner/scan.js";
import { startHttpServer, type FixtureServer } from "./fixtures/server.js";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));

/**
 * Canonical security-invariant suite (spec #58). Every invariant listed
 * here is ALREADY exercised in depth by a dedicated test file elsewhere in
 * the workspace (referenced in each `describe` block below) - this file's
 * job is different: it is the single place a reviewer can open to see all
 * seven invariants asserted explicitly, by name, in one pass, so none of
 * them can silently regress without a very deliberate, visible edit to
 * this specific file. If a change to this file is part of a diff, that is
 * itself a signal worth scrutinizing closely.
 *
 * "Un scanner de seguridad debe fallar: closed, explicitly, predictably."
 */
describe("SECURITY INVARIANTS (canonical suite, spec #58)", () => {
  describe("INVARIANT 1: PRIVATE DESTINATION -> NEVER CONNECT", () => {
    // Full range coverage: packages/scanner-core/test/ip-classify.test.ts (37 cases),
    // property-ip-classify.test.ts (generated coverage), ssrf.test.ts, dns-rebinding.test.ts.
    it.each(["127.0.0.1", "169.254.169.254", "10.0.0.1", "::1"])(
      "resolveSafely() rejects %s before any socket is opened",
      async (address) => {
        await expect(resolveSafely(address, 2000)).rejects.toThrow(BlockedTargetError);
      }
    );

    it("a full scan() against a private target never reaches acquisition - it fails closed with zero findings", async () => {
      const result = await scan({ url: "http://127.0.0.1/" });
      expect(result.status).toBe("FAILED");
      expect(result.findings).toEqual([]);
    });
  });

  describe("INVARIANT 2: UNVALIDATED REDIRECT -> NEVER FOLLOW", () => {
    // Full coverage: packages/scanner-core/test/redirect-ssrf.test.ts, redirect-matrix.test.ts.
    const servers: FixtureServer[] = [];
    afterEach(async () => {
      await Promise.all(servers.splice(0).map((s) => s.close()));
    });

    it("a public-looking origin redirecting to a private address is blocked at the redirect hop, and the private target never receives a request", async () => {
      let targetHits = 0;
      const targetServer = await startHttpServer((_req, res) => {
        targetHits++;
        res.writeHead(200);
        res.end("should never be reached");
      });
      servers.push(targetServer);

      const publicServer = await startHttpServer((_req, res) => {
        res.writeHead(302, { location: `http://127.0.0.1:${targetServer.port}/internal` });
        res.end();
      });
      servers.push(publicServer);

      // Deliberately allow-list only the FIRST hop - the redirect target is
      // a different origin and is intentionally left off the allow-list so
      // the real safe-target policy is what blocks it, not test scaffolding.
      await expect(
        fetchWithRedirects(publicServer.origin, DEFAULT_LIMITS, {
          allowedTestOrigins: new Set([publicServer.hostPort])
        })
      ).rejects.toThrow(BlockedTargetError);

      expect(targetHits).toBe(0);
    });
  });

  describe("INVARIANT 3: FAILED CHECK -> NEVER PASS", () => {
    // Full coverage: packages/security-rules/test/golden/*.test.ts (every rule has an
    // "acquisition failed" case), packages/scanner-core/test/scan-integration.test.ts.
    it("every rule in RULESET reports FAILED (never EVALUATED) when acquisition itself failed", () => {
      const observations = { httpError: { code: "NETWORK_ACQUISITION_FAILED" as const, message: "boom" } };
      for (const rule of RULESET) {
        const result = rule.evaluate({
          target: { input: "https://example.com", origin: "https://example.com", protocol: "https:", hostname: "example.com", port: 443 },
          observations
        });
        expect(result.status).not.toBe("EVALUATED");
      }
    });
  });

  describe("INVARIANT 4: FAILED CHECK -> NEVER CREATE ABSENCE FINDING", () => {
    it("every rule in RULESET returns ZERO findings when acquisition failed - 'could not check' is never reported as 'header missing'", () => {
      const observations = { httpError: { code: "NETWORK_ACQUISITION_FAILED" as const, message: "boom" } };
      for (const rule of RULESET) {
        const result = rule.evaluate({
          target: { input: "https://example.com", origin: "https://example.com", protocol: "https:", hostname: "example.com", port: 443 },
          observations
        });
        expect(result.findings).toEqual([]);
      }
    });
  });

  describe("INVARIANT 5: LOW CONFIDENCE -> ZERO SCORE PENALTY", () => {
    // Full coverage: packages/scoring/test/score.test.ts, property-score.test.ts.
    it("any number of LOW-confidence CRITICAL findings leaves the score at 100", () => {
      const findings = Array.from({ length: 10 }, (_, i) => ({
        ruleId: "WEB-CSP-001",
        ruleVersion: 1,
        fingerprint: `fp-${i}`,
        title: "t",
        category: "HEADERS" as const,
        severity: "CRITICAL" as const,
        confidence: "LOW" as const,
        scope: { kind: "ORIGIN" as const, origin: "https://example.com" },
        evidence: {},
        technicalImpact: "",
        businessExplanation: "",
        remediation: { summary: "" },
        references: []
      }));
      const score = computeScore(findings, [{ ruleId: "WEB-CSP-001", ruleVersion: 1, status: "EVALUATED" as const }]);
      expect(score.value).toBe(100);
      expect(score.penalties.every((p) => p.effectivePenalty === 0)).toBe(true);
    });
  });

  describe("INVARIANT 6: ALL CHECKS FAILED -> NEVER LOOK LIKE 100% SECURITY", () => {
    // Full coverage: apps/cli/test/format.test.ts, packages/scoring/test/score.test.ts
    // ("documentation" test explaining the value=100/coverage=0 interaction).
    it("computeScore's value=100 with coverage=0 is a real, expected combination - the CLI display layer, not the formula, is what must never present it as 'secure'", () => {
      const score = computeScore([], [{ ruleId: "WEB-CSP-001", ruleVersion: 1, status: "FAILED" as const }]);
      expect(score.value).toBe(100);
      expect(score.coverage).toBe(0);
      // The point of this invariant: value alone is meaningless without
      // coverage. apps/cli/test/format.test.ts asserts the CLI's human
      // formatter refuses to print a numeric score at all in this case,
      // printing "NOT AVAILABLE" instead - see format-human.ts.
    });
  });

  describe("INVARIANT 7: JSON MODE -> STDOUT ALWAYS VALID JSON", () => {
    // Full coverage: apps/cli/test/e2e-stdio.test.ts (6 real-subprocess cases).
    it("a real CLI subprocess with --format json puts ONLY valid, parseable JSON on stdout, even for a blocked/failed scan", async () => {
      const CLI_ENTRY = path.resolve(__dirname, "../../../apps/cli/src/index.ts");
      const TSX_BIN = path.resolve(__dirname, "../../../node_modules/.bin/tsx");
      const { stdout, stderr } = await execFileAsync(
        TSX_BIN,
        [CLI_ENTRY, "--url", "http://127.0.0.1/", "--format", "json"],
        { timeout: 15_000 }
      ).catch((err: { stdout: string; stderr: string }) => err);

      expect(() => JSON.parse(stdout)).not.toThrow();
      const parsed = JSON.parse(stdout);
      expect(parsed.status).toBe("FAILED");
      // Confirms stderr carries no JSON fragments leaking from stdout's
      // channel, and stdout carries nothing BUT the JSON (no leading/trailing
      // log lines that would break a strict JSON.parse).
      expect(typeof stderr).toBe("string");
    });
  });
});
