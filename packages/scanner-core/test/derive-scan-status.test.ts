import { describe, expect, it } from "vitest";
import type { CheckEvaluation } from "@owasp-web-auditor/contracts";
import { deriveScanStatus } from "../src/runner/scan.js";

function evals(statuses: CheckEvaluation["status"][]): CheckEvaluation[] {
  return statuses.map((status) => ({ ruleId: "TEST-000", ruleVersion: 1, status }));
}

describe("deriveScanStatus", () => {
  it("is COMPLETED when every evaluation is EVALUATED", () => {
    expect(deriveScanStatus(evals(["EVALUATED", "EVALUATED"]))).toBe("COMPLETED");
  });

  it("is COMPLETED when EVALUATED and NOT_APPLICABLE mix, with nothing failed", () => {
    expect(deriveScanStatus(evals(["EVALUATED", "NOT_APPLICABLE"]))).toBe("COMPLETED");
  });

  it("is PARTIAL when some evaluations are genuinely EVALUATED and others FAILED", () => {
    expect(deriveScanStatus(evals(["EVALUATED", "FAILED"]))).toBe("PARTIAL");
  });

  it("is FAILED when every evaluation is FAILED or UNKNOWN", () => {
    expect(deriveScanStatus(evals(["FAILED", "UNKNOWN", "FAILED"]))).toBe("FAILED");
  });

  /**
   * REGRESSION (found during V1.4.1, DNS-CAA-001 - see this function's own
   * doc comment and scoring/coverage.ts's matching guard). Before this
   * guard existed, this exact evaluation shape - one NOT_APPLICABLE
   * decided purely from `target.hostname` syntax, with every other rule
   * FAILED because acquisition never happened at all - produced overall
   * "PARTIAL", which broke the "a scan against a private/blocked target
   * fails closed as FAILED" invariant (docs/SECURITY_MODEL.md,
   * security-invariants.test.ts's INVARIANT 1) and silently changed the
   * CLI's exit code for a blocked target from 3 (scanner failure) to 0
   * (scan succeeded) - apps/cli/src/index.ts's documented exit-code
   * contract. This is the scenario a fully-blocked scan against a bare IP
   * literal target produces once the ruleset contains ANY rule whose
   * NOT_APPLICABLE does not require an observation to exist first.
   */
  it("REGRESSION GUARD: stays FAILED when the only conclusive result is a target-shape-only NOT_APPLICABLE and nothing else could be evaluated", () => {
    const allFailedPlusOneNotApplicable = evals([
      "FAILED",
      "FAILED",
      "FAILED",
      "NOT_APPLICABLE", // e.g. DNS-CAA-001 against a bare IP literal target
      "FAILED",
      "UNKNOWN"
    ]);
    expect(deriveScanStatus(allFailedPlusOneNotApplicable)).toBe("FAILED");
  });

  it("REGRESSION GUARD: an all-NOT_APPLICABLE evaluation set (no FAILED either) still resolves to FAILED without a genuine evaluation", () => {
    expect(deriveScanStatus(evals(["NOT_APPLICABLE", "NOT_APPLICABLE"]))).toBe("FAILED");
  });

  it("a single genuine PARTIAL evaluation is enough to let a co-occurring NOT_APPLICABLE contribute to a non-FAILED status", () => {
    expect(deriveScanStatus(evals(["PARTIAL", "NOT_APPLICABLE", "FAILED"]))).toBe("PARTIAL");
  });
});
