import type { CheckEvaluation } from "@owasp-web-auditor/contracts";

/**
 * Fraction (0..1) of the expected ruleset that could actually be assessed.
 * EVALUATED, PARTIAL, and NOT_APPLICABLE all count as "covered": in each of
 * those cases the scanner successfully reached a conclusion about that
 * check (including the legitimate conclusion "this check does not apply
 * here"). Only FAILED/UNKNOWN - genuine acquisition failures - reduce
 * coverage, because those represent checks we simply could not assess.
 *
 * GUARD (added V1.4.1, see DNS-CAA-001): NOT_APPLICABLE only counts toward
 * coverage when at least one OTHER check reached a genuine EVALUATED/PARTIAL
 * conclusion somewhere in the same scan. Before V1.4.1 this guard was
 * never reachable - every rule's NOT_APPLICABLE branch required an
 * observation (`http`, `tls`) to exist first, so a target that was blocked
 * or entirely unreachable could never produce ANY NOT_APPLICABLE result
 * either (see docs/SECURITY_MODEL.md's fails-closed invariant). DNS-CAA-001
 * is the first rule whose NOT_APPLICABLE is decided purely from
 * `target.hostname`'s syntax (a bare IP literal can never have a CAA
 * record, independent of whether acquisition succeeded) - without this
 * guard, a fully-blocked scan against an IP-literal target (private IP,
 * SSRF-blocked) would report nonzero coverage and a bare numeric score from
 * that single, acquisition-independent NOT_APPLICABLE alone, which is
 * exactly the "looks like something was checked when nothing was" outcome
 * spec #25's zero-coverage safeguard exists to prevent. A NOT_APPLICABLE
 * that sits alongside at least one real EVALUATED/PARTIAL conclusion is
 * unaffected by this guard - that combination already means genuine
 * acquisition happened for this scan.
 */
export function computeCoverage(evaluations: CheckEvaluation[]): number {
  if (evaluations.length === 0) return 0;
  const hasGenuineEvaluation = evaluations.some((e) => e.status === "EVALUATED" || e.status === "PARTIAL");
  if (!hasGenuineEvaluation) return 0;
  const covered = evaluations.filter(
    (e) => e.status === "EVALUATED" || e.status === "PARTIAL" || e.status === "NOT_APPLICABLE"
  ).length;
  return covered / evaluations.length;
}
