# Current State Audit

Performed at the V1.1 -> V1.2 transition point, per the project's own rule
that no new-feature phase starts until the current one is certified green.

## Gate results (re-verified at time of writing)

```
git branch --show-current   -> main
git status --short          -> (clean; 12 commits ahead of the V1 baseline)
pnpm run lint                -> PASS (no output = no violations)
pnpm run typecheck            -> PASS (5/5 packages)
pnpm test                    -> PASS (37 test files, 333 tests)
pnpm run build                 -> PASS (5/5 packages)
```

## Existing rules (unchanged in count/identity since V1.0)

| Rule ID | Category | Severity |
|---|---|---|
| WEB-HTTPS-001 | TRANSPORT | HIGH |
| TLS-CERT-001 | TLS | HIGH (graded) |
| WEB-HSTS-001 | TRANSPORT | MEDIUM (graded) |
| WEB-CSP-001 | HEADERS | MEDIUM |
| WEB-NOSNIFF-001 | HEADERS | LOW |
| WEB-REFERRER-001 | HEADERS | LOW (internal logic corrected in V1.1, contract unchanged) |
| WEB-PERMISSIONS-001 | HEADERS | INFO |
| WEB-FRAME-001 | HEADERS | MEDIUM |

Exactly 8. No 9th rule was added during V1.1, per explicit constraint.

## Existing contracts

`packages/contracts` defines `ScanTarget`, `ScanObservations`,
`HttpObservation`, `TlsCertificateObservation`, `RedirectObservation`,
`Finding`, `FindingScope`, `Evidence`, `CheckEvaluation`, `ScanResult`,
`ScanStatus`, `SecurityRule`, `RuleContext`, `RuleResult`, `SecurityScore`.
None of these shapes changed during V1.1 - hardening added new *internal*
options (`signal?`, `now?`) to functions, never new required fields to a
public contract type, so no contract-versioning decision was triggered.

## Existing security controls

SSRF-safe target resolution (IANA range blocklist + transition-mechanism
unwrapping), DNS-rebinding-safe pinned connections, redirect-chain
re-validation on every hop, centralized network limits
(connect/read/total/DNS timeouts, max redirects, max response bytes),
credential/token header redaction (expanded in V1.1), `AbortSignal`
cancellation (added in V1.1), atomic `--output` writes (added in V1.1).
Full detail: `docs/SECURITY_MODEL.md`.

## Test counts

- V1.0 baseline: ~92 test cases, 17 files.
- V1.1 (current): 333 test cases, 37 files - adversarial SSRF/DNS/redirect
  tests, TLS certificate edge cases, cancellation tests, resource-exhaustion
  and concurrency tests, determinism tests, header-dedup proof, expanded
  golden-rule edge cases, redaction tests, property-based tests (IP
  classification, score bounds, fingerprint determinism), fuzz tests (URL
  parser, header/policy parsers), an external-consumer package-exports
  test, and a canonical 7-invariant security suite.

## Existing docs

`README.md`, `docs/SCANNER.md`, `docs/SECURITY_MODEL.md` (both updated in
V1.1), plus new in V1.1: `docs/HARDENING_REVIEW.md`,
`docs/DEPENDENCY_AUDIT.md`, `docs/DATA_HANDLING.md`,
`docs/PERFORMANCE_BASELINE.md`, `docs/BACKLOG.md`, `CHANGELOG.md`,
`docs/releases/V1_1_REPORT.md`, this file.

## CURRENT_VERSION

**V1.1, certified green.** All gates pass, all 7 canonical security
invariants hold (`packages/scanner-core/test/security-invariants.test.ts`),
a real-network manual smoke test against `example.com`, `www.google.com`,
a non-existent domain, and a blocked loopback target all produced correct,
honest output (see `docs/releases/V1_1_REPORT.md`).

## NEXT_VERSION

**V1.2.1 - Cookies**, the first subphase of V1.2 (Web/Browser Posture
Expansion). Per the project's own micro-gate rule, only this one subphase
starts next - not all of V1.2 at once. Workflow: `CookieObservation`
contract -> observation wiring -> fixtures -> rule -> golden tests ->
scoring integration (automatic, since scoring already consumes any
`Finding`) -> CLI output (automatic, same reason) -> full regression ->
commit.

## BLOCKERS

None. No unresolved security regression, no data-loss risk, no pending
architectural decision, no dependency replacement under consideration.
Clear to proceed to V1.2.1 automatically, per the project's own rule that
normal subphases don't require a stop-and-ask when tests are green and the
architecture is unchanged.
