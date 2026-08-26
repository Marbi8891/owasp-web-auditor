# Current State Audit

Performed at the V1.1 -> V1.2 transition point, and updated after each
V1.2 subphase since, per the project's own rule that no new-feature phase
starts until the current one is certified green. Most recently updated
after V1.2.8 (redirect quality) and the V1.2 GATE regression pass -
**all of V1.2 is now complete and certified.**

## Gate results (re-verified at time of writing)

```
git branch --show-current   -> main
git status --short          -> (clean; 19 commits ahead of the V1 baseline)
pnpm run lint                -> PASS (no output = no violations)
pnpm run typecheck            -> PASS (5/5 packages)
pnpm test                    -> PASS (49 test files, 437 tests)
pnpm run build                 -> PASS (5/5 packages)
```

## Existing rules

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
| WEB-COOKIES-001 | HEADERS | LOW/MEDIUM, graded per cookie (V1.2.1) |
| WEB-CORP-001 | HEADERS | INFO/LOW, graded (V1.2.2) |
| WEB-COOP-001 | HEADERS | INFO/LOW, graded (V1.2.3) |
| WEB-COEP-001 | HEADERS | INFO/LOW, graded (V1.2.4) |
| WEB-CORS-001 | HEADERS | LOW (V1.2.5, passive-only) |
| WEB-CSP-002 | HEADERS | MEDIUM (V1.2.6, NOT_APPLICABLE when no CSP) |
| WEB-CSP-003 | HEADERS | LOW (V1.2.6, NOT_APPLICABLE when no CSP) |
| WEB-HSTS-002 | TRANSPORT | LOW/INFO, graded (V1.2.7, NOT_APPLICABLE when no valid HSTS) |
| WEB-REDIRECT-001 | TRANSPORT | HIGH/INFO, graded (V1.2.8) |

17 rules (up from V1's 8; within the roadmap's own 40-60 target range for
the eventual full V2.0 ruleset). The original 8's behavior is unchanged
byte-for-byte, aside from the V1.1 Referrer-Policy bug fix (a documented
correction to match the real spec, not a policy change) - re-verified as
part of the V1.2 GATE below. WEB-CSP-001 and WEB-HSTS-001 are also both
unchanged - each deep-analysis pass got a new, stable ID rather than being
folded into the existing one. `RULESET_VERSION` is `1.2.4`; `scoringVersion`
is untouched by any V1.2 addition - only the ruleset grew, not the scoring
formula.

## Existing contracts

`packages/contracts` defines `ScanTarget`, `ScanObservations`,
`HttpObservation` (now includes `cookies: CookieObservation[]`, added
V1.2.1), `CookieObservation`, `TlsCertificateObservation`,
`RedirectObservation`, `Finding`, `FindingScope`, `Evidence`,
`CheckEvaluation`, `ScanResult`, `ScanStatus`, `SecurityRule`,
`RuleContext`, `RuleResult`, `SecurityScore`. `HttpObservation`/
`ScanObservations` are internal-only (never serialized into the public
`ScanResult` JSON contract), so adding a required field to `HttpObservation`
in V1.2.1 was not a breaking change to any consumer-facing contract. Every
V1.2 rule after that (CORP/COOP/COEP, CORS, the CSP pair, HSTS deep, and
redirect quality) introduced NO new contract type at all - all of them
read facts already captured by existing `HttpObservation` fields
(`headers`, `redirects`) via new internal parsers/helpers, never a new
acquisition primitive.

## Existing security controls

SSRF-safe target resolution, DNS-rebinding-safe pinned connections,
redirect-chain re-validation, centralized network limits, credential/token
header redaction, `AbortSignal` cancellation, atomic `--output` writes
(all V1.1), plus a documented, narrow, deliberate exception for cookie
*structure* (never value) since V1.2.1 - see `docs/SECURITY_MODEL.md` and
`docs/DATA_HANDLING.md`. Every V1.2 rule after cookies makes no additional
request and sends no additional header of its own - all are pure reads of
the existing single-request acquisition (or, for WEB-REDIRECT-001, the
existing redirect-chain trace), introducing no new network surface across
the entire V1.2 phase.

## Test counts

- V1.0 baseline: ~92 test cases, 17 files.
- V1.1: 333 test cases, 37 files.
- V1.2.1-V1.2.4: 375 test cases, 43 files.
- V1.2.5: 386 test cases, 44 files.
- V1.2.6: 413 test cases, 47 files.
- V1.2.7: 425 test cases, 48 files.
- V1.2.8 (current, V1.2 complete): 437 test cases, 49 files - adds
  WEB-REDIRECT-001 golden tests (12).

## Existing docs

`README.md`, `docs/SCANNER.md`, `docs/SECURITY_MODEL.md`,
`docs/HARDENING_REVIEW.md`, `docs/DEPENDENCY_AUDIT.md`,
`docs/DATA_HANDLING.md`, `docs/PERFORMANCE_BASELINE.md`,
`docs/BACKLOG.md`, `CHANGELOG.md`, `docs/releases/V1_1_REPORT.md`,
`docs/releases/V1_2_REPORT.md` (new - the V1.2 GATE completion report),
this file - all updated through the V1.2 GATE.

## V1.2 GATE (regression pass, performed at time of writing)

Per the roadmap's own requirement before V1.3 may begin: confirmed the
original V1 findings are unchanged except where intentional/versioned/
documented/tested.

- All 8 original rule IDs (`WEB-HTTPS-001`, `TLS-CERT-001`, `WEB-HSTS-001`,
  `WEB-CSP-001`, `WEB-NOSNIFF-001`, `WEB-REFERRER-001`,
  `WEB-PERMISSIONS-001`, `WEB-FRAME-001`) have unmodified `evaluate()` logic
  since V1.1 - confirmed by inspecting each file's git history across every
  V1.2 commit: none were touched except `headers/hsts.ts`, which only
  gained two NEW exports (`parseMaxAge` now exported, `hasHstsDirective`
  added) for WEB-HSTS-002 to reuse - `WEB-HSTS-001`'s own `evaluate()` body
  is byte-for-byte identical to before V1.2.
- Every golden-fixture "diff" introduced across V1.2 was deliberate and is
  individually documented in `CHANGELOG.md` under its own subphase heading
  (V1.2.2-V1.2.4's 3 new headers on the "well-configured" fixtures;
  V1.2.6's `object-src`/`base-uri`/`form-action` additions to the same
  fixtures) - none were silent.
- Two subphases (V1.2.5 CORS, V1.2.7 HSTS deep, V1.2.8 redirect quality)
  produced ZERO golden-fixture drift at all, confirmed and documented in
  each subphase's own `CHANGELOG.md` entry.
- `security-invariants.test.ts`'s 7 canonical invariants (private
  destination never connects, redirect to private IP never followed,
  failed check never passes, failed check never becomes an absence finding,
  LOW confidence never penalizes score, all-checks-failed never looks
  secure, JSON output always valid) all still pass unmodified - the suite
  iterates `RULESET` generically, so it exercised all 17 rules without
  needing any changes across the entire V1.2 phase.
- `determinism.test.ts`'s rule-count assertion
  (`expect(evaluations).toHaveLength(RULESET.length)`) and
  `security-invariants.test.ts` both scale automatically with the
  ruleset - neither needed touching once, across 8 subphases, which is
  itself evidence the "don't hardcode the rule count" hardening decision
  from V1.1 paid for itself.
- No SSRF/DNS-rebinding/redirect-safety regression: every new V1.2 rule
  reads already-collected `HttpObservation` fields (`headers`,
  `redirects`) - none added a new network primitive, none touched
  `scanner-core/target`, `scanner-core/http/fetch.ts`'s safety logic, or
  the pinned-connection resolver. Confirmed by inspecting every V1.2 diff:
  all new code lives under `packages/security-rules/`, never
  `packages/scanner-core/src/{target,http}/`.
- `RULESET_VERSION` progression `1.0.0 -> 1.1.0 -> 1.2.0 -> 1.2.1 -> 1.2.2
  -> 1.2.3 -> 1.2.4` is monotonic and each bump is individually documented
  in `CHANGELOG.md`; `scoringVersion` was never touched across all of
  V1.2 - only the ruleset grew, the scoring formula did not change.

**Conclusion: V1.2 GATE PASSED.** No regression found; V1.3 may begin.

## CURRENT_VERSION

**V1.2 (through V1.2.8), certified green and gated.** All gates pass
(437/437 tests). This is the first version boundary (not just subphase)
checkpoint since V1.1.

## NEXT_VERSION

**V1.3 - TLS/PKI**: protocol version negotiation (TLS 1.0-1.3), cipher
suite classification, certificate chain depth, key algorithm/size, ALPN
observation. This is where the roadmap moves into a genuinely new
subsystem rather than incremental header-rule additions - every new TLS
handshake added must reuse the exact same Safe Target Policy /
pinned-connection primitives as the existing certificate inspector
(`packages/scanner-core/src/tls/`), never a parallel `tls.connect()` call
that bypasses them. Not started.

## BLOCKERS

None technical. All of V1.2 (8 subphases, 9 new rules, zero regressions,
zero SSRF/safety-surface changes) is now complete and gated. V1.3 is a
larger, structurally different undertaking than any single V1.2 subphase -
it involves new TLS handshake logic, not just new header-parsing rules -
and is exactly the kind of "genuinely new subsystem" boundary the roadmap
itself calls out as worth a deliberate, separately-scoped pass rather than
folding into the same continuous run as V1.2's incremental rule additions.
Recommended: treat the V1.2 GATE's completion as the checkpoint to pause
at and confirm direction before starting V1.3's TLS/PKI work.
