# Current State Audit

Performed at the V1.1 -> V1.2 transition point, and updated after each
V1.2 subphase since, per the project's own rule that no new-feature phase
starts until the current one is certified green. Most recently updated
after V1.4.1 (DNS-CAA-001) - the first V1.4 (DNS posture) subphase,
following V1.3's closure at its V1.3.1 scope (`TLS-KEY-001` only, by
direct instruction - see `docs/releases/V1_3_REPORT.md`).

## Gate results (re-verified at time of writing)

```
git branch --show-current   -> main
git status --short          -> (clean; 21 commits ahead of the V1 baseline)
pnpm run lint                -> PASS (no output = no violations)
pnpm run typecheck            -> PASS (5/5 packages)
pnpm test                    -> PASS (55 test files, 492 tests)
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
| TLS-KEY-001 | TLS | HIGH, graded, only when key algorithm positively identified (V1.3.1) |
| DNS-CAA-001 | DNS | LOW, NOT_APPLICABLE for bare IP literal targets (V1.4.1) |

19 rules (up from V1's 8; within the roadmap's own 40-60 target range for
the eventual full V2.0 ruleset). The original 8's behavior is unchanged
byte-for-byte, aside from the V1.1 Referrer-Policy bug fix (a documented
correction to match the real spec, not a policy change) - re-verified as
part of the V1.2 GATE below. WEB-CSP-001 and WEB-HSTS-001 are also both
unchanged - each deep-analysis pass got a new, stable ID rather than being
folded into the existing one. `RULESET_VERSION` is `1.3.0`; `scoringVersion`
is untouched by any V1.2 or V1.3.1 addition - only the ruleset grew, not
the scoring formula.

## Existing contracts

`packages/contracts` defines `ScanTarget`, `ScanObservations`,
`HttpObservation` (now includes `cookies: CookieObservation[]`, added
V1.2.1), `CookieObservation`, `TlsCertificateObservation` (gained
`protocol`/`cipherName`/`cipherStandardName`/`alpnProtocol`/`keyType`/
`keyBits` in V1.3.1, plus the new `TlsKeyType` union), `RedirectObservation`,
`Finding`, `FindingScope`, `Evidence`, `CheckEvaluation`, `ScanResult`,
`ScanStatus`, `SecurityRule`, `RuleContext`, `RuleResult`, `SecurityScore`.
`HttpObservation`/`TlsCertificateObservation`/`ScanObservations` are
internal-only (never serialized into the public `ScanResult` JSON
contract), so adding fields to either in V1.2.1 or V1.3.1 was not a
breaking change to any consumer-facing contract. Every V1.2 rule after
cookies (CORP/COOP/COEP, CORS, the CSP pair, HSTS deep, and redirect
quality) introduced NO new contract type at all - all of them read facts
already captured by existing `HttpObservation` fields (`headers`,
`redirects`) via new internal parsers/helpers, never a new acquisition
primitive. V1.3.1 is the first phase since V1.2.1 to extend a contract
type again, and the first ever to extend `TlsCertificateObservation`.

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
the entire V1.2 phase. V1.3.1's TLS observation extension reuses the exact
same already-established TLS socket TLS-CERT-001 already inspects - no new
`tls.connect()` call, no change to `minVersion`/`ciphers`/target resolution;
the only connection-option change is adding `ALPNProtocols` (purely
observational - does not alter which certificate is served or which
cipher/protocol is negotiated).

## Test counts

- V1.0 baseline: ~92 test cases, 17 files.
- V1.1: 333 test cases, 37 files.
- V1.2.1-V1.2.4: 375 test cases, 43 files.
- V1.2.5: 386 test cases, 44 files.
- V1.2.6: 413 test cases, 47 files.
- V1.2.7: 425 test cases, 48 files.
- V1.2.8 (V1.2 complete): 437 test cases, 49 files - adds
  WEB-REDIRECT-001 golden tests (12).
- V1.3.1 (current): 452 test cases, 50 files - adds TLS-KEY-001 golden
  tests (15).

## Existing docs

`README.md`, `docs/SCANNER.md`, `docs/SECURITY_MODEL.md`,
`docs/HARDENING_REVIEW.md`, `docs/DEPENDENCY_AUDIT.md`,
`docs/DATA_HANDLING.md`, `docs/PERFORMANCE_BASELINE.md`,
`docs/BACKLOG.md`, `CHANGELOG.md`, `docs/releases/V1_1_REPORT.md`,
`docs/releases/V1_2_REPORT.md` (the V1.2 GATE completion report),
this file - all updated through V1.3.1.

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

## V1.3.1 (TLS certificate key strength, performed at time of writing)

The first V1.3 subphase. Followed the same CONTRACT -> OBSERVATION ->
FIXTURE -> RULE -> FINDING -> SCORING -> OUTPUT -> DOCUMENTATION sequence
as every V1.2 subphase, plus one extra up-front step this phase's
"genuinely new subsystem" status called for: verifying, against this
runtime's actual `tls.DEFAULT_CIPHERS` and the existing `tls.connect()`
call's options, which TLS-layer facts could and could not be defensibly
graded yet - see `packages/security-rules/src/tls/key-strength.ts`'s doc
comment for the full reasoning that produced TLS-KEY-001 as the one rule
implemented, with protocol-version grading, cipher-suite grading, and
chain-depth analysis all deliberately deferred (`docs/BACKLOG.md`).

- Zero rule files from V1.1/V1.2 were touched - `git status --short` before
  this subphase's commit shows exactly `packages/contracts/src/observation.ts`,
  `packages/scanner-core/src/tls/inspect.ts`, and
  `packages/security-rules/src/index.ts` modified, plus two new files
  (`tls/key-strength.ts`, its golden test) and a `docs/BACKLOG.md` update -
  no existing `evaluate()` body changed.
- The one connection-option change (`ALPNProtocols` added to
  `tls.connect()`) was verified not to alter certificate selection or
  cipher/protocol negotiation - it only makes `socket.alpnProtocol`
  populated when the server participates in ALPN; existing TLS-hardening
  and integration tests exercising real handshakes
  (`tls-hardening.test.ts`, `scan-integration.test.ts`,
  `concurrency.test.ts`, `determinism.test.ts`, `cancellation.test.ts`,
  `resource-exhaustion.test.ts`) all still pass unmodified.
- No golden-fixture drift: the shared self-signed fixture certificate is
  generated at `rsa:2048`, exactly at TLS-KEY-001's own minimum, so
  `scan-integration.test.ts`'s "well-configured HTTPS" fixture still
  produces zero findings - confirmed by rerunning the full suite, not
  assumed.
- `security-invariants.test.ts` and `determinism.test.ts`'s
  `RULESET.length`-based assertions scaled automatically to 18 rules with
  no changes needed, same as every V1.2 subphase.
- No SSRF/DNS-rebinding/redirect-safety regression: the only file touched
  under `packages/scanner-core/src/` was `tls/inspect.ts`, and only to add
  read-only observation of fields Node already exposes on the
  already-established socket/certificate - no new network primitive, no
  change to target resolution, pinning, or the TLS client's negotiation
  settings (`minVersion`/`ciphers` remain unset, i.e. still Node's secure
  defaults).
- `RULESET_VERSION` bumped `1.2.4` -> `1.3.0` (1 rule added), documented in
  `CHANGELOG.md`; `scoringVersion` untouched.

**Conclusion: V1.3.1 verified green.** 452/452 tests, no regression found.

## V1.3 CLOSED (by direct instruction, at V1.3.1 scope)

V1.3 is closed with exactly one subphase shipped (`TLS-KEY-001`,
V1.3.1) rather than continuing to scope its three remaining flat-list
items. This is a deliberate scope decision, not an incomplete phase left
dangling: each of the three deferred items (protocol-version grading,
cipher-suite grading, certificate chain-depth analysis) was evaluated
against the project's own rule-quality-bar and found to require either a
deliberately-widened TLS negotiation surface or a dedicated empirical
investigation before it could be implemented defensibly - see
`docs/releases/V1_3_REPORT.md`'s KNOWN LIMITATIONS and
`docs/BACKLOG.md`'s TLS entries for the full, per-item reasoning. All
three remain live backlog items and may be picked up as their own
dedicated pass at any future point; none of V1.4's scope depends on them.

## V1.4.1 (DNS-CAA-001, performed at time of writing)

The first V1.4 subphase. Began with the scoping pass V1.3's own
NEXT_VERSION note called for: read `target/resolve.ts`/`pinned-lookup.ts`
in full before writing any DNS code, confirming the SSRF-safe resolver's
exact mechanism (single `dns.promises.lookup`, validate every candidate,
pin the connection) so the new CAA lookup could be built as a genuinely
separate module (`scanner-core/src/dns/inspect.ts`) sharing zero code
paths with it - a CAA lookup calls `dns.promises.resolveCaa` directly,
never `resolveSafely`/`pinnedLookup`, and never selects a connection
address at all.

- **A real regression was found and fixed within this subphase** (not
  carried over from before): DNS-CAA-001 is the first rule whose
  `NOT_APPLICABLE` is decided purely from `target.hostname` syntax (a bare
  IP literal can never have a CAA record) with no observation required
  first - every prior rule's `NOT_APPLICABLE` branch required an
  observation to exist. This meant a fully-blocked scan against a bare IP
  literal target (`security-invariants.test.ts` INVARIANT 1,
  `ssrf.test.ts`, and 3 CLI e2e tests - 7 tests total) started failing:
  DNS-CAA-001's legitimate `NOT_APPLICABLE` was enough, under the
  pre-existing `computeCoverage`/`deriveScanStatus` logic, to flip a fully
  blocked scan from `status: FAILED` (coverage 0%) to `status: PARTIAL`
  (nonzero coverage) - which in turn flipped the CLI's exit code from 3 to
  0 for a target the scanner never actually connected to. Caught
  immediately by the mandatory gate run (exactly the STOP-on-regression
  process this project requires): identified via the 7 failing tests,
  reproduced with a minimal `deriveScanStatus`/`computeCoverage` case,
  fixed by requiring at least one genuine `EVALUATED`/`PARTIAL` result to
  exist before any `NOT_APPLICABLE` counts toward coverage or lifts status
  out of `FAILED` (`packages/scoring/src/coverage.ts`,
  `packages/scanner-core/src/runner/scan.ts`), verified by rerunning the
  full suite (all 7 previously-failing tests pass again, unmodified), and
  a NEW pair of dedicated regression tests added
  (`packages/scoring/test/coverage.test.ts`,
  `packages/scanner-core/test/derive-scan-status.test.ts`) so this exact
  interaction can never silently regress again.
- No golden-fixture drift: every existing fixture-based test scans an
  IP-literal origin (`127.0.0.1`/`::1`), so DNS-CAA-001 is `NOT_APPLICABLE`
  for all of them and contributes zero findings - confirmed by rerunning
  the full suite.
- `security-invariants.test.ts`/`determinism.test.ts`'s `RULESET.length`-
  based assertions scaled automatically to 19 rules with no changes needed.
- No SSRF/DNS-rebinding/redirect-safety regression: `dns/inspect.ts` never
  calls `resolveSafely`/`pinnedLookup` and never selects a connection
  address; the CAA lookup is a metadata query to the DNS system, not a
  connection to the scanned host. Confirmed by inspecting the diff: no
  change to `target/resolve.ts`, `http/pinned-lookup.ts`, or
  `http/fetch.ts`'s safety logic.
- `RULESET_VERSION` bumped `1.3.0` -> `1.4.0` (1 rule added, new `"DNS"`
  category), documented in `CHANGELOG.md`; `scoringVersion` untouched (the
  scoring FORMULA didn't change, only a latent aggregation edge case in
  its coverage input was closed).

**Conclusion: V1.4.1 verified green.** 492/492 tests, one regression
found and fixed within this same subphase (see above), zero unresolved
regressions.

## CURRENT_VERSION

**V1.4.1 (DNS-CAA-001), certified green.** All gates pass (492/492
tests). First subphase of V1.4 (DNS posture) complete.

## NEXT_VERSION

Remaining V1.4 work, each its own future subphase (see `docs/BACKLOG.md`'s
DNS entries): CAA policy-content analysis (correlating the CAA `issue`
list against the certificate's actual issuer), A/AAAA/CNAME/NS/MX/TXT
record posture (each needs its own rule-quality-bar pass), and DNSSEC
status (blocked on Node's `dns.promises` API not exposing the
Authenticated Data flag or DNSKEY/DS records - needs a lower-level raw-
query library, a dedicated investigation before any rule is written).
After V1.4 is scoped and complete, V1.5 (Email posture) is next per the
roadmap's fixed sequencing.

## BLOCKERS

None technical. V1.4.1 is complete and gated (492/492 tests, zero
unresolved regressions, zero SSRF/safety-surface changes). The
`computeCoverage`/`deriveScanStatus` guard fixed during this subphase is a
durable, general fix - it protects against the SAME class of issue for
any future acquisition-independent rule (e.g. a future email-posture rule
that's also purely domain-shape-driven), not just DNS-CAA-001's specific
case. The three remaining V1.4 items above are each blocked on their own
scoping/investigation, not on any defect.
