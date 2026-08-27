# Current State Audit

Performed at the V1.1 -> V1.2 transition point, and updated after each
V1.2 subphase since, per the project's own rule that no new-feature phase
starts until the current one is certified green. Most recently updated at
the V1.3 -> V1.4 transition: **V1.3 is closed at its V1.3.1 scope**
(`TLS-KEY-001` only, by direct instruction - protocol-version grading,
cipher-suite grading, and chain-depth analysis remain live
`docs/BACKLOG.md` items, not implemented) - see
`docs/releases/V1_3_REPORT.md`. V1.4 (DNS posture) has not yet started.

## Gate results (re-verified at time of writing)

```
git branch --show-current   -> main
git status --short          -> (clean; 20 commits ahead of the V1 baseline)
pnpm run lint                -> PASS (no output = no violations)
pnpm run typecheck            -> PASS (5/5 packages)
pnpm test                    -> PASS (50 test files, 452 tests)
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

18 rules (up from V1's 8; within the roadmap's own 40-60 target range for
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

## CURRENT_VERSION

**V1.3 (TLS-KEY-001 only), closed and certified green.** All gates pass
(452/452 tests). `docs/releases/V1_3_REPORT.md` is the authoritative
completion report for this version.

## NEXT_VERSION

**V1.4 - DNS posture**: A/AAAA/CNAME/NS/MX/TXT/CAA record observation,
DNSSEC status, CAA policy. Per the roadmap's own explicit constraint, the
low-level DNS primitives V1.4 introduces may share code with the existing
SSRF-safe resolver (`packages/scanner-core/src/target/resolve.ts` and
neighboring files) but must NEVER share behavior - a DNS-posture query
timing out, failing, or returning an unexpected record type must never be
conflated with, or weaken, the SSRF-safety resolution path that gates
every outbound connection this scanner makes. This is the first thing
V1.4.1's own scoping pass must establish (read the existing resolver code,
identify exactly which Node DNS APIs are safe to reuse read-only, and
confirm no shared mutable state) before any DNS-posture observation code
is written. Not started.

## BLOCKERS

None technical. V1.3 is closed and gated (452/452 tests, zero
regressions, zero SSRF/safety-surface changes, zero new network
primitives). V1.4 is DNS posture's own genuinely new subsystem - it
involves new DNS query logic that must be proven not to interact with the
SSRF-safe resolver, which is exactly the kind of boundary the roadmap
itself calls out as worth a deliberate scoping pass. Recommended: the
V1.4.1 scoping pass (reading the existing resolver, deciding the DNS
observation shape and its first rule) happens as this version's first
step, before any DNS network code is written.
