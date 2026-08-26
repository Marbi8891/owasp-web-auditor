# Current State Audit

Performed at the V1.1 -> V1.2 transition point, and updated after each
V1.2 subphase since, per the project's own rule that no new-feature phase
starts until the current one is certified green. Most recently updated
after V1.2.7 (HSTS deep analysis).

## Gate results (re-verified at time of writing)

```
git branch --show-current   -> main
git status --short          -> (clean; 18 commits ahead of the V1 baseline)
pnpm run lint                -> PASS (no output = no violations)
pnpm run typecheck            -> PASS (5/5 packages)
pnpm test                    -> PASS (48 test files, 425 tests)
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
| WEB-COOKIES-001 | HEADERS | LOW/MEDIUM, graded per cookie (added V1.2.1) |
| WEB-CORP-001 | HEADERS | INFO/LOW, graded (added V1.2.2) |
| WEB-COOP-001 | HEADERS | INFO/LOW, graded (added V1.2.3) |
| WEB-COEP-001 | HEADERS | INFO/LOW, graded (added V1.2.4) |
| WEB-CORS-001 | HEADERS | LOW (added V1.2.5, passive-only) |
| WEB-CSP-002 | HEADERS | MEDIUM (added V1.2.6, NOT_APPLICABLE when no CSP) |
| WEB-CSP-003 | HEADERS | LOW (added V1.2.6, NOT_APPLICABLE when no CSP) |
| WEB-HSTS-002 | TRANSPORT | LOW/INFO, graded (added V1.2.7, NOT_APPLICABLE when no valid HSTS) |

16 rules. The original 8's behavior is unchanged (byte-for-byte, aside from
the V1.1 Referrer-Policy bug fix, which was a documented correction to
match the real spec, not a policy change); WEB-CSP-001 and WEB-HSTS-001 are
also both unchanged - each deep-analysis pass got new, stable IDs rather
than being folded into the existing one. `RULESET_VERSION` is `1.2.3`;
`scoringVersion` is untouched by any of these additions - only the ruleset
grew, not the scoring formula.

## Existing contracts

`packages/contracts` defines `ScanTarget`, `ScanObservations`,
`HttpObservation` (now includes `cookies: CookieObservation[]`, added
V1.2.1), `CookieObservation`, `TlsCertificateObservation`,
`RedirectObservation`, `Finding`, `FindingScope`, `Evidence`,
`CheckEvaluation`, `ScanResult`, `ScanStatus`, `SecurityRule`,
`RuleContext`, `RuleResult`, `SecurityScore`. `HttpObservation`/
`ScanObservations` are internal-only (never serialized into the public
`ScanResult` JSON contract), so adding a required field to `HttpObservation`
was not a breaking change to any consumer-facing contract. WEB-CORS-001,
WEB-CSP-002/WEB-CSP-003, and WEB-HSTS-002 introduced no new contract
types at all - every one of them reads headers already present in
`HttpObservation.headers` (the CSP pair via a new internal parser,
`packages/security-rules/src/util/csp.ts`; HSTS deep analysis via a
directive-matching helper added to the existing `headers/hsts.ts`).

## Existing security controls

SSRF-safe target resolution, DNS-rebinding-safe pinned connections,
redirect-chain re-validation, centralized network limits, credential/token
header redaction, `AbortSignal` cancellation, atomic `--output` writes
(all V1.1), plus a documented, narrow, deliberate exception for cookie
*structure* (never value) since V1.2.1 - see `docs/SECURITY_MODEL.md` and
`docs/DATA_HANDLING.md`. WEB-CORS-001, WEB-CSP-002/003, and WEB-HSTS-002
make no additional request and send no additional header of their own -
all are pure reads of the existing single-request acquisition, introducing
no new network surface at all.

## Test counts

- V1.0 baseline: ~92 test cases, 17 files.
- V1.1: 333 test cases, 37 files.
- V1.2.1-V1.2.4: 375 test cases, 43 files.
- V1.2.5: 386 test cases, 44 files.
- V1.2.6: 413 test cases, 47 files.
- V1.2.7 (current): 425 test cases, 48 files - adds WEB-HSTS-002 golden
  tests (12).

## Existing docs

`README.md`, `docs/SCANNER.md`, `docs/SECURITY_MODEL.md`,
`docs/HARDENING_REVIEW.md`, `docs/DEPENDENCY_AUDIT.md`,
`docs/DATA_HANDLING.md`, `docs/PERFORMANCE_BASELINE.md`,
`docs/BACKLOG.md`, `CHANGELOG.md`, `docs/releases/V1_1_REPORT.md`, this
file - all updated through V1.2.7 where relevant.

## CURRENT_VERSION

**V1.2.7, certified green.** All gates pass (425/425 tests). No existing
golden fixture needed updating this subphase - every "well-configured"
fixture's HSTS value already includes `includeSubDomains` and never
declares `preload`, so WEB-HSTS-002 produced zero drift. WEB-HSTS-001 is
byte-for-byte unchanged.

## NEXT_VERSION

**V1.2.8 (redirect quality)** is the last individual V1.2 subphase:
unexpected HTTPS->HTTP downgrades, same-host vs cross-host redirect
behavior, and redirect chain complexity as its own signal (not just the
existing hard hop-count cap) - reusing the existing `RedirectObservation`
contract, no new parser needed. After that, the **V1.2 GATE**: a full
regression pass confirming the original V1 findings are unchanged except
where intentional/versioned/documented/tested, before V1.3 (TLS/PKI)
begins.

## BLOCKERS

None technical. V1.2.8 is the smallest and most self-contained of the
remaining V1.2 subphases (it grades an existing observation type rather
than adding a new parser), and the V1.2 GATE after it is a regression pass,
not new design work - both are lower-risk than V1.2.6/V1.2.7 were.
Recommended: complete V1.2.8 and the V1.2 GATE in this same pass, then
treat "all of V1.2 certified green" as the next natural checkpoint, since
V1.3 onward (TLS/PKI, DNS, Email, HTML, Certificate Transparency) is where
the roadmap moves into genuinely new subsystems rather than incremental
header-rule additions.
