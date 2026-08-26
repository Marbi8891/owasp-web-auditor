# Current State Audit

Performed at the V1.1 -> V1.2 transition point, and updated after each
V1.2 subphase since, per the project's own rule that no new-feature phase
starts until the current one is certified green. Most recently updated
after V1.2.6 (CSP deep analysis) - the largest remaining V1.2 subphase, now
complete.

## Gate results (re-verified at time of writing)

```
git branch --show-current   -> main
git status --short          -> (clean; 17 commits ahead of the V1 baseline)
pnpm run lint                -> PASS (no output = no violations)
pnpm run typecheck            -> PASS (5/5 packages)
pnpm test                    -> PASS (47 test files, 413 tests)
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

15 rules. The original 8's behavior is unchanged (byte-for-byte, aside from
the V1.1 Referrer-Policy bug fix, which was a documented correction to
match the real spec, not a policy change); WEB-CSP-001 itself is also
unchanged - the deep-analysis checks got new, stable IDs rather than being
folded into it. `RULESET_VERSION` is `1.2.2`; `scoringVersion` is untouched
by any of these additions - only the ruleset grew, not the scoring formula.

## Existing contracts

`packages/contracts` defines `ScanTarget`, `ScanObservations`,
`HttpObservation` (now includes `cookies: CookieObservation[]`, added
V1.2.1), `CookieObservation`, `TlsCertificateObservation`,
`RedirectObservation`, `Finding`, `FindingScope`, `Evidence`,
`CheckEvaluation`, `ScanResult`, `ScanStatus`, `SecurityRule`,
`RuleContext`, `RuleResult`, `SecurityScore`. `HttpObservation`/
`ScanObservations` are internal-only (never serialized into the public
`ScanResult` JSON contract), so adding a required field to `HttpObservation`
was not a breaking change to any consumer-facing contract. WEB-CORS-001
and WEB-CSP-002/WEB-CSP-003 introduced no new contract types - all three
read headers already present in `HttpObservation.headers` (the CSP pair via
a new internal parser, `packages/security-rules/src/util/csp.ts`, not a new
observation type).

## Existing security controls

SSRF-safe target resolution, DNS-rebinding-safe pinned connections,
redirect-chain re-validation, centralized network limits, credential/token
header redaction, `AbortSignal` cancellation, atomic `--output` writes
(all V1.1), plus a documented, narrow, deliberate exception for cookie
*structure* (never value) since V1.2.1 - see `docs/SECURITY_MODEL.md` and
`docs/DATA_HANDLING.md`. WEB-CORS-001 and WEB-CSP-002/003 make no
additional request and send no additional header of their own - all three
are pure reads of the existing single-request acquisition, introducing no
new network surface at all.

## Test counts

- V1.0 baseline: ~92 test cases, 17 files.
- V1.1: 333 test cases, 37 files.
- V1.2.1-V1.2.4: 375 test cases, 43 files.
- V1.2.5: 386 test cases, 44 files.
- V1.2.6 (current): 413 test cases, 47 files - adds WEB-CSP-002 golden
  tests (13), WEB-CSP-003 golden tests (9), and a dedicated CSP-parser
  fuzz file (5).

## Existing docs

`README.md`, `docs/SCANNER.md`, `docs/SECURITY_MODEL.md`,
`docs/HARDENING_REVIEW.md`, `docs/DEPENDENCY_AUDIT.md`,
`docs/DATA_HANDLING.md`, `docs/PERFORMANCE_BASELINE.md`,
`docs/BACKLOG.md`, `CHANGELOG.md`, `docs/releases/V1_1_REPORT.md`, this
file - all updated through V1.2.6 where relevant.

## CURRENT_VERSION

**V1.2.6, certified green.** All gates pass (413/413 tests). The two
"well-configured response" golden fixtures were deliberately and
documentedly updated (not silently patched) to add `object-src 'none';
base-uri 'self'; form-action 'self'` to their CSP, and no existing rule's
behavior changed (WEB-CSP-001 in particular is byte-for-byte unchanged).

## NEXT_VERSION

The remaining V1.2 subphases, in order: **V1.2.7 (HSTS deep analysis** -
`includeSubDomains`/`preload`/malformed values, beyond the current
max-age-only grading**)**, **V1.2.8 (redirect quality** - unexpected
downgrades, redirect chain complexity as its own signal**)**, then the
**V1.2 GATE** (full regression against V1-equivalent fixtures before
V1.3 - TLS/PKI - begins). Both remaining subphases are now smaller and
better-precedented than V1.2.6 was (HSTS already has a graded rule to
extend, similar in shape to today's WEB-HSTS-001; redirect quality reuses
the existing `RedirectObservation` contract without needing a CSP-scale new
parser).

## BLOCKERS

None technical. V1.2.6 - the largest remaining V1.2 subphase - is now done,
which changes the practical calculus from the last checkpoint: V1.2.7 and
V1.2.8 are comparatively small, well-precedented, single-rule-family
subphases, and the V1.2 GATE after them is a regression pass, not new
design work. Recommended: continue through V1.2.7 -> V1.2.8 -> the V1.2
GATE in this same pass, and treat the V1.2 GATE's completion (all of V1.2
certified green) as the next natural checkpoint, since V1.3 onward (TLS/PKI,
DNS, Email, HTML, Certificate Transparency) is where the roadmap moves into
genuinely new subsystems rather than incremental header-rule additions.
