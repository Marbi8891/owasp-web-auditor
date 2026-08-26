# Current State Audit

Performed at the V1.1 -> V1.2 transition point, and updated after
V1.2.1-V1.2.4, per the project's own rule that no new-feature phase starts
until the current one is certified green.

## Gate results (re-verified at time of writing)

```
git branch --show-current   -> main
git status --short          -> (clean; 15 commits ahead of the V1 baseline)
pnpm run lint                -> PASS (no output = no violations)
pnpm run typecheck            -> PASS (5/5 packages)
pnpm test                    -> PASS (43 test files, 375 tests)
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

12 rules. The original 8's behavior is unchanged (byte-for-byte, aside from
the V1.1 Referrer-Policy bug fix, which was a documented correction to
match the real spec, not a policy change). `RULESET_VERSION` is `1.2.0`;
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
was not a breaking change to any consumer-facing contract.

## Existing security controls

SSRF-safe target resolution, DNS-rebinding-safe pinned connections,
redirect-chain re-validation, centralized network limits, credential/token
header redaction, `AbortSignal` cancellation, atomic `--output` writes
(all V1.1), plus a documented, narrow, deliberate exception for cookie
*structure* (never value) since V1.2.1 - see `docs/SECURITY_MODEL.md` and
`docs/DATA_HANDLING.md`.

## Test counts

- V1.0 baseline: ~92 test cases, 17 files.
- V1.1: 333 test cases, 37 files.
- V1.2.1-V1.2.4 (current): 375 test cases, 43 files - adds cookie golden
  tests, a cookie-parser fuzz test, a real-socket cookie-value-never-leaks
  integration test, and CORP/COOP/COEP golden tests.

## Existing docs

`README.md`, `docs/SCANNER.md`, `docs/SECURITY_MODEL.md`,
`docs/HARDENING_REVIEW.md`, `docs/DEPENDENCY_AUDIT.md`,
`docs/DATA_HANDLING.md`, `docs/PERFORMANCE_BASELINE.md`,
`docs/BACKLOG.md`, `CHANGELOG.md`, `docs/releases/V1_1_REPORT.md`, this
file - all updated through V1.2.4 where relevant.

## CURRENT_VERSION

**V1.2.4, certified green.** All gates pass (375/375 tests), the two
"well-configured response" golden fixtures were deliberately and
documentedly updated (not silently patched) to include the 3 new headers,
and no existing rule's behavior changed.

## NEXT_VERSION

The remaining V1.2 subphases, in order: **V1.2.5 (CORS basic posture)**,
**V1.2.6 (CSP deep analysis** - the largest remaining V1.2 subphase; likely
splits into multiple new rule IDs, e.g. `WEB-CSP-002`/`WEB-CSP-003`, per
the roadmap's own guidance to keep IDs stable and one-issue-per-ID**)**,
**V1.2.7 (HSTS deep analysis)**, **V1.2.8 (redirect quality)**, then the
**V1.2 GATE** (full regression against V1-equivalent fixtures before
V1.3 - TLS/PKI - begins). None of these have been started.

## BLOCKERS

None technical. The practical constraint is scope: V1.2.6 (CSP deep
analysis) and everything from V1.3 onward (TLS/PKI, DNS, Email, HTML,
Certificate Transparency) are substantial, multi-file efforts in their own
right, each deserving its own focused pass with review rather than being
rushed through inside an already very large session. Recommended: treat
V1.2.1-V1.2.4 (this session's output) as a reviewable checkpoint before
continuing to V1.2.5 onward.
