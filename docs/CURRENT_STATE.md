# Current State Audit

Performed at the V1.1 -> V1.2 transition point, and updated after each
V1.2 subphase since, per the project's own rule that no new-feature phase
starts until the current one is certified green. Most recently updated
after V1.2.5 (CORS basic posture).

## Gate results (re-verified at time of writing)

```
git branch --show-current   -> main
git status --short          -> (clean; 16 commits ahead of the V1 baseline)
pnpm run lint                -> PASS (no output = no violations)
pnpm run typecheck            -> PASS (5/5 packages)
pnpm test                    -> PASS (44 test files, 386 tests)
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

13 rules. The original 8's behavior is unchanged (byte-for-byte, aside from
the V1.1 Referrer-Policy bug fix, which was a documented correction to
match the real spec, not a policy change). `RULESET_VERSION` is `1.2.1`;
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
was not a breaking change to any consumer-facing contract. WEB-CORS-001
(V1.2.5) introduced no new contract type - like CORP/COOP/COEP, it reads
headers already present in `HttpObservation.headers`.

## Existing security controls

SSRF-safe target resolution, DNS-rebinding-safe pinned connections,
redirect-chain re-validation, centralized network limits, credential/token
header redaction, `AbortSignal` cancellation, atomic `--output` writes
(all V1.1), plus a documented, narrow, deliberate exception for cookie
*structure* (never value) since V1.2.1 - see `docs/SECURITY_MODEL.md` and
`docs/DATA_HANDLING.md`. WEB-CORS-001 makes no additional request and sends
no additional header of its own - it is a pure read of the existing
single-request acquisition, so it introduces no new network surface at all.

## Test counts

- V1.0 baseline: ~92 test cases, 17 files.
- V1.1: 333 test cases, 37 files.
- V1.2.1-V1.2.4: 375 test cases, 43 files - adds cookie golden tests, a
  cookie-parser fuzz test, a real-socket cookie-value-never-leaks
  integration test, and CORP/COOP/COEP golden tests.
- V1.2.5 (current): 386 test cases, 44 files - adds WEB-CORS-001 golden
  tests (11) and extends the fuzz-header-parsers suite to cover the 2 new
  header names.

## Existing docs

`README.md`, `docs/SCANNER.md`, `docs/SECURITY_MODEL.md`,
`docs/HARDENING_REVIEW.md`, `docs/DEPENDENCY_AUDIT.md`,
`docs/DATA_HANDLING.md`, `docs/PERFORMANCE_BASELINE.md`,
`docs/BACKLOG.md`, `CHANGELOG.md`, `docs/releases/V1_1_REPORT.md`, this
file - all updated through V1.2.5 where relevant.

## CURRENT_VERSION

**V1.2.5, certified green.** All gates pass (386/386 tests). No existing
golden fixture needed updating this subphase (no fixture in the suite sets
the two CORS headers WEB-CORS-001 reads), and no existing rule's behavior
changed.

## NEXT_VERSION

The remaining V1.2 subphases, in order: **V1.2.6 (CSP deep analysis** - the
largest remaining V1.2 subphase; likely splits into multiple new rule IDs,
e.g. `WEB-CSP-002`/`WEB-CSP-003`, per the roadmap's own guidance to keep IDs
stable and one-issue-per-ID**)**, **V1.2.7 (HSTS deep analysis)**,
**V1.2.8 (redirect quality)**, then the **V1.2 GATE** (full regression
against V1-equivalent fixtures before V1.3 - TLS/PKI - begins). None of
these have been started.

## BLOCKERS

None technical. The practical constraint is scope: V1.2.6 (CSP deep
analysis) and everything from V1.3 onward (TLS/PKI, DNS, Email, HTML,
Certificate Transparency) are substantial, multi-file efforts in their own
right, each deserving its own focused pass with review rather than being
rushed through inside an already very large session. Recommended: treat
V1.2.1-V1.2.5 (this session's output) as a reviewable checkpoint before
continuing to V1.2.6 onward, since V1.2.6 is explicitly the point where a
single rule ID's presence-only check grows into several stable new IDs -
exactly the kind of decision worth surfacing rather than making silently.
