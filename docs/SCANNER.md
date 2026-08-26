# Scanner V1

## Scope

Passive checks only, against a single origin's root request:

- root HTTP(S) request and its redirect chain
- response headers
- TLS certificate (when HTTPS is reached)

Explicitly out of scope for V1: crawling, directory enumeration, fuzzing,
payload injection, authentication attacks, brute force, port scanning,
exploit execution.

## Pipeline

```text
ACQUISITION -> OBSERVATIONS -> RULE EVALUATION -> FINDINGS -> SCORING -> OUTPUT
```

Each stage is a separate package/module and never reaches into the next
stage's concerns:

- `scanner-core/target` - parses and normalizes the input, then validates it
  against the safe-target policy (SSRF/DNS-rebinding protection) before any
  network I/O.
- `scanner-core/http` + `scanner-core/tls` - acquisition only. Produces
  `HttpObservation` / `TlsCertificateObservation` - plain facts, no risk
  judgment (an `HttpObservation` never says "CSP missing"; it just carries
  the headers it saw, or didn't).
- `scanner-core/observations/collect.ts` - orchestrates acquisition into a
  `ScanObservations` bag, tolerating partial failure (e.g. TLS inspection
  failing never discards HTTP headers that were already acquired).
- `security-rules` - pure functions `(target, observations) -> RuleResult`.
  No network I/O. This is the only place severity/confidence judgments are
  made.
- `scoring` - a deterministic, versioned, table-driven function from
  `(findings, evaluations)` to a score + coverage breakdown. No rule ever
  invents its own scoring weight.
- `apps/cli` - argument parsing and human/JSON rendering only.

Dependency direction is one-way: `cli -> scanner-core -> {security-rules,
scoring} -> contracts`. `scanner-core` has no knowledge of the CLI, and
nothing in the engine depends on a framework (no NestJS, no queue, no
database) - see spec constraints #56/#57.

## Target normalization

`example.com`, `https://example.com`, `https://EXAMPLE.com/` and
`https://example.com:443` all normalize to the same origin,
`https://example.com`. A bare hostname with no scheme defaults to `https:`.
See `packages/scanner-core/src/target/normalize.ts` and its tests.

Separately, the scanner always probes the plain-`http://` entry point of the
host - regardless of which scheme the user typed - specifically to evaluate
WEB-HTTPS-001. See `docs/SECURITY_MODEL.md` for why.

## The 8 V1 rules

| Rule ID | Category | Default severity | Checks |
|---|---|---|---|
| WEB-HTTPS-001 | TRANSPORT | HIGH | Plain-HTTP entry point does not redirect to HTTPS |
| TLS-CERT-001 | TLS | HIGH (graded) | Certificate fails validation, hostname mismatch, or expires soon |
| WEB-HSTS-001 | TRANSPORT | MEDIUM (graded) | `Strict-Transport-Security` missing, disabled (`max-age=0`), or too short |
| WEB-CSP-001 | HEADERS | MEDIUM | `Content-Security-Policy` missing |
| WEB-NOSNIFF-001 | HEADERS | LOW | `X-Content-Type-Options` missing or not `nosniff` |
| WEB-REFERRER-001 | HEADERS | LOW | `Referrer-Policy` missing or `unsafe-url` |
| WEB-PERMISSIONS-001 | HEADERS | INFO | `Permissions-Policy` missing entirely |
| WEB-FRAME-001 | HEADERS | MEDIUM | Neither `X-Frame-Options` (DENY/SAMEORIGIN) nor a CSP `frame-ancestors` directive present |

Severities are deliberately conservative (spec #23): a missing header is
never automatically CRITICAL. The full table, including the "expiring soon"
grading for TLS-CERT-001 and the max-age grading for WEB-HSTS-001, is in the
rule source files under `packages/security-rules/src/`.

No other checks (cookies, CORS, DNSSEC, SPF/DKIM/DMARC, fingerprinting,
subdomains, mixed content, SRI) are implemented in V1 by design (spec #20).

## Evaluation status and the core invariant

Every rule returns one of `EVALUATED`, `PARTIAL`, `FAILED`, `UNKNOWN`,
`NOT_APPLICABLE`. A rule NEVER turns "I could not check this" into "the
control is absent" - if acquisition failed, the rule reports
`FAILED`/`UNKNOWN` with zero findings, not a finding. See
`packages/security-rules/src/util/not-evaluated.ts`, used by every rule.

`NOT_APPLICABLE` covers legitimate non-issues: e.g. WEB-HSTS-001 and
TLS-CERT-001 are `NOT_APPLICABLE` when the site never reaches HTTPS at all
(there is nothing to check).

## Findings and fingerprints

A `Finding` always carries `evidence` (observable facts only - see
`Evidence` in `packages/contracts/src/evidence.ts`) plus a stable
`fingerprint`: `sha256(ruleId + normalized scope + discriminator)`,
truncated to 32 hex chars. The fingerprint deliberately excludes rule
version, severity, title, remediation text, and scanner version, so the
same underlying issue keeps the same identity across scans and scanner
releases (spec #27). See `packages/security-rules/src/fingerprint.ts`.

## Scoring and coverage

- Starting score: 100.
- Each finding has a `basePenalty` from a versioned table (CRITICAL 40,
  HIGH 25, MEDIUM 12, LOW 5, INFO 0 - see
  `packages/scoring/src/penalties.ts`).
- `confidence: LOW` findings are shown but their `effectivePenalty` is
  always 0 (spec #24/#32) - low-confidence signal is visible, never
  score-affecting.
- The final score is `clamp(0, 100, 100 - sum(effectivePenalty))`.
- Coverage is the fraction of the 8 rules that reached `EVALUATED`,
  `PARTIAL`, or `NOT_APPLICABLE` (i.e. a real conclusion was reached,
  including "does not apply"). Only genuine acquisition failures
  (`FAILED`/`UNKNOWN`) reduce coverage.
- The JSON output's `score` object is a full breakdown - starting score,
  per-finding penalties, ignored-low-confidence count, coverage, and
  `scoringVersion` - never a black box (spec #33).

`scannerVersion`, `rulesetVersion`, and `scoringVersion` are always present
on `ScanResult` so a report is reproducible against a known engine state.

## CLI output

- `--format human` - a readable report: target, score, coverage, scan
  status, a per-severity finding count, each finding with its evidence and
  remediation, and any checks that could not be evaluated. It never claims
  the target "is secure" - only that "no findings were detected within the
  checks successfully evaluated" (spec #64).
- `--format json` - the `ScanResult` contract, pretty-printed, and nothing
  else on stdout. All logs go to stderr (spec #40).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed (or partially completed) with no HIGH/CRITICAL finding at HIGH/MEDIUM confidence |
| 1 | Scan completed, but at least one such finding exists |
| 2 | Invalid input (bad CLI arguments, or a target that fails to parse) |
| 3 | Scanner/network failure - overall scan status is `FAILED`, including a safety-policy block |

This contract is documented here deliberately so it is never changed
silently (spec #41).

## Known limitations (V1)

- Only one root request per scheme is made; no crawling, so issues on other
  pages are invisible to this scanner.
- Response bodies are read (subject to `maxResponseBytes`) but never
  inspected - only status line and headers feed the rules.
- WEB-CSP-001/WEB-PERMISSIONS-001/WEB-REFERRER-001 check presence and a
  small set of clearly-bad values, not full policy strength grading.
- TLS inspection uses `rejectUnauthorized: false` deliberately (to still
  observe an invalid cert) - see `docs/SECURITY_MODEL.md`.
- IPv6 zone IDs and unusual DNS setups (split-horizon, anycast) are only
  partially covered by the DNS-rebinding tests.
