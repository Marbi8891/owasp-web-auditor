# V1.2 Report - Web/Browser Posture Expansion

## SCOPE

Expand the ruleset with narrow, well-precedented web/browser posture
checks, one subphase at a time, each independently gated (contract check
-> rule -> golden tests -> regression -> commit) before the next began:
V1.2.1 Cookies, V1.2.2-V1.2.4 CORP/COOP/COEP, V1.2.5 CORS basic posture,
V1.2.6 CSP deep analysis, V1.2.7 HSTS deep analysis, V1.2.8 redirect
quality, then this V1.2 GATE regression pass. Explicitly excluded from
scope throughout: DNSSEC, SPF/DKIM/DMARC, mixed content/SRI, TLS/PKI
depth, active/offensive probing of any kind, and any check whose "rule
quality bar" questions (what is observed / what does failure prove / what
does it NOT prove / defensible severity / defensible confidence / false
positives / remediation verification) could not be answered up front.

## BASELINE

- `docs/releases/V1_1_REPORT.md` / `docs/CURRENT_STATE.md` (V1.1 audit):
  333 test cases, 37 files, 8 rules, all gates green, no known regressions.
- `pnpm lint`/`typecheck`/`test`/`build` all green at the V1.1 -> V1.2
  transition point (re-verified, not assumed - see `docs/CURRENT_STATE.md`'s
  first revision).

## NEW CAPABILITIES

Nine new rules across eight subphases, each following
CONTRACT -> OBSERVATION -> FIXTURE -> RULE -> FINDING -> SCORING ->
OUTPUT -> DOCUMENTATION:

- `WEB-COOKIES-001` (V1.2.1) - per-cookie Secure/HttpOnly/SameSite grading,
  severity capped at MEDIUM since the rule cannot know which cookies are
  sensitive. New contract type (`CookieObservation`) and a new, narrow
  exception to secret redaction (cookie structure survives, value never
  does - see `docs/DATA_HANDLING.md`).
- `WEB-CORP-001`/`WEB-COOP-001`/`WEB-COEP-001` (V1.2.2-V1.2.4) - the
  cross-origin-isolation header trio, absence capped at INFO.
- `WEB-CORS-001` (V1.2.5) - flags a literal wildcard
  `Access-Control-Allow-Origin` combined with
  `Access-Control-Allow-Credentials: true`. Deliberately passive-only (no
  probing `Origin` header sent), so it cannot detect the more dangerous
  arbitrary-origin-reflection pattern - recorded as a `docs/BACKLOG.md`
  LATER item rather than implemented.
- `WEB-CSP-002`/`WEB-CSP-003` (V1.2.6) - CSP deep analysis, split into two
  new stable IDs rather than overloading `WEB-CSP-001`: unsafe script
  execution (`unsafe-eval`/wildcard/`unsafe-inline` without a nonce-or-hash
  fallback) and missing restrictive directives (`object-src`/`base-uri`/
  `form-action`). Both `NOT_APPLICABLE` when no CSP is present at all, so
  "CSP missing" is never double-counted across three rule IDs. New shared,
  intentionally-partial CSP parser (`security-rules/src/util/csp.ts`).
- `WEB-HSTS-002` (V1.2.7) - HSTS deep analysis as a new ID alongside
  unchanged `WEB-HSTS-001`: missing `includeSubDomains`, and
  preload-eligibility consistency for sites that already declared
  `preload` (never recommends adopting it).
- `WEB-REDIRECT-001` (V1.2.8) - redirect chain quality: a mid-chain
  HTTPS-to-HTTP downgrade (HIGH), and chain length as a hygiene signal
  (INFO, well below the existing 5-hop hard cap). Deliberately does not
  grade cross-host redirects - too common and legitimate to flag without
  external context this scanner doesn't have.

## FILES CHANGED

8 commits on top of the V1.1 baseline (`b05c838..7ee05d3`, plus this V1.2
GATE commit), touching 5 new rule-source files, 1 new shared parser
(`util/csp.ts`), 1 existing file with additive-only exports
(`headers/hsts.ts`), the ruleset index (`security-rules/src/index.ts`,
`RULESET_VERSION` progressing `1.0.0 -> 1.2.4`), 2 golden-fixture files with
individually-documented deliberate updates
(`scan-integration.test.ts`, `concurrency.test.ts`), 1 pre-existing test
file with an incidental encoding fix (a stray NUL byte / U+2028 character
found and corrected in `fuzz-header-parsers.test.ts`), and 9 new golden
test files plus 2 new dedicated fuzz files
(`fuzz-csp.test.ts`, and cookie coverage in V1.2.1). Full list:
`git log --stat b05c838..HEAD`.

## RULES ADDED

`WEB-COOKIES-001`, `WEB-CORP-001`, `WEB-COOP-001`, `WEB-COEP-001`,
`WEB-CORS-001`, `WEB-CSP-002`, `WEB-CSP-003`, `WEB-HSTS-002`,
`WEB-REDIRECT-001` - 9 rules, taking the ruleset from 8 to 17.

## RULES MODIFIED

None of the original 8 rules' `evaluate()` logic changed (re-verified via
`git diff` across every V1.2 commit as part of the V1.2 GATE below - see
`docs/CURRENT_STATE.md`). `headers/hsts.ts` gained two additive exports
(`parseMaxAge` now exported, `hasHstsDirective` added) for `WEB-HSTS-002`
to reuse, with `WEB-HSTS-001`'s own function body byte-for-byte unchanged.

## SECURITY IMPACT

Net positive, no regressions, no new network surface. Every V1.2 rule
reads facts already captured by the existing `HttpObservation` shape
(`headers`, `redirects`) - none added a new acquisition primitive, none
touched the SSRF-safe target resolution, DNS-rebinding-safe pinned
connections, or redirect-chain re-validation logic in `scanner-core`. The
one deliberate exception to the existing secret-redaction posture (cookie
*structure*, never value, captured before `Set-Cookie` redaction) is
documented, narrow, and proven via a real-socket integration test
(`cookies-integration.test.ts`) that the cookie value never appears
anywhere in observations or findings.

## TESTS BEFORE

333 test cases (37 files), per BASELINE above.

## TESTS AFTER

437 test cases (49 files), all passing, verified via `pnpm test` on the
final commit.

## REGRESSIONS FOUND

None. Golden-fixture "diffs" occurred exactly twice (V1.2.2-V1.2.4 adding
3 new headers to the "well-configured" fixtures; V1.2.6 adding
`object-src`/`base-uri`/`form-action` to the same fixtures) and both are
individually documented in `CHANGELOG.md` as deliberate, not silent -
every other subphase (Cookies, CORS, HSTS deep, redirect quality) produced
zero fixture drift at all.

## REGRESSIONS FIXED

Not applicable (none found). One incidental, pre-existing encoding defect
was found and fixed during V1.2.2-V1.2.4 (a stray NUL byte / U+2028
character in `fuzz-header-parsers.test.ts`, harmless to test correctness
but misidentified as a binary file by `grep`/`file`) - documented in that
subphase's `CHANGELOG.md` entry as incidental, not a security regression.

## KNOWN LIMITATIONS

See `docs/SCANNER.md`'s ruleset table and inline notes for the current,
authoritative per-rule list. Headline items introduced or clarified during
V1.2: `WEB-CORS-001` cannot detect arbitrary-origin-reflection (needs
active probing, out of scope); `WEB-CSP-002` does not analyze `style-src`
(script execution was the higher-impact target for this pass);
`WEB-REDIRECT-001` does not grade cross-host redirects (too common and
legitimate without external context this scanner doesn't have). All three
are recorded as their own `docs/BACKLOG.md` LATER items, not silently
dropped.

## PERFORMANCE IMPACT

None measurable. Every V1.2 rule is a pure function over already-collected
observations - no new network request, no new parsing pass over anything
not already in memory (the CSP/HSTS directive parsers run once per scan
over a header value already read for the existing presence checks). No
update to `docs/PERFORMANCE_BASELINE.md` was needed since nothing in the
acquisition path changed.

## NEXT VERSION

V1.3 - TLS/PKI: protocol version negotiation, cipher suite classification,
certificate chain depth, key algorithm/size, ALPN observation. This is the
first V1.3+ phase and the first genuinely new subsystem since V1.1 hardening
- every new TLS handshake must reuse the exact same Safe Target Policy /
pinned-connection primitives as the existing certificate inspector, never a
parallel `tls.connect()` call that bypasses them. See
`docs/CURRENT_STATE.md` for the audit that confirms V1.2 is certified green
and gated.
