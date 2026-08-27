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

## The ruleset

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
| WEB-COOKIES-001 | HEADERS | LOW (graded, per cookie) | A `Set-Cookie` cookie missing `Secure` (over HTTPS), `HttpOnly`, or `SameSite`, or combining `SameSite=None` without `Secure` |
| WEB-CORP-001 | HEADERS | INFO (LOW if invalid) | `Cross-Origin-Resource-Policy` missing or not `same-origin`/`same-site`/`cross-origin` |
| WEB-COOP-001 | HEADERS | INFO (LOW if invalid) | `Cross-Origin-Opener-Policy` missing or not a recognized value |
| WEB-COEP-001 | HEADERS | INFO (LOW if invalid) | `Cross-Origin-Embedder-Policy` missing or not `unsafe-none`/`require-corp`/`credentialless` |
| WEB-CORS-001 | HEADERS | LOW | `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true` |
| WEB-CSP-002 | HEADERS | MEDIUM | Effective CSP script directive allows `unsafe-eval`, a bare wildcard, or `unsafe-inline` with no nonce/hash fallback |
| WEB-CSP-003 | HEADERS | LOW | Present CSP leaves `object-src` (or `default-src` fallback), `base-uri`, or `form-action` undeclared or wildcarded |
| WEB-HSTS-002 | TRANSPORT | LOW (INFO for preload-eligibility) | Valid HSTS missing `includeSubDomains`, or declaring `preload` without meeting its minimums |
| WEB-REDIRECT-001 | TRANSPORT | HIGH (INFO for long chains) | Redirect chain downgrades HTTPS->HTTP mid-chain, or has 3+ hops |
| TLS-KEY-001 | TLS | HIGH | Certificate key is RSA < 2048 bits or EC < 224 bits (only when the algorithm is positively identified) |
| DNS-CAA-001 | DNS | LOW | No CAA record found anywhere in the RFC 8659 parent-domain lookup chain |

Severities are deliberately conservative (spec #23): a missing header is
never automatically CRITICAL. The full table, including the "expiring soon"
grading for TLS-CERT-001 and the max-age grading for WEB-HSTS-001, is in the
rule source files under `packages/security-rules/src/`.

**V1 shipped exactly 8 rules by design (spec #20). V1.2 added 9 more since:
V1.2.1's WEB-COOKIES-001, V1.2.2-V1.2.4's CORP/COOP/COEP trio, V1.2.5's
WEB-CORS-001, V1.2.6's WEB-CSP-002/WEB-CSP-003 pair, V1.2.7's WEB-HSTS-002,
then V1.2.8's WEB-REDIRECT-001 - completing V1.2's individual subphases.
V1.3.1 adds TLS-KEY-001, the first (and, per direct instruction, only)
V1.3 (TLS/PKI) rule. V1.4.1 adds DNS-CAA-001, the first V1.4 (DNS
posture) rule.**
- see `RULESET_VERSION` in `packages/security-rules/src/index.ts`
(now `1.4.0`),
bumped for each addition per this project's own contract-versioning rule
(adding a rule bumps `rulesetVersion`, not `scoringVersion` - the scoring
formula itself is unchanged). CORP/COOP/COEP absence is deliberately never
rated above INFO (an unrecognized-but-present value is LOW) - these are
narrow cross-origin-isolation controls most sites don't need, and their
absence is the common, compatible default, not a confirmed weakness.

WEB-CORS-001 is deliberately **passive only**: it never sends a request
with its own `Origin` header, so it only reads whatever
`Access-Control-Allow-Origin`/`Access-Control-Allow-Credentials` headers the
existing single root request already returns unconditionally. It flags
exactly one combination - a literal wildcard origin paired with
credentials enabled, which contradicts the CORS spec and which compliant
browsers refuse to honor - at LOW severity, since the immediate
browser-enforced risk is small; it is a hygiene/misconfiguration signal, not
a confirmed exploit. It deliberately does NOT attempt to detect the more
dangerous "reflects an arbitrary Origin back with credentials enabled"
pattern, since confirming that requires sending a probing `Origin` header,
which this phase's own scope excludes (see
`packages/security-rules/src/headers/cors.ts`'s doc comment and
`docs/BACKLOG.md`).

WEB-CSP-002/WEB-CSP-003 are CSP **deep analysis**, deliberately kept as new,
separate rule IDs rather than folded into WEB-CSP-001 (which still only
means "CSP present at all"). Both are `NOT_APPLICABLE` (not "zero
findings") when no CSP is present, so the "CSP is entirely missing" gap is
never double-counted across three rule IDs. WEB-CSP-002 grades the
EFFECTIVE script directive (`script-src`, falling back to `default-src` per
the CSP spec's own fallback rule) for `unsafe-eval`, a bare wildcard, or
`unsafe-inline` with no nonce/hash present - at the same MEDIUM severity as
"CSP missing entirely," since these gaps provide materially the same lack
of script-injection protection. It deliberately does NOT flag `unsafe-inline`
when a nonce/hash source is also present in the same directive, since CSP3
browsers ignore `unsafe-inline` in that case. WEB-CSP-003 flags `object-src`
(falling back to `default-src`, since it is a genuine fetch directive),
`base-uri`, and `form-action` (neither of which has a `default-src`
fallback) when completely undeclared or set to a bare wildcard - at LOW
severity, since exploiting either gap requires a separate HTML-injection
primitive this scanner cannot observe. It deliberately does not duplicate
`frame-ancestors` coverage (that stays WEB-FRAME-001's job). Both parsers
are narrow and intentionally partial, not a full CSP grammar - see
`packages/security-rules/src/util/csp.ts`'s own doc comment - and are
fuzz-tested (`fuzz-csp.test.ts`) to never throw or hang on adversarial CSP
values. WEB-HSTS-002 extends HSTS grading without touching WEB-HSTS-001: it is
`NOT_APPLICABLE` whenever HSTS is missing or disabled entirely (that root
cause stays WEB-HSTS-001's own finding), and only then checks whether an
already-valid policy also declares `includeSubDomains` (LOW if absent) and,
only for a site that has ALREADY declared `preload`, whether the policy
meets the browser preload list's own published minimums - max-age >= 1
year and `includeSubDomains` (INFO if not, since this is an
intent-vs-configuration consistency note, not a reduction in the site's
actual baseline protection). It never suggests adopting preload itself, per
the roadmap's own explicit constraint.

WEB-REDIRECT-001 grades the already-collected redirect chain(s)
(`http.redirects`, and `httpProbe.redirects` only when it is genuinely a
different chain) for two narrow facts: a mid-chain HTTPS-to-HTTP downgrade
(HIGH - the same severity tier as WEB-HTTPS-001, since a plaintext hop
reopens the identical interception window regardless of where in the chain
it happens), and a chain of 3 or more hops (INFO, a hygiene/complexity
signal only, well below the scanner's own 5-hop hard failure cap). It
deliberately does NOT flag a redirect merely for changing host - cross-host
redirects (a marketing domain to an app domain, a CDN alias) are common and
legitimate, and grading them without external context (threat
intelligence, an allowlist) this scanner doesn't have would be exactly the
"legitimate business redirect decision flagged without risk evidence" the
roadmap explicitly warns against.

TLS-KEY-001 (V1.3.1, the first V1.3/TLS-PKI rule) grades the certificate's
own public-key algorithm and size - RSA below 2048 bits, or EC below 224
bits - read from the SAME TLS connection TLS-CERT-001 already inspects (no
new handshake, no new `tls.connect()` call). It only ever fires when
`TlsCertificateObservation.keyType` positively identifies the algorithm as
`"RSA"` or `"EC"`; an unrecognized algorithm (`"unknown"`, e.g. Ed25519, or
any key whose identifying fields Node did not surface) is never guessed at
and never flagged. V1.3.1 also extended `TlsCertificateObservation` with
`protocol`/`cipherName`/`cipherStandardName`/`alpnProtocol` - all four are
observed and serialized into evidence-adjacent internal state but
deliberately NOT graded by any rule yet: this scanner's own TLS client uses
Node's defaults (no explicit `minVersion`, no `ciphers` override), which
already refuse to negotiate TLS below 1.2 or any classically-weak cipher -
so a naive rule grading either field could never actually observe a weak
value in practice, and would fail this project's own "what does failure
prove" quality-bar question. See `packages/security-rules/src/tls/key-strength.ts`'s
own doc comment and `docs/BACKLOG.md` for the full reasoning and what a
future, deliberately-scoped fix would require.

DNS-CAA-001 (V1.4.1, the first V1.4/DNS-posture rule) flags a domain
publishing no CAA (RFC 8659) record anywhere in its applicable lookup
chain. Acquired independently of HTTP/TLS (`scanner-core/src/dns/inspect.ts`)
- it runs even when the web server itself is down, and never shares
behavior with the SSRF-safe resolver (a CAA lookup queries the DNS system
about the hostname's policy, it never selects a connection address).
Correctly implements RFC 8659's parent-domain climb using the Public
Suffix List, so a subdomain relying on its registrable domain's CAA record
(the common case) is never flagged - a naive exact-hostname-only check
would produce that false positive routinely. `NOT_APPLICABLE` for a bare
IP literal target. Grades presence only, not policy content, and DNSSEC/
other record types remain unimplemented - see this rule's own doc comment
(`packages/security-rules/src/dns/caa.ts`) and `docs/BACKLOG.md`.

Still not implemented: DNSSEC, SPF/DKIM/DMARC, other DNS record types
(A/AAAA/CNAME/NS/MX/TXT posture), CAA policy-content analysis,
fingerprinting, subdomains, mixed content, SRI, arbitrary-origin CORS
reflection detection, CSP style-src analysis, cross-host redirect risk
scoring, TLS protocol-version grading, TLS cipher-suite grading, and
certificate chain depth/completeness analysis - see `docs/BACKLOG.md` for
the roadmap.

WEB-COOKIES-001 deliberately never inspects a cookie's VALUE, only its
declared attributes (name, Secure, HttpOnly, SameSite) - see
`packages/contracts/src/observation.ts`'s `CookieObservation` and
`docs/DATA_HANDLING.md`. Because the rule cannot know whether a given
cookie is sensitive, every finding it produces is capped at MEDIUM
severity at most (never HIGH/CRITICAL) - see the rule's own "quality bar"
doc comment in `packages/security-rules/src/headers/cookies.ts` for the
full reasoning.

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
- Coverage is the fraction of `RULESET` (currently 19 rules) that reached
  `EVALUATED`, `PARTIAL`, or `NOT_APPLICABLE` (i.e. a real conclusion was
  reached, including "does not apply"). Only genuine acquisition failures
  (`FAILED`/`UNKNOWN`) reduce coverage. This is computed against
  `RULESET.length` at runtime, not a hardcoded number, so it never drifts
  when a rule is added or removed. Guard added V1.4.1: a `NOT_APPLICABLE`
  only counts toward coverage (and toward lifting the overall `ScanStatus`
  out of `FAILED`) when at least one OTHER evaluation reached a genuine
  `EVALUATED`/`PARTIAL` conclusion in the same scan - otherwise a fully
  blocked scan against a bare IP literal target (where DNS-CAA-001 alone
  is `NOT_APPLICABLE`, decided from hostname syntax with no observation
  needed) would report nonzero coverage and a numeric score for a target
  the scanner never actually connected to. See
  `packages/scoring/src/coverage.ts` and
  `packages/scanner-core/src/runner/scan.ts`'s `deriveScanStatus`.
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

## Rule-level parsing notes (from the V1.1 false-positive/negative review)

- **WEB-REFERRER-001** resolves a possibly comma-joined, multi-token
  `Referrer-Policy` value per the actual Referrer Policy spec's parsing
  algorithm: tokens are walked in order and the LAST *recognized* token
  wins (a fallback-list mechanism for older browsers), unrecognized tokens
  (typos, stray empty entries from trailing commas) are skipped rather than
  treated as meaningful. `unsafe-url, strict-origin-when-cross-origin` is
  therefore NOT flagged as weak - a conformant browser resolves it to the
  strict policy. This was a real bug fix during hardening (the original
  implementation flagged the presence of `unsafe-url` anywhere in the
  value); see `packages/security-rules/src/headers/referrer.ts` and
  `packages/security-rules/test/golden/referrer.test.ts`.
- **WEB-FRAME-001**'s `frame-ancestors` detection and **WEB-HSTS-001**'s
  `max-age` parsing were fuzz-tested (spec #40) against arbitrary and
  adversarial-character strings, in addition to the hand-picked golden
  cases - see `packages/security-rules/test/fuzz-header-parsers.test.ts`.
  Neither parser is a full grammar implementation; both are intentionally
  narrow regexes sufficient to answer their one yes/no question
  (`packages/security-rules/src/headers/frame.ts`,
  `packages/security-rules/src/headers/hsts.ts`).
- **Node's own header-normalization behavior** was verified empirically,
  not assumed: header names are always lowercased; most header values are
  comma-joined on duplication, but `Location` (and roughly a dozen other
  headers per Node's docs) discard all but the first occurrence; trailing
  whitespace is trimmed by Node's own parser before any rule ever sees the
  value. See `packages/scanner-core/test/header-dedup.test.ts`.
- A `Content-Security-Policy-Report-Only` header does NOT satisfy
  WEB-CSP-001 or WEB-FRAME-001's CSP-based protection check - report-only
  policies are not enforced by the browser, so they provide no actual
  protection; this is a genuinely different header name, not a substring
  match risk (verified in `packages/security-rules/test/golden/csp.test.ts`).

## Known limitations (V1)

- Only one root request per scheme is made; no crawling, so issues on other
  pages are invisible to this scanner.
- Response bodies are never downloaded in the production scan path
  (`collectObservations` always passes `consumeBody: false`) - no rule
  needs body content, and this also means a body-size "zip bomb" cannot
  affect this scanner (there's nothing downstream reading past the
  headers). See `docs/DATA_HANDLING.md`. The lower-level `consumeBody: true`
  default in `http/fetch.ts`/`http/request.ts` exists only for the test
  suite's own use (e.g. asserting against a fixture's exact response body)
  and is never reached from `scan()` or the CLI.
- WEB-CSP-001/WEB-PERMISSIONS-001/WEB-REFERRER-001 check presence and a
  small set of clearly-bad values, not full policy strength grading.
- TLS inspection uses `rejectUnauthorized: false` deliberately (to still
  observe an invalid cert) - see `docs/SECURITY_MODEL.md`.
- IPv6 zone IDs and unusual DNS setups (split-horizon, anycast) are only
  partially covered by the DNS-rebinding tests.
