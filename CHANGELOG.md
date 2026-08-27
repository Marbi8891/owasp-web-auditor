# Changelog

Dates are intentionally omitted for entries whose original commit dates
aren't independently known; ordering within a version is by
implementation order, not chronology.

## V1.4.1 - DNS posture: CAA record presence (first V1.4 subphase)

The first DNS-posture rule. Adds a new, independent acquisition step
(`scanner-core/src/dns/inspect.ts`) that never shares behavior with the
SSRF-safe resolver (`target/resolve.ts`) - a CAA lookup queries the DNS
system about a hostname's published policy, it never selects an address
this scanner connects to, so none of the resolver's IP-blocking logic
applies and neither module calls into the other.

### Added

- `DNS-CAA-001`: flags a domain with no CAA (RFC 8659) record anywhere in
  its applicable lookup chain (LOW severity, HIGH confidence). Correctly
  implements the RFC 8659 SS3 parent-domain climb using the Public Suffix
  List (new `psl` dependency, static data, no network calls) so a
  subdomain that legitimately relies on its registrable domain's CAA
  record (e.g. `www.example.com` relying on `example.com`) is never
  flagged - a naive exact-hostname-only check would produce this false
  positive for a large fraction of real scan targets. `NOT_APPLICABLE` for
  a bare IP literal target (CAA has no meaning without a domain name).
  Grades PRESENCE only, not policy content - see the rule's own doc
  comment and `docs/BACKLOG.md` for what's deferred and why.
- New `SecurityCategory` value, `"DNS"` - an additive, non-breaking
  contract change (verified no code in this repo switches over
  `SecurityCategory` exhaustively before adding it).
- New `ScanObservations.dnsCaa`/`dnsCaaError` fields and a new
  `CaaRecordObservation`/`DnsCaaObservation` contract pair (internal-only,
  never serialized into the public `ScanResult` JSON). The CAA lookup runs
  unconditionally for any non-IP-literal target hostname, independent of
  HTTP/TLS acquisition outcome - a domain's CAA posture is checkable even
  when its web server is down, refusing connections, or timing out.
- 10 new golden tests for `DNS-CAA-001`, 14 unit tests for
  `buildCaaLookupChain`/`inspectDnsCaa` (all using the function's own
  injectable `resolveCaa` option - never the real network), and 3
  integration tests proving `collectObservations`'s wiring (independence
  from HTTP outcome; the bare-IP skip) via `vi.spyOn(dns.promises, ...)`,
  the same mocking pattern already used by the DNS-rebinding suite.

### Fixed (regression found and fixed within this same subphase)

- **`computeCoverage`/`deriveScanStatus` guard**: DNS-CAA-001 is the first
  rule whose `NOT_APPLICABLE` is decided purely from `target.hostname`'s
  syntax, with no observation required first. Without a guard, a fully
  blocked scan against a bare IP literal target (e.g. `http://127.0.0.1/`,
  covered by `security-invariants.test.ts`'s INVARIANT 1) would report
  DNS-CAA-001 as `NOT_APPLICABLE` while all 17 other rules report
  `FAILED` - and since `NOT_APPLICABLE` already counted as "covered"/
  "conclusive", the scan's overall status flipped from `FAILED` to
  `PARTIAL` and coverage from 0% to a nonzero value, which in turn flipped
  the CLI's exit code from 3 (scanner failure) to 0 (scan succeeded) for a
  target the scanner never actually connected to - a real, user-facing
  regression caught by `security-invariants.test.ts` and `ssrf.test.ts`
  failing during this subphase's own gate run, exactly as the project's
  STOP-on-regression rule requires. Fixed by requiring at least one
  genuine `EVALUATED`/`PARTIAL` result to exist anywhere in the scan
  before any `NOT_APPLICABLE` can count toward coverage or lift the
  overall status out of `FAILED` (`packages/scoring/src/coverage.ts`,
  `packages/scanner-core/src/runner/scan.ts`'s `deriveScanStatus`, now
  exported for direct unit testing). Added dedicated regression tests
  (`packages/scoring/test/coverage.test.ts`,
  `packages/scanner-core/test/derive-scan-status.test.ts`) alongside the
  pre-existing invariant tests, which now pass again unmodified.

### Changed

- `RULESET_VERSION` bumped `1.3.0` -> `1.4.0` (1 rule added, plus the new
  `"DNS"` category). `scoringVersion` untouched - the scoring FORMULA
  didn't change, only a latent aggregation edge case was closed.
- Tests: 452 -> 492 (55 files, up from 50).

## V1.3 CLOSED (at V1.3.1 scope)

V1.3 is closed with exactly one subphase shipped, by direct instruction.
Protocol-version grading, cipher-suite grading, and certificate
chain-depth analysis - the other three items on the master prompt's flat
V1.3 description - were evaluated and deliberately deferred rather than
implemented; see V1.3.1's own entry below, `docs/releases/V1_3_REPORT.md`,
and `docs/BACKLOG.md` for the full per-item reasoning. None of V1.4's
scope depends on them; they remain live backlog items for a future
dedicated pass. V1.4 (DNS posture) is next per the roadmap's fixed
sequencing.

## V1.3.1 - TLS certificate key strength (first V1.3/TLS-PKI subphase)

The first genuinely new subsystem since V1.1 hardening (V1.2 was all
header/redirect rules reading the existing single HTTP response). Extends
TLS observation on the SAME already-established connection
`TLS-CERT-001` already inspects - no new handshake, no new `tls.connect()`
call, no change to the Safe Target Policy / pinned-connection primitives.

### Added

- `TlsCertificateObservation` gains six new optional fields (all
  internal-only, never part of the public `ScanResult` JSON contract):
  `protocol`, `cipherName`, `cipherStandardName`, `alpnProtocol`,
  `keyType` (`"RSA" | "EC" | "unknown"`), `keyBits`. All six are read from
  the existing `tls.connect()` socket in `scanner-core/src/tls/inspect.ts`
  after the handshake already completes for certificate inspection;
  `ALPNProtocols: ["h2", "http/1.1"]` was added to that connection's
  options purely so `socket.alpnProtocol` has something to report -
  offering ALPN does not change which certificate is presented or which
  cipher/protocol is negotiated.
- `TLS-KEY-001`: flags a certificate whose key is RSA below 2048 bits or EC
  below 224 bits - both real, well-documented CA/browser-baseline minimums
  (CA/Browser Forum Baseline Requirements; NIST SP 800-57), HIGH
  severity/HIGH confidence. Fires ONLY when `keyType` positively identifies
  the algorithm - "unknown" (Ed25519/Ed448, or any key whose
  identifying fields Node did not surface) is never guessed at or flagged.
  15 new golden tests, including explicit coverage of the RSA-at-exactly-
  2048/EC-at-exactly-224 non-flagging boundary and the `keyType`-present-
  but-`keyBits`-missing non-flagging case.
- A sibling idea, a weak-cipher-suite denylist rule ("TLS-CIPHER-001"), was
  considered and deliberately NOT implemented in this subphase: verified
  directly against this runtime's `tls.DEFAULT_CIPHERS` that Node's own
  default client cipher list already excludes every classically-weak
  cipher family this scanner's `tls.connect()` call could ever negotiate
  (no `ciphers` override is set), so a weak cipher can never actually be
  the one observed and graded - a rule that can never see its own failure
  condition fails this project's own "what does failure prove" quality-bar
  question. Recorded as a `docs/BACKLOG.md` LATER item along with the
  already-known TLS protocol-version grading deferral (Node defaults to
  `minVersion: TLSv1.2`, so `protocol` can likewise never observably read a
  legacy value under current client settings) and a new certificate
  chain-depth/completeness deferral (genuine, not-yet-resolved uncertainty
  about whether Node's `issuerCertificate` chain reflects only what the
  server sent, or is silently completed against the local trust store).

### Changed

- `RULESET_VERSION` bumped `1.2.4` -> `1.3.0` (1 rule added - the "V1.3.0"
  form is used, not "1.2.5", to mark this as the start of the V1.3
  version boundary rather than another V1.2 subphase). `scoringVersion`
  untouched - only the ruleset grew.
- No existing golden fixture needed updating - the shared self-signed test
  fixture certificate (`getSelfSignedCert()`) is generated at `rsa:2048`,
  exactly at TLS-KEY-001's own minimum, so it produces zero findings; this
  boundary is itself asserted by a dedicated golden test
  ("does not flag a 2048-bit RSA key (exactly at the minimum)").

## V1.2.8 - Redirect quality

The last individual V1.2 subphase - grades the already-collected
`RedirectObservation` data with no new parser or observation type needed.
Completes V1.2's per-subphase work; the V1.2 GATE regression pass follows.

### Added

- `WEB-REDIRECT-001`: flags a redirect chain (the target's own scheme via
  `http.redirects`, and the dedicated plain-HTTP entry point via
  `httpProbe.redirects` only when it is genuinely a different chain) that
  transitions from `https:` to `http:` mid-chain (HIGH - the same severity
  tier as WEB-HTTPS-001, since a plaintext hop reopens the identical
  interception window regardless of where in the chain it occurs), or that
  has 3 or more hops before its final response (INFO - a hygiene/complexity
  signal, well below the scanner's own 5-hop hard failure cap, never
  treated as a security finding on its own).
- Deliberately does NOT flag a redirect merely for changing host - the
  rule's own doc comment documents why: cross-host redirects are common and
  legitimate (marketing-to-app domain, CDN alias, business consolidation),
  and grading them without external context this scanner doesn't have
  would be exactly the "legitimate business redirect decision flagged
  without risk evidence" the roadmap explicitly warns against. Recorded as
  its own `docs/BACKLOG.md` LATER item (an opt-in, user-provided-allowlist
  feature, not a default heuristic) rather than implemented.
- 12 new golden tests, including explicit coverage of the
  `httpProbe`-equals-`http` dedup rule (no double-reporting the same chain
  under two origins).

### Changed

- `RULESET_VERSION` bumped `1.2.3` -> `1.2.4` (1 rule added). This
  completes V1.2's individual subphases (V1.2.1-V1.2.8); the V1.2 GATE
  regression pass follows next.
- No existing golden fixture needed updating - no fixture in the suite has
  a redirect chain with a downgrade or 3+ hops, so this addition produced
  zero drift.

## V1.2.7 - HSTS deep analysis

A small, well-precedented subphase - HSTS already had a graded rule
(WEB-HSTS-001) to extend, and this follows the same "new stable ID rather
than mutating the existing one" pattern V1.2.6 established for CSP.

### Added

- `WEB-HSTS-002`: flags an already-valid HSTS policy (non-zero, parseable
  max-age) that omits `includeSubDomains` (LOW), and separately - only for
  a site that has already declared `preload` - flags when the policy
  doesn't meet the browser HSTS preload list's own published minimums
  (max-age >= 1 year AND `includeSubDomains`; INFO, since this is an
  intent-vs-configuration consistency note, not a reduction in the site's
  actual baseline protection). `NOT_APPLICABLE` (not "zero findings")
  whenever HSTS is missing or disabled entirely, so that root cause stays
  WEB-HSTS-001's own finding, never double-counted. Never recommends
  adopting preload itself, per the roadmap's explicit constraint - it only
  checks consistency for a site that already asked for it.
- `hasHstsDirective()` exported from `headers/hsts.ts` (exact,
  case-insensitive directive-name matching for `includeSubDomains`/
  `preload`, deliberately not a substring match) and reused by
  `headers/hsts-deep.ts`, alongside the existing `parseMaxAge()`, now also
  exported for reuse rather than duplicated.
- 12 new golden tests.

### Changed

- `RULESET_VERSION` bumped `1.2.2` -> `1.2.3` (1 rule added).
- No existing golden fixture needed updating - every "well-configured"
  fixture's HSTS value already includes `includeSubDomains` and never
  declares `preload`, so this addition produced zero drift.

## V1.2.6 - CSP deep analysis

The largest remaining V1.2 subphase, split into two new, stable rule IDs
rather than overloading WEB-CSP-001 (which still means only "CSP present at
all"), per the roadmap's own "keep IDs stable, split logically distinct
problems into separate IDs" guidance.

### Added

- `WEB-CSP-002`: flags a CSP whose effective script directive (`script-src`,
  falling back to `default-src` per the CSP spec's own fallback rule)
  allows `unsafe-eval`, a bare wildcard `*` source, or `unsafe-inline`
  with no nonce/hash source also present in the same directive. Severity
  MEDIUM - the same tier as "CSP missing entirely" (WEB-CSP-001), since
  these gaps provide materially the same lack of script-injection
  protection. Deliberately does NOT flag `unsafe-inline` when a nonce/hash
  is also present (CSP3 browsers ignore `unsafe-inline` in that case - would
  otherwise be a false positive) or a wildcard SUBDOMAIN source like
  `*.cdn.example` (a legitimate, narrower pattern, not a bare wildcard).
- `WEB-CSP-003`: flags a present CSP that leaves `object-src` (falling back
  to `default-src`, a genuine fetch-directive fallback), `base-uri`, or
  `form-action` (neither of which has a `default-src` fallback) completely
  undeclared or set to a bare wildcard. Severity LOW - exploiting either gap
  requires a separate HTML-injection primitive this scanner cannot observe.
  Deliberately does not duplicate `frame-ancestors` coverage (stays
  WEB-FRAME-001's job).
- Both new rules are `NOT_APPLICABLE` (not "zero findings") when no CSP is
  present at all, so "CSP entirely missing" is never double-counted across
  three rule IDs - the same NOT_APPLICABLE-for-"nothing to check" pattern
  WEB-HSTS-001/TLS-CERT-001 already use.
- `packages/security-rules/src/util/csp.ts`: a narrow, intentionally
  partial CSP directive parser (not a full grammar - same design choice as
  the existing frame-ancestors/max-age regexes), implementing the CSP
  spec's own "first directive occurrence wins" and fetch-directive-fallback
  rules, with exact case-sensitive keyword matching (a miscased
  `'Unsafe-Inline'` is not honored by any real browser, so treating it as
  the dangerous keyword would itself be a false positive).
- 22 new golden tests (13 for WEB-CSP-002, 9 for WEB-CSP-003) plus a
  dedicated `fuzz-csp.test.ts` (5 tests) fuzzing the parser directly with
  CSP-shaped adversarial input, on top of the existing
  fuzz-header-parsers.test.ts coverage every RULESET rule already gets.

### Changed

- `RULESET_VERSION` bumped `1.2.1` -> `1.2.2` (2 rules added).
- `scan-integration.test.ts`'s and `concurrency.test.ts`'s "well-configured
  response produces zero findings" fixtures updated to also set
  `object-src 'none'; base-uri 'self'; form-action 'self'` on their CSP -
  documented, deliberate golden-fixture updates (not regressions): without
  them, those fixtures would now legitimately produce 2 new LOW findings
  each (missing base-uri, missing form-action; object-src was already
  covered by the existing `default-src 'self'` fallback).
- `docs/BACKLOG.md`'s "9th security rule" constraint (a V1.1-era note that
  predates the master-prompt-authorized V1.2 roadmap) restated in its real,
  permanent form now that the ruleset has grown to 15 rules: new checks
  always go through the roadmap's own rule-proposal process, never as an
  ad hoc addition.

## V1.2.5 - CORS basic posture

The next V1.2 subphase after the CORP/COOP/COEP trio, following the same
micro-gate workflow. No new observation type required - like CORP/COOP/COEP,
this reads headers already present in `HttpObservation.headers`.

### Added

- `WEB-CORS-001`: flags a response that unconditionally sends both a literal
  wildcard `Access-Control-Allow-Origin: *` and
  `Access-Control-Allow-Credentials: true` - a combination the CORS spec
  itself contradicts (browsers refuse to honor it), but which signals a
  misconfigured/copy-pasted CORS setup. Severity LOW, confidence HIGH.
  Deliberately **passive only**: never sends a probing `Origin` header of
  its own, so it reads only what the existing single root request already
  returns. Does not flag a wildcard origin alone (common, legitimate for
  public APIs), `Access-Control-Allow-Credentials` alone, or a fixed
  specific origin combined with credentials (a legitimate pattern this
  phase cannot distinguish from a reflected one without active probing -
  see the rule's own doc comment).
- 11 new golden tests plus the 2 new header names added to the existing
  fuzz-header-parsers suite.

### Changed

- `RULESET_VERSION` bumped `1.2.0` -> `1.2.1` (1 rule added).
- No existing golden fixture needed updating - no fixture in the suite sets
  `Access-Control-Allow-Origin`/`Access-Control-Allow-Credentials`, so this
  addition produced zero drift in any "well-configured = zero findings"
  test.

### Known limitations

- Cannot detect the more dangerous "reflects an arbitrary Origin back with
  credentials enabled" CORS misconfiguration, since confirming that requires
  sending a probing `Origin` header - explicitly out of scope for this
  phase (see `docs/BACKLOG.md`'s new "CORS arbitrary-origin-reflection
  detection" entry).

## V1.2.2-V1.2.4 - CORP, COOP, COEP

Three narrow, structurally-identical header rules, each following the same
micro-gate workflow as V1.2.1 (contract check -> rule -> golden tests ->
regression -> commit); none required a new observation type since these
are plain header-presence-and-value checks like the existing CSP/HSTS/
nosniff rules.

### Added

- `WEB-CORP-001`: flags `Cross-Origin-Resource-Policy` missing (INFO) or
  present with an unrecognized value (LOW; recognized:
  `same-origin`/`same-site`/`cross-origin`).
- `WEB-COOP-001`: flags `Cross-Origin-Opener-Policy` missing (INFO) or
  unrecognized (LOW; recognized: `unsafe-none`/`same-origin-allow-popups`/
  `same-origin`/`noopener-allow-popups`).
- `WEB-COEP-001`: flags `Cross-Origin-Embedder-Policy` missing (INFO) or
  unrecognized (LOW; recognized: `unsafe-none`/`require-corp`/
  `credentialless`).
- 22 new golden tests (7-8 per rule) plus the 3 new header names added to
  the existing fuzz-header-parsers suite.

### Changed

- `RULESET_VERSION` bumped `1.1.0` -> `1.2.0` (3 rules added).
- `scan-integration.test.ts`'s and `concurrency.test.ts`'s "well-configured
  response produces zero findings" fixtures updated to also set these 3
  headers - documented, deliberate golden-fixture updates (not
  regressions): without them, those fixtures would now legitimately
  produce 3 new INFO findings each, since absence of CORP/COOP/COEP is a
  real, correctly-detected fact about a fixture that doesn't set them.
  Fixtures representing intentionally-incomplete configurations (B/C in
  `concurrency.test.ts`, the "missing CSP" case in
  `scan-integration.test.ts`) had their expected finding-ID lists extended
  to include the 3 new rule IDs, since those fixtures genuinely don't set
  these headers either.

### Fixed (incidental, found during this subphase)

- `fuzz-header-parsers.test.ts` (committed during V1.1) contained a raw
  NUL byte and a raw U+2028 LINE SEPARATOR character in its fuzz alphabet
  array, in place of two intended plain-space characters - harmless to
  test correctness (the file was valid UTF-8 and every test using it
  passed), but caused `grep`/`file` to misidentify the file as binary.
  Rewritten with explicit-intent-only characters.

## V1.2.1 - Cookies

The first subphase of V1.2 (Web/Browser Posture Expansion), following
V1.1's hardening certification (`docs/CURRENT_STATE.md`).

### Added

- `WEB-COOKIES-001`, the 9th rule: flags an individual `Set-Cookie` cookie
  (by name) missing `Secure` (checked only when the response was served
  over HTTPS), `HttpOnly`, or a `SameSite` declaration, or combining
  `SameSite=None` without `Secure`. Every finding is capped at MEDIUM
  severity at most, deliberately - the rule observes only a cookie's
  declared attributes, never its value, so it has no way to distinguish a
  session cookie from an inconsequential one and never guesses. Full
  reasoning in the rule's own doc comment
  (`packages/security-rules/src/headers/cookies.ts`).
- `CookieObservation` contract type (`packages/contracts`): name and
  structural attributes only - the cookie value is never part of this
  type, by construction.
- `http/cookies.ts`'s `parseCookieObservations`, run before header
  redaction so cookie structure survives while `Set-Cookie` itself remains
  fully redacted from `HttpObservation.headers`, exactly as before this
  feature existed. See `docs/DATA_HANDLING.md`.
- Golden tests (12 cases), a fuzz test proving the parser never throws on
  arbitrary/adversarial Set-Cookie strings, and a real-socket integration
  test proving the cookie value never appears anywhere in observations or
  findings.

### Changed

- `RULESET_VERSION` bumped `1.0.0` -> `1.1.0` (a rule was added; the
  scoring formula itself did not change, so `scoringVersion` is untouched -
  see this project's own contract-versioning rule).
- `HttpObservation` gained a required `cookies: CookieObservation[]` field.
  Not a public/JSON-contract change - `ScanObservations`/`HttpObservation`
  are internal-only and never serialized into `ScanResult`.

## V1.1 - Hardening, adversarial testing & reliability

Scope: harden the existing 8-rule V1 scanner against false negatives in
target safety, false positives in findings, false success states,
uncaught exceptions, hangs, resource leaks, and non-determinism. No new
check families, no 9th security rule, no new commercial/SaaS surface.

### Added

- `AbortSignal` cancellation threaded end-to-end: `scan({ signal })`
  propagates through DNS resolution, HTTP requests, TLS certificate
  inspection, and observation collection. Aborting destroys in-flight
  sockets immediately; `scan()` never throws on abort, resolving instead to
  a well-formed `ScanResult`.
- An injectable clock (`now?: () => number`) on `inspectTlsCertificate` for
  deterministic `daysUntilExpiration` boundary testing, kept separate from
  the real-clock-dependent `authorized`/`authorizationError` fields.
- Atomic `--output` file writes in the CLI (write-to-temp, then rename;
  best-effort temp cleanup on failure) - no more risk of a partially
  written report on disk after a mid-write failure.
- Duplicate-CLI-flag rejection (`--url` twice, `--format` twice, etc. now
  fails with a clear argument error instead of silently using the last
  value).
- Expanded header redaction: `X-Csrf-Token`, `X-Xsrf-Token`,
  `X-Access-Token`, `X-Session-Token`, `X-Refresh-Token`,
  `X-Forwarded-Authorization` added to the set of headers dropped entirely
  from every `HttpObservation`.
- A CLI-level "zero coverage" honesty message: a scan where every check
  failed now prints `Security score: NOT AVAILABLE` with an explanation,
  instead of a numeric score that happens to be 100 with no context.
- Property-based tests (`fast-check`, new devDependency, used narrowly) for
  IP classification, score bounds, and fingerprint determinism.
- Fuzz-style tests for the target-URL parser and every header/policy
  parser in `security-rules` (CSP frame-ancestors, HSTS max-age,
  Referrer-Policy token resolution, and the rest of `RULESET`), asserting
  none of them ever throw or hang on arbitrary/adversarial input.
- A canonical `security-invariants.test.ts` suite explicitly asserting all
  7 named security invariants in one file (see `docs/HARDENING_REVIEW.md`).
- An external-consumer test (`apps/cli/test/external-consumer.test.ts`)
  proving `@owasp-web-auditor/scanner-core`'s package `exports` field
  genuinely restricts consumers to its intended public API, using a real,
  separate `node` process rather than vitest's own bundler-aware resolver.
- `.nvmrc` (pins Node 20, matching the existing `engines` field).
- New documentation: `docs/DEPENDENCY_AUDIT.md`, `docs/DATA_HANDLING.md`,
  `docs/PERFORMANCE_BASELINE.md`, `docs/HARDENING_REVIEW.md`,
  `docs/BACKLOG.md`, this changelog.

### Fixed

- **Resource leak**: the `TOTAL_TIMEOUT` error path in `http/request.ts`
  rejected without calling `req.destroy()` first (every other timeout path
  did), leaking the underlying socket on every request that hit the
  total-timeout deadline. Found via a socket-count assertion in
  `test/resource-exhaustion.test.ts`, not by inspection.
- **Referrer-Policy semantics bug**: the rule previously flagged
  `unsafe-url` as weak wherever it appeared in a comma-separated
  `Referrer-Policy` value, even when a later, stronger token in the same
  value would be the one an actual browser resolves to. Rewritten to
  implement the real Referrer Policy spec's parsing algorithm
  (last-*recognized*-token-wins, unrecognized tokens skipped).
- Several test-infrastructure fragility issues in the fixture server
  harness: a hanging `afterEach` when a fixture server didn't proactively
  close sockets it had accepted (fixed via a shared
  `trackAndForceClose()` helper); an uncaught async `EAFNOSUPPORT` crash
  when a sandbox lacked IPv6 loopback (fixed via a proper `'error'`-event
  rejection in `listenAndResolve()`); a hostname-mismatch false result
  caused by a default fixture certificate missing a matching SAN entry.

### Changed

- `collectObservations` (the acquisition path `scan()` actually uses) now
  explicitly defaults `consumeBody: false` at its own call site, making
  "the production scan path never downloads bodies" an explicit,
  documented default rather than an inherited one from a lower layer.
- `docs/SECURITY_MODEL.md` and `docs/SCANNER.md` updated with the hardening
  findings above (secret redaction list, resource-exhaustion/cancellation
  section, coverage/score-honesty section, rule-level parsing notes from
  the false-positive/negative review).

### Security

- No new vulnerabilities introduced. One genuine resource-leak bug found
  and fixed (see Fixed, above). No SSRF/DNS-rebinding/redirect-safety
  regressions found under adversarial testing - the existing defenses held;
  hardening work here added proof (adversarial test coverage), not new
  defensive code, for that surface. Full write-up:
  `docs/HARDENING_REVIEW.md`.

### Known limitations

See `docs/SECURITY_MODEL.md`'s "Known limitations" section and
`docs/SCANNER.md`'s "Known limitations (V1)" section for the complete,
current list. Notably: 5 `pnpm audit` advisories remain in the
`vitest`/`vite`/`esbuild` devDependency chain, classified DEV ONLY / NOT
REACHABLE and deliberately deferred (see `docs/DEPENDENCY_AUDIT.md` and
`docs/BACKLOG.md`) rather than force-upgraded mid-hardening-pass.

## V1.0 - Initial scanner

The original 8-rule passive web security posture scanner: SSRF-safe target
resolution, DNS-rebinding-safe pinned connections, redirect-chain
revalidation, TLS certificate inspection, deterministic table-driven
scoring with coverage, and human/JSON CLI output. See `docs/SCANNER.md` and
`docs/SECURITY_MODEL.md` for the full V1 design as it stands today (both
documents have been updated in place through V1.1 rather than forked, since
V1.1 is hardening of the same design, not a redesign).
