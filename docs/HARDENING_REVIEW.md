# Hardening Review (V1.1)

A layer-by-layer adversarial review of the existing V1 scanner: for each
threat considered, what control already existed, what test was added or
run to actually exercise it (not just read the code and assume), what the
result was, what residual risk remains, and the decision taken. This
document reports what was found, including the negative results ("control
already sufficient, no change made") - the point of this pass was not to
find a fixed quota of bugs, it was to find out where the scanner actually
stood.

No exaggerated guarantees below: findings are marked CONFIRMED (proven by a
real test against real sockets/processes), ASSUMPTION (believed true based
on code inspection but not independently exercised), or NOT TESTED
(explicitly out of this pass's scope).

| # | Threat | Existing control | Test | Result | Residual risk | Decision |
|---|---|---|---|---|---|---|
| 1 | SSRF via literal private/loopback/link-local/metadata IPv4 address | `classifyIpv4` against IANA special-purpose ranges | `ip-classify.test.ts` (37 hand-picked cases) + `property-ip-classify.test.ts` (2000+ generated cases per property, including exhaustive 127.0.0.0/8 and 10.0.0.0/8 range checks) | CONFIRMED blocked in every case tested | Low - range table is a fixed, auditable list; a newly-IANA-reserved range would need a manual update | No code change; test coverage strengthened |
| 2 | SSRF via IPv6 loopback/ULA/link-local | `classifyIpv6` | `ip-classify.test.ts`, `ssrf.test.ts` | CONFIRMED blocked | Low | No code change |
| 3 | SSRF via IPv4-mapped/compatible/6to4/NAT64 IPv6 embedding (classic blocklist bypass) | Transition-mechanism unwrapping in `classifyIpv6` | `property-ip-classify.test.ts`'s dedicated "IPv4-mapped IPv6 embedding is always consistent with the embedded IPv4's own verdict" property (1000 generated cases) | CONFIRMED consistent in every generated case | Low | No code change |
| 4 | DNS rebinding (validate address A, connect to independently-re-resolved address B) | Pinned-lookup architecture (`resolveSafely` resolves once, `pinned-lookup.ts` forces that exact address into the connection) | `dns-rebinding.test.ts`, `pinned-lookup.test.ts` (real DNS server returning different answers across calls) | CONFIRMED - the connection always uses the pinned address, never re-resolves | Low - relies on Node's documented `lookup` option behavior for `http.request`/`tls.connect`, which is stable API | No code change |
| 5 | SSRF via a redirect to a private target (rather than the initial URL) | `fetchWithRedirects` re-runs full validation on every hop | `redirect-ssrf.test.ts`, `redirect-matrix.test.ts` (11 cases), `security-invariants.test.ts` INVARIANT 2 | CONFIRMED - private-IP redirect target never receives a connection (verified via a request counter on the fixture, not just an error being thrown) | Low | No code change |
| 6 | Redirect loops / unbounded redirect chains | `maxRedirects` hard limit | `redirect-ssrf.test.ts` (loop + long-chain cases) | CONFIRMED bounded | Low | No code change |
| 7 | Malformed/adversarial URL input crashing or hanging the target normalizer | `normalizeTarget`'s `URL` parsing + validation | `target-normalize.test.ts` (hand-picked) + `fuzz-target-normalize.test.ts` (3000-run fuzz: arbitrary strings, URL-flavored character fuzzing, determinism check) | CONFIRMED - every input either normalizes correctly or throws `InvalidTargetError`, nothing else, across 3000+ generated inputs per property | Low | No code change |
| 8 | Malformed/adversarial header values crashing a rule's parser (CSP frame-ancestors regex, HSTS max-age regex, Referrer-Policy token walk) | Narrow, purpose-built regexes/string splits in each rule | `fuzz-header-parsers.test.ts` (2000-run fuzz across all 6 header-reading rules, all header slots, policy-flavored character alphabet) | CONFIRMED - every rule always returns a well-formed `RuleResult`, never throws, for every fuzzed input tried | Low | No code change |
| 9 | Referrer-Policy weak-value detection giving a false positive on a spec-compliant fallback list | (found during this pass) original implementation flagged `unsafe-url` anywhere in a comma-joined value | `golden/referrer.test.ts` (new cases: `unsafe-url, strict-origin-when-cross-origin` must NOT be flagged) | **BUG CONFIRMED AND FIXED** - see `security-rules/src/headers/referrer.ts`'s `resolveEffectivePolicy` | None remaining for this specific case | Fixed, regression-tested |
| 10 | Node's own header dedup/case-normalization behavior assumed rather than verified | (implicit assumption in header-reading code) | `header-dedup.test.ts` (real-socket tests proving lowercasing, comma-joining vs. discard-first-only per header, trailing-whitespace trimming) | CONFIRMED - behavior verified empirically matches what the rules assume | Low | No code change; assumptions converted to proven facts with tests |
| 11 | TLS handshake failure (self-signed, expired, hostname-mismatched, empty-subject cert) crashing or hanging the scanner instead of producing a graded finding | `rejectUnauthorized: false` + explicit `authorized`/`authorizationError` capture | `tls-hardening.test.ts` (15 real-socket cases: hostname mismatch, self-signed, empty subject, silent TLS peer, non-TLS port) | CONFIRMED - every case produces a clean observation or a specific `NetworkErrorCode`, never a hang or an uncaught exception | Low; IPv6-over-TLS case gracefully skips in sandboxes lacking IPv6 loopback (ASSUMPTION for those environments only) | No code change |
| 12 | `daysUntilExpiration` boundary correctness untestable without waiting for a real certificate to actually approach expiry | (none - `Date.now()` used directly) | Added injectable `now?: () => number` option | CONFIRMED via deterministic fixed-clock tests | Low | Added (feature, not a fix) |
| 13 | Resource exhaustion via a slowloris-style peer (bytes trickled forever, never completing) | `totalTimeoutMs` absolute deadline | `resource-exhaustion.test.ts` ("a slow-but-never-silent peer... is still bounded by the TOTAL timeout, not fooled into resetting an idle timer forever") | CONFIRMED bounded | Low | No code change |
| 14 | Socket/connection leak on the total-timeout path | (assumed all timeout paths destroyed their socket) | `resource-exhaustion.test.ts` socket-count assertion | **BUG CONFIRMED AND FIXED** - `TOTAL_TIMEOUT` handler in `http/request.ts` was missing `req.destroy()` | None remaining for this path | Fixed, regression-tested |
| 15 | Concurrent scans cross-contaminating findings/state | (assumed stateless per-call design) | `concurrency.test.ts` (30 simultaneous scans across 3 differently-configured targets; separate aliasing test for repeated `collectObservations` calls against the same target) | CONFIRMED no cross-contamination | Low | No code change |
| 16 | Cancellation (`AbortSignal`) not actually tearing down in-flight sockets, or leaking event listeners on a reused signal | (feature added this pass) | `cancellation.test.ts` (5 cases, including a `getEventListeners` leak check) | CONFIRMED sockets destroyed promptly, no listener leak | Low | Added (feature) |
| 17 | Duplicate/malformed CLI arguments silently using the last value or crashing with a stack trace | (none for duplicates; numeric validation existed for `--timeout`) | `args.test.ts` (duplicate flags, negative/zero/NaN/Infinity `--timeout`, missing `--url` value) | Duplicates previously silently accepted the last value - **GAP CONFIRMED AND FIXED** (now a clear `CliArgError`) | Low | Fixed, regression-tested |
| 18 | `--output` write failure (unwritable path, disk full mid-write) leaving a partially-written or missing report with no clear diagnostic | (direct `writeFile`, no atomicity) | `e2e-stdio.test.ts` ("an unwritable --output path... fails cleanly: exit 3, a plain message on stderr, no stack trace, no partial file") | **GAP CONFIRMED AND FIXED** - rewritten as write-to-temp-then-rename with cleanup on failure | Low - a crash between `rename()` and process exit is an OS-level atomicity guarantee, not this code's concern | Fixed, regression-tested |
| 19 | Stray `console.log`/diagnostic output leaking into `--format json`'s stdout, breaking `JSON.parse` for a downstream consumer | (assumed clean by convention) | `e2e-stdio.test.ts` (6 real-subprocess cases spawning the actual CLI, not just unit-testing the formatter functions) + `security-invariants.test.ts` INVARIANT 7 | CONFIRMED clean in every case tested | Low | No code change |
| 20 | Credential/session material (Authorization, Cookie, API keys, CSRF/session/refresh tokens) ending up in a `Finding`'s evidence, a log line, or JSON output | `redact.ts` allowlist-drop | `redact.test.ts` (33 cases via `it.each`, including the negative case: `WWW-Authenticate` must NOT be dropped) | CONFIRMED for the full expanded list (7 new header names added this pass); CONFIRMED negative case (challenge headers preserved) | Low - name-exact-match only; a credential sent under an unlisted custom header name would not be caught (documented, not silently assumed safe) | Redaction list expanded; documented explicitly in `docs/DATA_HANDLING.md` |
| 21 | A scan where every check failed presenting as a numeric score that reads as "secure" (100/100 with 0% coverage) | Score/coverage were already two separate numbers in the JSON contract | `format.test.ts` (new "SECURITY INVARIANT" 0%-coverage test + control PARTIAL-coverage test), `score.test.ts` (new monotonicity/bounds invariants + documentation test) | **HONESTY GAP CONFIRMED AND FIXED at the display layer** - CLI now prints `NOT AVAILABLE` with an explanation instead of a bare `100/100` when coverage is 0 | Low for the CLI; a raw JSON consumer must still independently check `coverage` themselves (documented in `docs/SCANNER.md`) | Fixed at CLI display layer only; scoring formula deliberately left unchanged (it was already mathematically correct) |
| 22 | Duplicate findings within a single scan (same underlying issue reported twice) | Fingerprint includes `ruleId` structurally; each rule runs exactly once per scan | `determinism.test.ts` ("no two findings in a single scan ever share a fingerprint", against a real fixture with a fixed injected clock) | CONFIRMED structurally impossible in the current single-pass-per-rule architecture, not just empirically absent | Low | No code change; proof added |
| 23 | Non-determinism across repeated scans of the identical fixed target | (assumed deterministic - no randomness in the pipeline) | `determinism.test.ts` (two full pipeline runs against the same fixture, fixed injected clock) | CONFIRMED identical results across repeated runs | Low | No code change |
| 24 | Property-based/fuzz gaps in areas not covered by hand-picked examples (IP classification edge cases, score bounds under adversarial finding combinations, fingerprint collisions across generated inputs) | Hand-picked example tests only | `property-ip-classify.test.ts`, `property-score.test.ts`, `property-fingerprint.test.ts` (fast-check, ~5500 generated cases total across all three files) | CONFIRMED no crashes/bound violations/collisions found across all generated cases run | Low - property testing widens coverage, doesn't prove universal correctness | Added (test coverage) |
| 25 | Package `exports` field not actually restricting consumers to the intended public API (deep imports into internal modules working "by accident") | `exports: {".": {...}}` only, no wildcard | `external-consumer.test.ts` (real separate `node` process; deep import into `dist/http/request.js` and into raw `src/` both attempted) | CONFIRMED - both deep-import attempts rejected with `ERR_PACKAGE_PATH_NOT_EXPORTED` | Low | No code change; proof added |
| 26 | Supply-chain risk from runtime dependencies | (V1 already had zero external runtime dependencies) | `docs/DEPENDENCY_AUDIT.md` full inventory + `pnpm audit` | CONFIRMED zero runtime dependencies; 5 advisories found, all classified DEV ONLY / NOT REACHABLE (vitest/vite/esbuild devDependency chain) | Low - documented, deferred with justification, not silently ignored | No code change; documented and tracked in `docs/BACKLOG.md` |

## Explicit checks NOT performed in this pass (NOT TESTED, not ASSUMPTION)

- Split-horizon DNS / anycast-specific rebinding scenarios beyond what a
  standard local test DNS server can simulate.
- Behavior under actual OS-level resource pressure (file descriptor
  exhaustion, out-of-memory) - the resource-leak tests prove the scanner's
  *own* code doesn't leak sockets under normal operation, not that it
  degrades gracefully when the OS itself is starved.
- Any real-network target beyond the manual smoke test described in the
  final report (spec's own instruction: automated tests must not depend on
  the internet; a manual, non-CI smoke test against public benign targets
  is separate and is documented as such).

## Canonical invariant suite

The 7 named security invariants this hardening pass explicitly holds itself
to are asserted together, by name, in
`packages/scanner-core/test/security-invariants.test.ts`:

1. PRIVATE DESTINATION -> NEVER CONNECT
2. UNVALIDATED REDIRECT -> NEVER FOLLOW
3. FAILED CHECK -> NEVER PASS
4. FAILED CHECK -> NEVER CREATE ABSENCE FINDING
5. LOW CONFIDENCE -> ZERO SCORE PENALTY
6. ALL CHECKS FAILED -> NEVER LOOK LIKE 100% SECURITY
7. JSON MODE -> STDOUT ALWAYS VALID JSON

Each is also covered in depth by a dedicated test file (cross-referenced in
that file's own comments); the canonical suite's role is to make all seven
visible and explicit in one place, not to be the only place they're tested.
