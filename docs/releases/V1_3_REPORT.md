# V1.3 Report - TLS/PKI (Certificate Key Strength)

## SCOPE

The master prompt's roadmap describes V1.3 as a flat list: "protocol
version negotiation, cipher suite classification, certificate chain
depth, key algorithm/size, ALPN observation." Unlike V1.2, this list was
not pre-broken into numbered subphases, so the subphase decomposition
below is this project's own reasoned proposal, documented as such at the
time (see `docs/releases/V1_2_REPORT.md`'s NEXT VERSION section and the
V1.2->V1.3 transition status report). V1.3 shipped exactly one subphase,
V1.3.1, before being deliberately closed at this scope: extending TLS
observation (protocol, cipher name/standard name, ALPN protocol, key
algorithm/size) on the existing certificate-inspection connection, and one
new rule, `TLS-KEY-001`, grading certificate key size. The other three
items on the flat list - protocol-version grading, cipher-suite grading,
and certificate chain-depth analysis - were evaluated against this
project's own "rule quality bar" and found NOT YET IMPLEMENTABLE
defensibly; each was deliberately deferred with the specific, verified
reasoning recorded below and in `docs/BACKLOG.md`, rather than shipped as
a rule that could never observe its own failure condition.

## BASELINE

- `docs/releases/V1_2_REPORT.md` / `docs/CURRENT_STATE.md` (V1.2 GATE):
  437 test cases, 49 files, 17 rules, all gates green, no known
  regressions.
- `pnpm lint`/`typecheck`/`test`/`build` all green at the V1.2 -> V1.3
  transition point (re-verified, not assumed).

## NEW CAPABILITIES

One new rule, following CONTRACT -> OBSERVATION -> FIXTURE -> RULE ->
FINDING -> SCORING -> OUTPUT -> DOCUMENTATION:

- `TLS-KEY-001` (V1.3.1) - flags a certificate whose public key is RSA
  below 2048 bits or EC below 224 bits (CA/Browser Forum Baseline
  Requirements and NIST SP 800-57 minimums, respectively), HIGH
  severity/HIGH confidence. Fires ONLY when the algorithm is positively
  identified (`keyType` is `"RSA"` or `"EC"`, never a guess for
  `"unknown"` - e.g. Ed25519/Ed448, or any key whose identifying fields
  Node did not surface).
- `TlsCertificateObservation` (internal-only, never part of the public
  `ScanResult` JSON) extended with six new optional fields captured from
  the SAME already-established TLS socket `TLS-CERT-001` already
  inspects - no new handshake, no new `tls.connect()` call: `protocol`,
  `cipherName`, `cipherStandardName`, `alpnProtocol`, `keyType`
  (new `TlsKeyType` union), `keyBits`. Four of these (`protocol`,
  `cipherName`, `cipherStandardName`, `alpnProtocol`) are observed and
  available for future rules but are NOT yet graded by any rule - see
  KNOWN LIMITATIONS.
- `ALPNProtocols: ["h2", "http/1.1"]` added to the existing
  `tls.connect()` options purely so `socket.alpnProtocol` has a value to
  report when the server participates in ALPN - verified not to change
  which certificate is presented or which cipher/protocol version gets
  negotiated.

## FILES CHANGED

1 commit on top of the V1.2 GATE baseline (`9a52a74..30a836a`), touching 2
existing source files with additive-only changes
(`packages/contracts/src/observation.ts`,
`packages/scanner-core/src/tls/inspect.ts`), the ruleset index
(`packages/security-rules/src/index.ts`, `RULESET_VERSION` progressing
`1.2.4 -> 1.3.0`), 1 new rule file
(`packages/security-rules/src/tls/key-strength.ts`), 1 new golden test
file (15 tests), and 4 documentation files
(`docs/BACKLOG.md`, `docs/SCANNER.md`, `docs/CURRENT_STATE.md`,
`CHANGELOG.md`). Full list: `git diff 9a52a74..30a836a --stat`.

## RULES ADDED

`TLS-KEY-001` - 1 rule, taking the ruleset from 17 to 18.

## RULES MODIFIED

None. `TLS-CERT-001`'s own `evaluate()` logic is untouched - confirmed via
`git diff 9a52a74..30a836a --stat`, which shows no rule-source file other
than the new `tls/key-strength.ts` was added under
`packages/security-rules/src/tls/`, and `tls/cert.ts` does not appear in
the diff at all.

## SECURITY IMPACT

Net positive, no regressions, no new network primitive. `TLS-KEY-001`
reads facts captured on the exact same TLS connection `TLS-CERT-001`
already establishes - no second handshake, no change to target
resolution, DNS-rebinding-safe pinning, or the TLS client's negotiation
settings (`minVersion`/`ciphers` remain unset, i.e. still Node's secure
defaults). The one connection-option addition (`ALPNProtocols`) is
observational only, verified against Node's TLS semantics before being
added (see `packages/scanner-core/src/tls/inspect.ts`'s inline comments).

## TESTS BEFORE

437 test cases (49 files), per BASELINE above.

## TESTS AFTER

452 test cases (50 files), all passing, verified via `pnpm test` on the
final commit.

## REGRESSIONS FOUND

None. No golden-fixture drift: the shared self-signed test fixture
certificate (`getSelfSignedCert()`) is generated at `rsa:2048`, exactly at
`TLS-KEY-001`'s own minimum, so `scan-integration.test.ts`'s
"well-configured HTTPS" fixture continues to produce zero findings - this
boundary is itself asserted by a dedicated golden test rather than merely
observed.

## REGRESSIONS FIXED

Not applicable (none found).

## KNOWN LIMITATIONS

Three items from the master prompt's flat V1.3 description were
deliberately NOT implemented this version, each for a specific, verified
reason (all recorded in `docs/BACKLOG.md` and in
`packages/security-rules/src/tls/key-strength.ts`'s own doc comment):

- **TLS protocol-version grading**: this scanner's TLS client sets no
  explicit `minVersion`, so it inherits Node's default floor of TLSv1.2 -
  a server that only supports TLS 1.0/1.1 fails the handshake outright
  (`TLS_HANDSHAKE_FAILED`) rather than completing a scan with an
  observable low protocol version. A rule grading `protocol` today could
  never see the failure condition it exists to detect.
- **TLS cipher-suite grading**: verified directly against this runtime's
  `tls.DEFAULT_CIPHERS` that Node's own default client cipher list
  already excludes every classically-weak cipher family
  (`!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5:!PSK:!SRP:!CAMELLIA`), and this
  scanner sets no `ciphers` override - so a weak cipher can never actually
  be the one negotiated and observed. Same underlying cause as the
  protocol-version item.
- **Certificate chain depth/completeness analysis**: blocked on a genuine,
  not-yet-resolved empirical question - whether Node's `issuerCertificate`
  chain on `getPeerCertificate(true)` reflects only what the server
  itself sent, or is silently completed/reordered against the local trust
  store. That distinction changes what a "chain depth" finding could
  honestly claim, and needs a dedicated investigation (e.g. a fixture
  server that deliberately omits an intermediate) before any rule is
  written.

All three would require a deliberately-scoped, separately-reviewed change
(most plausibly: dedicated additional probe connections with lowered
`minVersion` or widened `ciphers`, used ONLY for observation and never for
the primary certificate-inspection connection) rather than a one-line
addition alongside `TLS-KEY-001` - out of scope for this version.
`alpnProtocol` is captured but intentionally never graded at all (no
defensible good/bad signal exists for which ALPN protocol a server
selects) - a documented non-goal, not a deferred item.

## PERFORMANCE IMPACT

None measurable. `TLS-KEY-001` is a pure function over an already-captured
observation - no new network request, no new connection. The `ALPNProtocols`
addition to the existing `tls.connect()` call adds negotiation data to the
same TLS ClientHello already being sent, not a new round trip.

## NEXT VERSION

Per direct instruction, V1.3 is closed at this scope (`TLS-KEY-001` only)
rather than continuing to scope the three deferred TLS items now. V1.4 -
DNS posture (A/AAAA/CNAME/NS/MX/TXT/CAA records, DNSSEC status, CAA
policy) is next. The three deferred V1.3 items remain live
`docs/BACKLOG.md` entries and may be picked up as a dedicated pass at any
future point without blocking V1.4 - none of V1.4's scope depends on them.
Per the roadmap's own explicit constraint, V1.4's low-level DNS primitives
must share no behavior with the existing SSRF-safe resolver (a DNS-posture
query timing out must never be conflated with, or weaken, the
SSRF-safety resolution path) - this is the first thing V1.4.1's own
scoping pass must establish before any DNS-posture code is written. See
`docs/CURRENT_STATE.md` for the audit confirming V1.3 is certified green
at this scope.
