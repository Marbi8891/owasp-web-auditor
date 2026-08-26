# Security Model

This document is the authoritative description of what this scanner does
and does not do to the network, and why it is safe to run against a target
you're authorized to test.

## Passive only, no exploitation

The scanner issues plain `GET` requests to the root path of a target and
follows redirects. It never sends payloads, never attempts authentication,
never brute-forces anything, never enumerates directories, and never probes
ports other than the one implied by the target URL (default 80/443). See
`docs/SCANNER.md` for the full scope statement.

Response bodies are read only up to `maxResponseBytes` and are never parsed
or acted upon - every rule in `packages/security-rules` looks only at the
status code, the response headers, and (when applicable) the TLS
certificate.

## SSRF protection

Before any connection is opened, the destination is validated in
`packages/scanner-core/src/target/ip-classify.ts` against the IANA
special-purpose address registries for both IPv4 and IPv6:

- IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`,
  `169.254.0.0/16` (includes cloud metadata services such as
  `169.254.169.254`), `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`,
  `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`,
  `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32`.
- IPv6: `::1` (loopback), `::` (unspecified), `fc00::/7` (ULA),
  `fe80::/10` (link-local), `2001:db8::/32` (documentation), `ff00::/8`
  (multicast), `100::/64` (discard-only).
- **Transition-mechanism unwrapping**: IPv4-mapped (`::ffff:0:0/96`),
  IPv4-compatible (deprecated `::x.x.x.x`), 6to4 (`2002::/16`), and NAT64
  (`64:ff9b::/96`) addresses have their embedded IPv4 address extracted and
  classified against the same IPv4 policy. This closes a well-known SSRF
  bypass where e.g. `http://[::ffff:127.0.0.1]` would otherwise sail past an
  IPv6-naive blocklist.

A literal IP target is classified directly. A hostname is resolved via
`dns.promises.lookup(hostname, { all: true })` and **every** returned
address is classified - if any one of them is blocked, the whole resolution
is rejected, even if a different candidate would have been fine. This
matters because retry/happy-eyeballs logic elsewhere could otherwise end up
using the blocked one.

## DNS rebinding strategy

The classic bypass: resolve a hostname, validate the address, then let the
HTTP client re-resolve the *same hostname* independently when it actually
connects - a second DNS response (from a short-TTL record, or an
attacker-controlled resolver) can return a private address that never went
through validation.

This scanner closes that gap structurally, not by re-checking faster:

1. `target/resolve.ts`'s `resolveSafely()` performs DNS resolution and
   validation exactly once per connection attempt, returning one **pinned**
   address.
2. `http/pinned-lookup.ts` builds a custom `lookup` function passed to
   Node's `http.request`/`https.request` (and to `tls.connect` for
   certificate inspection) that **always returns that exact pinned
   address**, ignoring whatever hostname Node asks it to resolve.
3. Because Node's connection machinery calls this `lookup` function
   immediately before opening the socket, there is no second, independent
   DNS resolution for that connection - the address that was validated is
   the address that gets connected to, with no time-of-check/time-of-use
   window in between.
4. TLS server-name verification (SNI, hostname/cert matching) still uses the
   real hostname (`servername` is set independently of the connection
   address), so certificate validation is unaffected by the pinning.

Every redirect hop repeats this from scratch (see below), so a hostname
that resolves safely on the first request but is rebound before a later
redirect is still caught.

## Redirect safety

`http/fetch.ts`'s `fetchWithRedirects()` loop re-runs the *entire* pipeline
for every hop, including the first request: parse the `Location` header as
a URL, reject non-http(s) schemes, resolve DNS, validate every address, pin
the connection. A public site that responds `302 Location:
http://127.0.0.1/` is blocked at the second hop's resolution step, before
any request is sent to `127.0.0.1` - proven by
`packages/scanner-core/test/redirect-ssrf.test.ts`.

Redirects are bounded by `maxRedirects` (default 5); exceeding it raises
`LimitExceededError` rather than looping forever.

## Network limits

Centralized in `packages/scanner-core/src/http/limits.ts`
(`DEFAULT_LIMITS`), never invented ad hoc per call site:

| Limit | Default | Purpose |
|---|---|---|
| `connectTimeoutMs` | 5000 | Cap on TCP/TLS connection establishment |
| `readTimeoutMs` | 10000 | Socket inactivity timeout |
| `totalTimeoutMs` | 20000 | Absolute deadline for one request, connect through body |
| `dnsTimeoutMs` | 5000 | Cap on DNS resolution |
| `maxRedirects` | 5 | Hard stop against infinite/looping redirect chains |
| `maxResponseBytes` | 2 MiB | Hard stop against unbounded body downloads |

`--timeout` on the CLI overrides `totalTimeoutMs` for a single run.

## Identification

Every request carries an honest, identifiable User-Agent:
`OWASP-Web-Auditor/0.1 (+https://github.com/owasp-web-auditor/scanner)`. The
scanner never impersonates a browser or a well-known crawler (spec #12).

## TLS inspection: `rejectUnauthorized: false` is deliberate

Both the HTTP client (`http/request.ts`) and the certificate inspector
(`tls/inspect.ts`) connect with `rejectUnauthorized: false`. This is
intentional, not a relaxation of security: Node still computes
`socket.authorized` / `socket.authorizationError` correctly regardless of
this flag - it only controls whether the connection is *aborted* on
failure. Setting it to `false` lets the scanner *observe* an invalid,
expired, self-signed, or hostname-mismatched certificate (which is exactly
what TLS-CERT-001 needs to report) instead of the connection dying before
any observation can be made. Trust-worthiness judgment happens exclusively
in the rule, never implicitly in the transport layer.

## Secret redaction

`http/redact.ts` strips `Authorization`, `Proxy-Authorization`, `Cookie`,
`Set-Cookie`, `X-Api-Key`, `Api-Key`, `X-Auth-Token`, `X-Csrf-Token`,
`X-Xsrf-Token`, `X-Access-Token`, `X-Session-Token`, `X-Refresh-Token`, and
`X-Forwarded-Authorization` from every `HttpObservation` entirely (not
masked - removed), before the observation is ever stored, logged, or
serialized to JSON output. `WWW-Authenticate`/`Proxy-Authenticate` are
deliberately kept - they are challenge headers, not credentials, and can be
security-relevant evidence in their own right. Cookies are never sent by
the scanner in the first place (unauthenticated scanning). Only the
*final* response's headers are ever captured - intermediate redirect hops
record just `fromUrl`/`toUrl`/status code, so a `Set-Cookie` on an
intermediate hop is never read into memory at all, redacted or not. Full
inventory of what is/isn't retained: `docs/DATA_HANDLING.md`.

**One deliberate, narrow exception (V1.2.1):** `Set-Cookie`'s *structure*
(cookie name and declared attributes - `Secure`/`HttpOnly`/`SameSite`/
`Domain`/`Path`/the `__Host-`/`__Secure-` name prefixes) is extracted by
`http/cookies.ts` and kept in `HttpObservation.cookies` for
WEB-COOKIES-001, since a cookie's structural policy is not secret - only
its VALUE is. The value is never read at all, at any layer - not
redacted-in-place, not hashed, not truncated - `parseCookieObservations`
simply never looks past the name in the `name=value` pair. This is proven,
not merely asserted: `test/cookies-integration.test.ts` sets a cookie
containing a marker string over a real socket and asserts that string
appears nowhere in the resulting observations or findings, even as
`HttpObservation.headers["set-cookie"]` remains fully absent (still
redacted, exactly as before this feature existed).

## Resource exhaustion, cancellation, and leak safety (V1.1 hardening)

Every network operation is bounded and cancellable end-to-end:

- **AbortSignal threading**: `scan({ signal })` propagates a single
  `AbortController` signal through DNS resolution (`resolveSafely`), the
  HTTP request (`performSingleRequest`), TLS certificate inspection
  (`inspectTlsCertificate`), and the observation-collection layer. Aborting
  destroys in-flight sockets immediately rather than waiting for their own
  timeout to elapse, and `scan()` never throws on abort - it resolves to a
  well-formed `ScanResult` with status reflecting the abort, consistent with
  the general fail-closed-via-safe-result philosophy (verified in
  `test/cancellation.test.ts`, including a check that no listener is leaked
  on a reused signal).
- **Every timeout path destroys its socket.** A real bug was found here
  during hardening: the `TOTAL_TIMEOUT` handler in `http/request.ts`
  rejected without calling `req.destroy()` first (unlike the
  `CONNECT_TIMEOUT`/`READ_TIMEOUT` handlers), leaking the underlying socket
  on every request that hit the total-timeout deadline. Found via a
  socket-count assertion, not by inspection - see `KNOWN LIMITATIONS FIXED`
  in `docs/HARDENING_REVIEW.md`. Fixed and regression-tested
  (`test/resource-exhaustion.test.ts`).
- **Slowloris resistance**: a peer that trickles one byte at a time forever
  is still bounded by `totalTimeoutMs`, not fooled into resetting an idle
  timer indefinitely (`test/resource-exhaustion.test.ts`).
- **Concurrency isolation**: 30 simultaneous scans against differently
  configured targets never cross-contaminate findings; repeated
  `collectObservations` calls against the same target don't alias shared
  state (`test/concurrency.test.ts`).

## Coverage/score honesty (V1.1 hardening)

`SecurityScore.value` (0-100) and `SecurityScore.coverage` (0-1) are
deliberately independent numbers - the scoring formula is mathematically
correct in isolation (a scan where every check failed has no penalties to
apply, so `value` is `100` by construction), but displaying `100/100` alone
when `coverage` is `0%` reads as "this site is secure" when it actually
means "nothing could be checked." This is fixed at the CLI **display**
layer (`apps/cli/src/format-human.ts`), not by changing the scoring
formula: a scan with `coverage === 0` prints an explicit
`NOT AVAILABLE` message and an explanatory paragraph instead of a numeric
score, and coverage is always printed alongside the score in every other
case. See the monotonicity/bounds invariants in
`packages/scoring/test/score.test.ts` and
`packages/scoring/test/property-score.test.ts`.

## Test-only policy bypass (never reachable from the CLI or public API)

The automated test suite needs to run real HTTP/HTTPS/redirect scenarios
against fixture servers, which necessarily listen on loopback - the exact
address class production code must block. `resolveSafely()` accepts an
internal `{ skipPolicyCheck }` option, and `fetchWithRedirects()` accepts an
`{ allowedTestOrigins: Set<string> }` allow-list keyed by exact `host:port`.

Two things keep this from being a real bypass:

1. **It is per-origin, not global.** The redirect-SSRF test
   (`test/redirect-ssrf.test.ts`) allow-lists only the fixture server's own
   `host:port` for the *first* hop; the redirect target (a different port on
   the same loopback address, standing in for "an internal service") is
   deliberately left off the allow-list, so the real IP-classification
   check still runs and still blocks it.
2. **`scan()` and the CLI never construct or pass this option.** Grep for
   `allowedTestOrigins` / `skipPolicyCheck` outside of `test/` - the only
   callers are test files. There is no CLI flag, environment variable, or
   `ScanOptions` field that reaches it.

## Known limitations

- The safe-target policy blocks by IP address family and range; it does not
  attempt to detect DNS-level tricks beyond rebinding (e.g. it does not
  rate-limit or fingerprint a resolver's behavior over time).
- A target that blocks plain-HTTP connections entirely (e.g. port 80 closed)
  makes WEB-HTTPS-001 report `FAILED`, not "secure" - the scanner cannot
  distinguish "intentionally HTTPS-only" from "network problem" from a
  single failed connection, and never guesses in the direction of a
  favorable finding (spec #18).
- IPv6 zone IDs (`fe80::1%eth0`) are stripped for classification purposes;
  a scan target should not normally include one.
- The certificate's `authorized`/`authorizationError` fields depend on the
  real system clock (Node/OpenSSL compute them internally); only
  `daysUntilExpiration` accepts an injectable clock for deterministic
  testing. Genuinely-dated real certificates (generated with `faketime`,
  gated behind a feature-detection check) are used to test the
  clock-dependent fields instead - see `test/tls-hardening.test.ts`.
- Zero external runtime dependencies (see `docs/DEPENDENCY_AUDIT.md`), but
  five `pnpm audit` advisories exist entirely inside the `vitest`/`vite`/
  `esbuild` *devDependency* chain (test tooling, never invoked when the
  built scanner runs). Classified DEV ONLY / NOT REACHABLE and deliberately
  not force-upgraded in this pass, since the fix requires a major version
  bump to the test runner - tracked in `docs/BACKLOG.md`.
