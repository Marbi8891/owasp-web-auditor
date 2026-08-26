# Data Handling & Privacy (V1.1)

What the scanner reads off the wire, what it keeps, and what it deliberately
throws away before that data ever reaches a `Finding`, a `ScanResult`, a log
line, or disk. This is a factual inventory of the current code, verified
against the source referenced below - not a policy aspiration.

## Response bodies: never read

`collectObservations` (`packages/scanner-core/src/observations/collect.ts`)
is the only acquisition path `scan()` uses, and it hard-codes
`consumeBody: options?.consumeBody ?? false` when calling the underlying
fetch. None of the 8 V1 rules need response body content - all of them
evaluate response headers or the TLS certificate. `performSingleRequest`
(`http/request.ts`) honors `consumeBody: false` by ending the response
stream as soon as headers arrive, so body bytes are never buffered into
memory in the first place; this is also what makes a body-size "zip bomb"
irrelevant to this scanner (spec #28) - there's nothing downstream reading
past the headers to overflow.

The `consumeBody: true` default lives only in the lower-level
`fetchWithRedirects`/`performSingleRequest` primitives, used by the
project's own test suite (e.g. to assert against a fixture's exact response
body) - `scan()` itself never sets it, and there's no CLI flag that can.

## Credential-bearing headers: dropped, not masked, before they're ever stored

`redactHeaders` (`http/redact.ts`) is applied inside `fetchWithRedirects` at
the moment the final response's headers are captured into the
`HttpObservation` - by the time a `ScanObservations` object exists anywhere
in memory, the following are already gone entirely (not present as
`"[REDACTED]"` placeholders - the keys don't exist):
`authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `x-api-key`,
`api-key`, `x-auth-token`, `x-csrf-token`, `x-xsrf-token`,
`x-access-token`, `x-session-token`, `x-refresh-token`,
`x-forwarded-authorization`. This is name-exact-match (case-insensitive),
not a substring/regex heuristic, and is unit-tested against 33 cases
(`scanner-core/test/redact.test.ts`) including the negative case -
`WWW-Authenticate`/`Proxy-Authenticate` are deliberately kept, since they're
challenge headers a security review may need to see, not credentials.

**Intermediate redirect hops never even reach the redaction step**, because
their headers are never captured at all -
`RedirectObservation` (see `fetchWithRedirects`) records only
`fromUrl`/`toUrl`/`statusCode` for each hop. If an intermediate hop set a
`Set-Cookie`, it is never read into any in-memory structure this tool
produces, redacted or not.

## Cookies: structure retained, value never read (V1.2.1)

`Set-Cookie` is a partial exception to "credential-bearing headers are
dropped before storage" above, and it is worth being precise about why.
`http/cookies.ts`'s `parseCookieObservations` runs BEFORE `redactHeaders`
(in `fetchWithRedirects`) and extracts only the cookie's NAME and its
declared attributes (`Secure`, `HttpOnly`, `SameSite`, `Domain`, `Path`,
the `__Host-`/`__Secure-` name prefixes) into `HttpObservation.cookies` -
these are policy metadata, not secrets. The cookie's VALUE - the part that
actually carries a session identifier or other sensitive token - is never
read by this parser at all; it isn't redacted-in-place, hashed, or
truncated, it simply never leaves the raw header string in the first
place. Separately, `HttpObservation.headers["set-cookie"]` is still fully
redacted exactly as before this feature existed - the raw header (name AND
value together) never appears there. `test/cookies-integration.test.ts`
proves this against a real socket: a marker string standing in for a
session token is asserted to appear nowhere in `JSON.stringify()` of
either the observations or the resulting findings.

## What IS retained (and why each piece is needed)

| Data | Where it ends up | Why the scanner needs it |
|---|---|---|
| Final response status code, protocol, URL chain (URLs only, not headers, per hop) | `HttpObservation` | Needed to evaluate HTTPS-upgrade / redirect-safety checks and to report what was actually reached. |
| Final response headers, redacted | `HttpObservation.headers` | Every HEADERS/TRANSPORT rule (CSP, HSTS, X-Frame-Options, etc.) reads these directly; this is the scanner's core function. |
| TLS certificate fields (subject, issuer, validity dates, SAN list, `authorized`/`authorizationError`) | `TlsCertificateObservation` | Needed for the certificate-validity check (`TLS-CERT-001`); no private key material is ever touched (only the peer's own public certificate, which the peer sends unprompted as part of any TLS handshake). |
| The resolved IP address actually connected to | Internal only, used for the SSRF/DNS-rebinding pinning check; not currently surfaced in `Finding` evidence for the public rules. | Needed to detect DNS-rebinding between the safety check and the connection. |

## What is never persisted anywhere, by design

- Response bodies (see above).
- Cookies, in either direction - the scanner sends no `Cookie` header of its
  own (it makes anonymous, unauthenticated GET requests only) and drops any
  `Set-Cookie` it receives before it's ever stored.
- Any form of session/auth material, per the redaction list above.
- Anything about the machine or user running the scanner - there is no
  telemetry, no phone-home, no analytics call anywhere in this codebase.
  The only network calls scanner-core ever makes are the DNS
  resolution and HTTP(S)/TLS connections directly involved in scanning the
  requested target.

## Output surfaces

The CLI (`apps/cli`) writes exactly two things: the report (JSON or human
text, to stdout or `--output` when given) and diagnostic messages (to
stderr only - verified end-to-end in `apps/cli/test/e2e-stdio.test.ts`, not
just asserted by convention). There is no other output surface - no log
file written outside of an explicit `--output` path the user chose, no
temp-directory artifact left behind after a scan (the atomic-write temp
file used for `--output` is renamed into place or removed on failure, never
left orphaned - see `writeReportFile` in `apps/cli/src/index.ts`).

## Logging

`console.log`/`console.warn`/`console.error`/`console.debug` do not appear
anywhere in `packages/scanner-core`, `packages/security-rules`, or
`packages/scoring` (verified by direct search as part of this hardening
pass - zero matches). All console output originates in `apps/cli`, and is
exclusively `console.error` (diagnostics, stderr) or a single
`process.stdout.write` call (the report itself) - there is no separate
logging subsystem to audit.
