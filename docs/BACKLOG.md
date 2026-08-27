# Backlog

Ideas surfaced during V1.1 hardening (and the V1.2+ roadmap scoping) that
are deliberately NOT implemented in the current codebase. Classified
P0 (do next)/P1 (do soon)/P2 (do eventually)/LATER (not yet justified).
Nothing here is implemented by adding it to this list - this is where an
interesting idea goes so it stops competing for attention with the current
phase's actual scope.

## P0

None currently. Nothing found during V1.1 hardening rose to "must fix before
the next phase starts" - the one real bug found (the `TOTAL_TIMEOUT` socket
leak in `http/request.ts`) was fixed immediately during hardening, not
deferred.

## P1

- **Upgrade `vitest`/`vite` past the current 2.x line** to resolve the 5
  `pnpm audit` advisories in that devDependency chain (see
  `docs/DEPENDENCY_AUDIT.md`). Classified P1, not P0, because all 5 are
  DEV ONLY / NOT REACHABLE in the shipped scanner - real but not urgent.
  Requires a major version bump and a full test-suite re-verification pass
  of its own; do this as a dedicated, isolated piece of work, not bundled
  into an unrelated feature phase.
- **CI integration** (spec's own roadmap explicitly defers this - "no
  convertirlos en tests CI" for real-network smoke tests, but a CI job
  running `lint`/`typecheck`/`test`/`build` on every push is a different,
  clearly-justified thing that doesn't exist yet).

## P2

- **JSON Schema for the CLI's JSON output** (`schemas/scan-result.schema.json`,
  validated in tests) - would make the JSON contract's stability
  machine-verifiable, not just documented in `docs/SCANNER.md`.
- **`schemaVersion` field on `ScanResult`** - currently `scannerVersion`/
  `rulesetVersion`/`scoringVersion` cover reproducibility; an explicit
  top-level `schemaVersion` would make the JSON contract's own shape
  independently versioned from the engine versions.

## LATER (real, but not yet justified against current scope)

- **Cross-host redirect risk scoring**: WEB-REDIRECT-001 (V1.2.8)
  deliberately does NOT flag a redirect for changing host, however many
  hosts are involved - cross-host redirects (marketing domain to app
  domain, CDN alias, business domain consolidation) are extremely common
  and legitimate, and grading them requires external context (threat
  intelligence, a known-bad-domain list, an explicit customer-provided
  allowlist of expected destinations) this scanner does not have. A future
  version could accept an optional, user-provided "expected redirect
  targets" allowlist and flag departures from it - but that is a
  fundamentally different, opt-in feature, not a default heuristic, and is
  not scoped for any currently-planned version.
- **CSP style-src deep analysis**: WEB-CSP-002 (V1.2.6) grades only the
  effective SCRIPT directive for unsafe-inline/unsafe-eval/wildcard -
  `style-src` (CSS injection) was deliberately left out of this pass, since
  the master prompt's own CSP deep-analysis scope centered on script
  execution as the highest-impact gap. A `style-src`-focused check (likely
  its own rule ID, e.g. `WEB-CSP-004`) is a reasonable, smaller follow-up:
  CSS injection has a real but narrower blast radius (exfiltration via CSS
  attribute selectors, UI redressing) than script injection.
- **CORS arbitrary-origin-reflection detection**: the genuinely dangerous
  CORS misconfiguration (a server that reflects any request `Origin` back
  verbatim in `Access-Control-Allow-Origin` while also setting
  `Access-Control-Allow-Credentials: true`) requires sending a request with
  a probing `Origin` header and comparing the echoed value - active
  probing, deliberately out of scope for V1.2.5's passive-only
  `WEB-CORS-001`. Surfaced explicitly during V1.2.5 rather than implemented;
  would need its own rule ID (e.g. `WEB-CORS-002`), its own request-budget
  accounting (one extra request per scan), and an explicit decision that a
  benign, non-attacker-controlled test `Origin` value does not count as
  "offensive" under the roadmap's own no-active-exploitation constraint.
- **TLS protocol-version weak detection**: `TlsCertificateObservation.protocol`
  (captured V1.3.1) is observed but not graded by any rule. Node's TLS
  client defaults to `minVersion: TLSv1.2` (no override set anywhere in
  this codebase), so under current client settings `protocol` will only
  ever read "TLSv1.2" or "TLSv1.3" on a successfully completed scan - a
  server that only supports TLS 1.0/1.1 simply fails the handshake
  (`TLS_HANDSHAKE_FAILED`), it never surfaces as a completed scan with an
  observable low protocol version. A rule grading `protocol` today would be
  unable to ever fire against a real weak-protocol server - it would only
  catch a value this client already refuses to negotiate below. Implementing
  this defensibly requires a deliberate, separately-reviewed change: either
  lowering this scanner's own `minVersion` for one dedicated probe
  connection (so a legacy-only server completes a handshake and its actual
  negotiated version becomes observable), or a multi-handshake negotiation
  probe similar to the cipher-suite item below. Not a one-line addition.
- **TLS weak cipher-suite classification ("TLS-CIPHER-001")**: considered
  and deliberately NOT implemented alongside `TLS-KEY-001` in V1.3.1 - see
  that rule file's own doc comment (`security-rules/src/tls/key-strength.ts`)
  for the full reasoning. In short: this runtime's own
  `tls.DEFAULT_CIPHERS` already excludes every classically-weak cipher
  family (`!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5:!PSK:!SRP:!CAMELLIA`), and
  `scanner-core/src/tls/inspect.ts` sets no `ciphers` override - so a weak
  cipher can never be the one actually negotiated and observed by this
  scanner's client today. A denylist rule against `cipherName`/
  `cipherStandardName` would be unable to ever fire in practice. Same
  underlying cause and same fix shape as the protocol-version item above:
  needs a deliberate, separately-reviewed expansion of what this scanner's
  TLS client offers during a dedicated observation-only probe, not a plain
  rule addition.
- **Certificate chain depth/completeness analysis**: deferred out of
  V1.3.1 due to genuine uncertainty (not yet empirically verified in this
  environment) about whether Node's `issuerCertificate` chain on
  `getPeerCertificate(true)` reflects only what the SERVER actually sent,
  or is silently completed/reordered against the local trust store - that
  distinction changes what a "chain depth" finding could honestly claim.
  Needs a dedicated investigation (e.g. a fixture server that deliberately
  omits an intermediate) before any rule is written against it.
- **ALPN protocol grading**: `TlsCertificateObservation.alpnProtocol`
  (captured V1.3.1) is observed only - there is no defensible good/bad
  signal from which protocol a server selected (h2 vs http/1.1 is a
  performance/feature choice, not a security posture), so no rule is
  planned against it. Kept as a documented non-goal, not an open item.
- **DNS posture, remaining items**: V1.4.1 shipped `DNS-CAA-001` (CAA
  record presence, via `scanner-core/src/dns/inspect.ts`, deliberately
  sharing no behavior with the SSRF-safe resolver). Still not implemented,
  each its own future subphase:
  - **CAA policy-content analysis**: does the domain's `issue` tag list
    actually include the CA that issued the certificate this scan
    observed? Does `issuewild` cover a wildcard cert in use? Needs a
    CA-name-to-domain mapping this scanner doesn't have yet.
  - **A/AAAA/CNAME/NS/MX/TXT record posture** - none captured or graded
    yet; each needs its own rule-quality-bar pass (what does a "bad" NS/MX
    configuration even mean, defensibly, without over-claiming).
  - **DNSSEC status**: Node's `dns.promises` API does not expose the DNS
    response's Authenticated Data flag or DNSKEY/DS records in a form this
    scanner could grade - would need a lower-level raw-query library, a
    separate, dedicated investigation before any rule is written.
- **Email posture** (SPF/DMARC/DKIM/MTA-STS/TLS-RPT) - V1.5. Requires an
  explicit, user-provided target domain (never inferred/guessed from the
  scanned URL) given the different trust model of querying DNS records for
  a domain the scanned host doesn't necessarily control.
- **HTML/browser-surface analysis** (mixed content, Subresource Integrity,
  third-party resource inventory) - V1.6. Requires revisiting the "never
  download bodies" policy (`docs/DATA_HANDLING.md`) for exactly this one
  module, with its own new size/decompression limits - explicitly opt-in
  per-module, never a silent change to the existing body policy for
  Web/TLS checks.
- **Certificate Transparency + asset discovery** - V1.7. Explicit design
  constraint already scoped in the roadmap: a CT-discovered hostname is a
  `DISCOVERED` candidate, never an automatically `VERIFIED`/scanned asset -
  discovery must never itself trigger new outbound scans without an
  explicit authorization step.
- **Remediation engine + technology-specific adapters** (Nginx, Apache,
  Next.js, Cloudflare, WordPress guidance) - V1.8. Strictly downstream of
  findings (a golden test must show identical findings/score before and
  after the remediation engine exists).
- **Baseline/diff engine** (compare two `ScanResult` JSON files, classify
  `COMPARABLE`/`NOT_COMPARABLE` based on `scoringVersion`/ruleset
  compatibility) - V1.9.
- **Modular scan execution** (`scan({ modules: ["web","tls","dns",...] })`,
  per-module `PARTIAL` isolation, request budgets per module) - V2.0.
- **Any new rule outside the current roadmap's own sequencing.** The
  original V1.1 hardening pass recorded this constraint as "no 9th rule";
  the ruleset has since grown (with the master prompt's own explicit
  authorization) to 17 rules across V1.2.1-V1.2.8, so the entry is
  restated here in its real, permanent form: a new check idea always goes
  through the V1.2+ roadmap's own rule-proposal process (CONTRACT ->
  OBSERVATION -> FIXTURE -> RULE -> FINDING -> SCORING -> OUTPUT ->
  DOCUMENTATION, with the "rule quality bar" questions answered first),
  never as an ad hoc addition bolted onto whatever subphase happens to be
  in progress.
