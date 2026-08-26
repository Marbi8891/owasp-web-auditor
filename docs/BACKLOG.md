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
- **TLS/PKI expansion**: protocol version negotiation (TLS 1.0-1.3),
  cipher suite classification, certificate chain depth, key
  algorithm/size, ALPN observation. Sequenced as V1.3 in the roadmap -
  explicitly gated on V1.2 being green first, and each new TLS handshake
  added must reuse the exact same Safe Target Policy / pinned-connection
  primitives as the existing certificate inspector, never a parallel
  `tls.connect()` call that bypasses them.
- **DNS posture** (A/AAAA/CNAME/NS/MX/TXT/CAA records, DNSSEC status, CAA
  policy) as a category deliberately separate from the SSRF-safe resolver -
  they can share low-level DNS primitives but must never share behavior
  (a DNS-posture query timing out must never be conflated with, or weaken,
  the SSRF-safety resolution path). V1.4.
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
