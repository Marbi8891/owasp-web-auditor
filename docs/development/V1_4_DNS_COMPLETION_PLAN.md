# V1.4 DNS posture completion — engineering plan

**Status:** design gate; no DNS runtime code changed in this phase.  
**Baseline:** V1.4.1 / 19 registered rules.  
**Parent:** `docs/final-audit-and-ci-baseline` (CI green on the parent commit).

## 1. Why this is a design gate

The current scanner has one DNS observation (`dnsCaa`) and one DNS rule (`DNS-CAA-001`). DNS acquisition is independent of HTTP/TLS and is deliberately separate from the SSRF-safe resolver. Rules remain pure functions over observations; network I/O belongs in scanner-core.

The backlog explicitly says that CAA policy content, A/AAAA/CNAME/NS/MX/TXT posture and DNSSEC each need their own rule-quality review. It also warns that Node's `dns.promises` API does not expose DNS response flags or DNSKEY/DS evidence needed for a defensible DNSSEC evaluation. This plan preserves those constraints rather than turning record presence into security findings.

## 2. Scope and sequencing

| Subphase | Work | Output | Gate |
|---|---|---|---|
| V1.4.2 | DNSSEC transport and validation feasibility spike | Decision record, protocol fixture matrix, dependency decision | Must distinguish SECURE, INSECURE, BOGUS and INDETERMINATE without trusting an upstream AD bit |
| V1.4.3 | DNS RRset observation inventory | Bounded A, AAAA, CNAME, NS and MX observations; TXT remains excluded pending privacy design | Observation-only; no score or finding from mere record presence |
| V1.4.4 | DNS CAA policy semantics | Validate CAA tag syntax/critical handling and define a versioned CA identity map if certificate correlation is attempted | Unknown CA identity must become UNKNOWN, never a false finding |
| V1.4.5 | DNS record-specific rules | Only rules with a written quality-bar proposal and fixture evidence | Each rule receives its own stable ID and golden/property tests |
| V1.4 gate | Regression and documentation | Current DNS baseline, CI evidence, rule count and ruleset version | All CI gates green; no regression to HTTP/TLS/SSRF behavior |

The labels above are proposed subphase names, not claims that these features exist.

## 3. DNSSEC: decision and implementation constraints

### Required semantics

A DNSSEC check must report the security state of the requested DNS data, not merely whether a resolver says it is secure. The output must preserve at least these distinctions:

- **SECURE:** the relevant RRset and chain to a configured trust anchor verify cryptographically.
- **INSECURE:** the chain contains a cryptographically authenticated delegation proving DNSSEC is not deployed for the child zone.
- **BOGUS:** signatures, key material, delegation evidence or authenticated denial are invalid or inconsistent.
- **INDETERMINATE:** the scanner cannot obtain enough evidence (timeout, unsupported algorithm, missing response material, resolver failure or incomplete chain).

A timeout, SERVFAIL, unsupported algorithm or truncated response must never be translated into INSECURE. A missing DNSKEY/DS response alone is not proof of an unsigned zone.

### Candidate review

1. **Node.js `dns.promises`: rejected as the DNSSEC evidence source.** It provides high-level record lookups, but does not expose the raw response flags and DNSSEC proof material required by this scanner's own quality bar. It remains suitable for the existing CAA lookup.
2. **`@relaycorp/dnssec`: promising validation component, not yet approved.** Its documented API performs resolver-agnostic DNSSEC verification and accepts raw DNS wire responses. However, its published limitations explicitly exclude NSEC and NSEC3 denial-of-existence. This prevents a complete implementation of authenticated negative answers and therefore blocks using it as the sole production validator without a reviewed extension or alternative.
3. **`@gibme/dns`: candidate transport/packet layer only.** Its published feature list includes DNS wire encoding/decoding, DNSSEC record types, UDP/TCP/DoT/DoH and TCP fallback. The reviewed documentation does not establish that it performs full DNSSEC chain validation against a trust anchor. Packet support is not equivalent to validation.
4. **Resolver-provided AD bit (including DoH wrappers): rejected as sole proof.** It delegates trust to the configured recursive resolver. It may be useful as an advisory signal, but cannot be reported as locally verified DNSSEC unless the trust boundary is explicit and the result is named accordingly.

References reviewed:
- Node.js DNS API: https://nodejs.org/api/dns.html
- `@relaycorp/dnssec` implementation and limitations: https://github.com/relaycorp/dnssec-js
- `@relaycorp/dnssec` API documentation: https://docs.relaycorp.tech/dnssec-js/index.html
- `@gibme/dns` packet/transport feature list: https://www.npmjs.com/package/@gibme/dns

### Decision

**Do not add a DNSSEC rule or dependency in this change.** First build a throwaway spike that proves raw query construction, EDNS DO handling, UDP truncation/TCP fallback, trust-anchor loading, DNSKEY/DS chain validation, NSEC/NSEC3 authenticated denial, algorithm handling and deterministic error classification. Select a library only after the spike passes the fixture matrix and a supply-chain review.

The scanner must not silently switch from the host's configured resolver to a public third-party DNS service. Any alternative transport (DoH/DoT) needs an explicit resolver configuration and a privacy/data-handling decision.

## 4. RRset acquisition: safe first step

The existing observation pipeline can be extended with DNS facts without adding risk judgments. Proposed first inventory:

| RR type | Potentially useful fact | Why absence/presence alone is not a finding |
|---|---|---|
| A / AAAA | Returned address set and lookup outcome | Dual-stack is optional; CDN, split-horizon and IPv4-only deployments are valid |
| CNAME | Alias target(s) and chain termination | Aliasing is normal; dangling-target detection needs independent authoritative evidence and careful provider handling |
| NS | Delegated nameserver set | Number/provider/branding alone does not establish weak delegation |
| MX | Mail exchanger hostnames and preference | Web-only domains legitimately have no MX; email posture belongs to V1.5 |
| TXT | Potential policy records | Arbitrary TXT may contain verification tokens or operational data; do not retain raw TXT values in ScanResult or findings |

Acquisition requirements:

- Use a dedicated DNS observation module; never reuse DNS results to decide which IP the HTTP client connects to.
- Keep the existing SSRF-safe resolver and pinned HTTP/TLS connection behavior unchanged.
- Query only the explicit target hostname (and a separately specified domain where the product contract permits it); do not infer registrable domains for unrelated mail/DNS policy checks.
- Apply per-query timeouts and a strict aggregate DNS wall-clock/query budget. The current `dnsTimeoutMs` alone is not an aggregate budget.
- Bound RRset counts and total serialized observation size.
- Preserve the distinction between an empty successful answer, NXDOMAIN/NODATA, SERVFAIL, timeout, cancellation and malformed response.
- Do not persist raw TXT content. A future SPF/DMARC/DKIM module must parse only recognized policy syntax and apply its own data-retention rules.
- Keep fixture-based tests fully offline; inject resolver functions rather than relying on public DNS.

## 5. CAA policy-content analysis

The current `DNS-CAA-001` checks only for CAA presence along the RFC 8659 parent lookup chain. The acquisition already preserves the CAA tag values, but the current rule intentionally does not interpret them.

A future policy-content rule must not compare certificate issuer display text to CAA issuer values using substring matching. Before enabling issuer correlation, define and version a curated mapping from certificate issuer identity to CA domain identifiers, with provenance, update process, aliases and tests. If an issuer cannot be mapped confidently, return UNKNOWN rather than reporting a policy mismatch.

Independent checks worth evaluating in a proposal:

- Duplicate or contradictory tag handling.
- Unknown critical property tags (RFC CAA critical flag semantics).
- Empty/invalid `issue` and `issuewild` values.
- Wildcard certificate behavior versus `issuewild` fallback semantics.
- `iodef` contact URI validity without making outbound requests to the contact URI.

Do not infer that a domain is misconfigured merely because it does not publish every optional CAA tag. Do not fetch IODEF endpoints.

## 6. Rule-quality bar

Before creating any DNS rule, its proposal must answer:

1. What exact protocol fact is acquired, and from which owner name/RRset?
2. Which RFC or authoritative standard defines the expected behavior?
3. What concrete security consequence follows from the observed condition?
4. Which common valid deployment patterns could look similar?
5. What evidence supports HIGH/MEDIUM/LOW confidence?
6. What is the least severe defensible finding level?
7. What exact evidence is safe to retain and serialize?
8. How is acquisition failure distinguished from absence?
9. How can a user remediate and verify the result?
10. What deterministic fixture proves both the finding and the non-finding cases?

No rule may be added solely to increase the DNS rule count.

## 7. Test matrix required before release

### Acquisition tests

- A/AAAA answers, empty answers and NXDOMAIN/NODATA.
- CNAME direct, multi-hop, loop and target missing.
- NS/MX multiple answers, ordering normalization and empty answers.
- TXT privacy redaction/omission.
- SERVFAIL, REFUSED, timeout, abort and malformed resolver responses.
- Aggregate query-budget exhaustion and maximum RRset count.
- DNS acquisition still runs if HTTP/TLS acquisition fails.
- Bare IP targets skip domain-only posture lookups.
- DNS lookup output never changes HTTP/TLS pinned address selection.

### DNSSEC spike tests

- Valid signed positive answer.
- Valid unsigned delegation with authenticated DS absence.
- Invalid RRSIG, expired/not-yet-valid signatures and mismatched key tag.
- DS digest mismatch and broken chain to root trust anchor.
- Valid NSEC and NSEC3 authenticated denial.
- Unsupported DNSSEC algorithm and malformed RDATA.
- UDP TC bit followed by TCP retry.
- Resolver timeout, SERVFAIL, abort and truncated/malformed wire message.
- Fixed clock and local trust-anchor fixture for deterministic tests.

### Regression gates

Run the full existing test suite plus new DNS tests. The existing SSRF, DNS-rebinding, redirect, TLS, cancellation and scoring invariants must remain unchanged. The current historical 492-test count is not a target to hard-code; report the actual test count produced by the new run.

## 8. Exit criteria

V1.4 DNS is complete only when:

- Every released DNS rule has a written quality-bar decision.
- DNS observations and findings do not retain raw TXT tokens or unnecessary DNS payloads.
- DNS acquisition has a bounded aggregate budget and explicit failure semantics.
- DNSSEC claims are backed by local chain validation, including authenticated denial, or the feature is explicitly deferred.
- The full CI pipeline is green on the release candidate.
- README, SCANNER, DATA_HANDLING, BACKLOG, CURRENT_STATE and release notes agree on the shipped rule count and feature scope.

Until these conditions are met, V1.4.1 remains the last certified product baseline.
