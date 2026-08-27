import type { Finding, RuleContext, RuleResult, SecurityRule } from "@owasp-web-auditor/contracts";
import { computeFingerprint } from "../fingerprint.js";
import { acquisitionFailureResult, notApplicableResult } from "../util/not-evaluated.js";

const RULE_ID = "TLS-KEY-001";
const RULE_VERSION = 1;

/** CA/Browser Forum Baseline Requirements have mandated >= 2048-bit RSA since 2014; below that is deprecated/weak. */
const RSA_MIN_BITS = 2048;
/** NIST SP 800-57 treats EC keys below 224 bits (below P-224) as insufficient for current use. */
const EC_MIN_BITS = 224;

/**
 * Rule-quality-bar answers (spec's own "don't add a rule until you can
 * answer these" gate). This is V1.3.1's one gradeable TLS-key check; its
 * sibling idea, a weak-*cipher*-suite denylist ("TLS-CIPHER-001"), was
 * deliberately NOT implemented in this same subphase - see this file's
 * final paragraph and docs/BACKLOG.md for why.
 *
 * - What exactly is observed? The public-key algorithm family
 *   (`TlsCertificateObservation.keyType`: "RSA" or "EC", never "unknown")
 *   and bit length (`keyBits`) of the leaf certificate already inspected by
 *   `TLS-CERT-001`'s same TLS connection - no new handshake, no new
 *   `tls.connect()` call, purely a second read of fields Node already
 *   exposes on the certificate object captured during V1.3.1's observation
 *   extension.
 * - What does failure prove? That the certificate's own key size falls
 *   below the size every current browser/CA baseline treats as minimally
 *   acceptable (RSA < 2048 bits, EC < 224 bits) - a fact intrinsic to the
 *   certificate itself, independent of which cipher suite or TLS version
 *   any particular client and server negotiate for a given connection.
 * - What does failure NOT prove? It does not prove the key has been broken
 *   or is under active attack today - it proves the key's *margin* against
 *   well-documented factoring/discrete-log advances is thin-to-nonexistent
 *   by current standards, which is why CAs stopped issuing at this size
 *   years ago. It also says nothing about the strength of the negotiated
 *   session key for any one connection (that is a cipher-suite question,
 *   not a certificate-key question).
 * - What severity is defensible? HIGH - a sub-2048-bit RSA or sub-224-bit EC
 *   certificate key is a concrete, well-documented cryptographic weakness
 *   with no ambiguity or context-dependence, on par with TLS-CERT-001's
 *   other HIGH-severity findings.
 * - What confidence is defensible? HIGH, but ONLY when `keyType` is
 *   positively "RSA" or "EC" - `inspectTlsCertificate()` only ever assigns
 *   one of those two values when it recognizes an algorithm-exclusive
 *   certificate field (`modulus` for RSA, `asn1Curve`/`nistCurve` for EC);
 *   every other case (Ed25519/Ed448, or any key whose identifying fields
 *   Node did not surface) is left as "unknown" and this rule never guesses
 *   a weakness for "unknown" - see `TlsKeyType`'s own doc comment in
 *   contracts/observation.ts.
 * - What false positives exist? None expected for the two algorithms this
 *   rule grades: `keyBits` is read directly from the certificate's own
 *   parsed key material, not inferred or estimated. The only way to miss a
 *   genuinely weak key is a key on an algorithm this rule does not grade at
 *   all (e.g. a hypothetical weak Ed25519 variant, which doesn't exist in
 *   practice) - a known, accepted false-negative, never a false positive.
 * - How is remediation verified? Re-scan after reissuing the certificate
 *   with an RSA key >= 2048 bits or an EC key on a >= 224-bit curve
 *   (P-256/P-384/P-521 in practice) and confirm this finding no longer
 *   appears.
 *
 * Why NOT a matching "TLS-CIPHER-001" weak-cipher-suite rule in this same
 * subphase: verified directly against this runtime's `tls.DEFAULT_CIPHERS`
 * that Node's own default client cipher list already excludes every
 * classically-weak cipher family a denylist rule would look for
 * (`!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5:!PSK:!SRP:!CAMELLIA`), and this
 * scanner's `tls.connect()` call (scanner-core/src/tls/inspect.ts) sets no
 * `ciphers` override. That means a server offering ONLY weak ciphers fails
 * the handshake outright (surfacing as `TLS_HANDSHAKE_FAILED`, never as a
 * completed connection with a weak `cipherName` observed), and a server
 * offering both weak and strong ciphers will always negotiate a strong one
 * against this client - so `cipherName`/`cipherStandardName` can never
 * observably hold a denylisted value under this scanner's current TLS
 * client settings. A rule that can never see its own failure condition
 * fails this project's own quality bar ("what does failure prove" is
 * unanswerable when failure cannot occur) - exactly the same reasoning
 * that already deferred TLS protocol-version grading (see
 * `TlsCertificateObservation.protocol`'s doc comment). Recorded as its own
 * `docs/BACKLOG.md` LATER item: implementing it defensibly would require
 * deliberately widening the client's offered cipher/protocol list for
 * observation purposes (as real TLS-posture scanners do via multiple probe
 * handshakes), which is a larger, separately-reviewable change to this
 * scanner's TLS negotiation surface, not a one-line addition alongside
 * this rule.
 */

function evaluate(context: RuleContext): RuleResult {
  const { observations } = context;

  if (!observations.http) {
    return acquisitionFailureResult(observations.httpError);
  }
  if (observations.http.finalProtocol !== "https:") {
    return notApplicableResult();
  }
  if (!observations.tls) {
    return acquisitionFailureResult(observations.tlsError);
  }
  if (!observations.tls.present) {
    return { status: "FAILED", findings: [], error: { code: "TLS_CERT_UNAVAILABLE", message: "No TLS certificate was observed." } };
  }

  const tls = observations.tls;
  const findings: Finding[] = [];

  if ((tls.keyType === "RSA" || tls.keyType === "EC") && typeof tls.keyBits === "number") {
    const minBits = tls.keyType === "RSA" ? RSA_MIN_BITS : EC_MIN_BITS;
    if (tls.keyBits < minBits) {
      const hostname = new URL(observations.http.finalUrl).hostname.replace(/^\[/, "").replace(/\]$/, "");
      const scope = { kind: "CERTIFICATE" as const, hostname };
      findings.push({
        ruleId: RULE_ID,
        ruleVersion: RULE_VERSION,
        fingerprint: computeFingerprint(RULE_ID, scope, `weak-key-${tls.keyType.toLowerCase()}`),
        title: `TLS certificate uses a weak ${tls.keyType} key (${tls.keyBits} bits)`,
        category: "TLS",
        severity: "HIGH",
        confidence: "HIGH",
        scope,
        evidence: { keyType: tls.keyType, keyBits: tls.keyBits, minimumExpectedBits: minBits },
        technicalImpact:
          `A ${tls.keyType} key of ${tls.keyBits} bits falls below the minimum size (${minBits} bits) every ` +
          "current CA baseline and browser trust policy treats as acceptable, leaving materially less margin " +
          "against factoring/discrete-log advances than a correctly-sized key.",
        businessExplanation:
          "Certificate authorities stopped issuing keys this small years ago precisely because the margin of " +
          "safety is considered insufficient going forward - this is a straightforward reissue, not a design change.",
        remediation: {
          summary: `Reissue the certificate with a ${tls.keyType === "RSA" ? "≥2048-bit RSA" : "≥224-bit EC (P-256 or larger)"} key.`,
          steps: ["Generate a new key at a modern size.", "Reissue the certificate against that key.", "Deploy and confirm the old key is retired."]
        },
        references: [
          "https://cabforum.org/baseline-requirements-documents/",
          "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final"
        ]
      });
    }
  }

  return { status: "EVALUATED", findings };
}

export const tlsKeyStrengthRule: SecurityRule = {
  id: RULE_ID,
  version: RULE_VERSION,
  category: "TLS",
  title: "Weak TLS certificate key size",
  severity: "HIGH",
  description:
    "Flags an RSA certificate key below 2048 bits or an EC certificate key below 224 bits. Only evaluated when " +
    "the key algorithm is positively identified (RSA or EC) - never guessed for an unrecognized algorithm.",
  technicalImpact: "A key this small has materially less margin against modern factoring/discrete-log techniques than current baselines require.",
  businessExplanation: "A straightforward reissue at a modern key size closes the gap; CAs no longer issue at these sizes for this reason.",
  remediation: { summary: "Reissue the certificate with a modern key size (≥2048-bit RSA or ≥224-bit EC)." },
  references: ["https://cabforum.org/baseline-requirements-documents/"],
  evaluate
};
