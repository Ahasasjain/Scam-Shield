import type { RiskFactor, RiskVerdict } from "@shared/index";
import {
  LOOKALIKE_HIGH_SIMILARITY,
  type DomainIdentity,
} from "@/utils/domainIdentity";
import type { ThreatIntelMatch } from "./threatIntelligenceAnalyzer";

/**
 * Correlation engine (spec §21) + final verdict derivation (§3, §30).
 *
 * Combinations of independent signals are far stronger evidence than any
 * single signal. Bonuses are explicit and bounded — underlying points are
 * never double-counted wholesale.
 */

export interface CorrelationInput {
  domainIdentity?: DomainIdentity;
  threatMatch?: { available: boolean; matched: boolean };
  /** Page URL, used only to recognise editorial/help paths for text heuristics. */
  url?: string;
}

function isEditorialPath(rawUrl: string | undefined): boolean {
  if (!rawUrl) return false;
  try {
    const pathname = new URL(rawUrl).pathname.toLowerCase();
    return /\/(blog|news|article|articles|learn|docs|documentation|help|support|security|wiki|guide|guides|knowledge|resources)(\/|$)/.test(
      pathname,
    );
  } catch {
    return false;
  }
}

/**
 * Signals strong enough to escalate an allowlisted official domain on their own.
 *
 * Spec §4 / §11 / §21 rule 8: weak structural evidence and a plain login form
 * are SUPPORTING evidence, never decisive. Real-world false positives proved
 * why: an Amazon OpenID sign-in URL is ~380 characters and percent-encoded by
 * design, so "excessive URL length" + "URL encoding abuse" + "login form"
 * summed past the SUSPICIOUS band on amazon.in — an allowlisted official
 * domain. Long URLs and percent-encoding are likewise routine on YouTube,
 * Google search, and any redirect-based login flow.
 *
 * A domain on the brand allowlist therefore cannot be escalated above
 * LOW_RISK by structural noise alone. Genuine danger on an "official" domain
 * still escalates, because it arrives via one of these ids.
 */
const SUBSTANTIVE_FACTOR_IDS: ReadonlySet<string> = new Set([
  "threat-intel-match",
  "page-cross-origin-credentials",
  "page-payment-cross-origin",
  "page-offdomain-sensitive-submit",
  "page-fake-warnings",
  "corr-impersonation-otp",
  "corr-upi-refund-scam",
  "corr-unknown-credentials-pressure",
]);

/**
 * A score at or above this means at most weak supporting signals fired, so an
 * official domain with no substantive evidence can still reach SAFE.
 */
const OFFICIAL_CLEAN_SCORE = 90;

/**
 * Signals that are normal on legitimate pages and can never produce a
 * SUSPICIOUS verdict on their own, even if their arithmetic happens to cross
 * the threshold (a new domain + a long URL + a checkout + a phone field).
 *
 * This is the non-official counterpart of the official-domain fallback below.
 * Strong evidence — threat intel, impersonation, off-domain submission,
 * fake security warnings, scam language, raw-IP/HTTP transport — is not in
 * this set and still escalates normally.
 */
const WEAK_FACTOR_IDS: ReadonlySet<string> = new Set([
  "page-login-form",
  "page-payment-form",
  "page-otp-collection",
  "page-upi-collection",
  "page-sensitive-personal-data",
  "page-banking-credentials",
  "page-urgency-language",
  "domain-newly-registered",
]);

const STRONG_URL_FACTOR_IDS: ReadonlySet<string> = new Set([
  "url-ip-host",
  "url-explicit-phishing-name",
  "url-brand-in-subdomain",
  "url-lookalike-domain",
  "url-lookalike-domain-strong",
]);

function isWeakFactorId(id: string): boolean {
  if (WEAK_FACTOR_IDS.has(id)) return true;
  // AI findings are advisory evidence; they never decide a verdict.
  if (id.startsWith("ai-")) return true;
  // Redirect chains are routine in OAuth, payment, and marketing flows.
  if (id.startsWith("redirect-")) return true;
  // Structural URL observations are supporting evidence only.
  if (id.startsWith("url-")) return !STRONG_URL_FACTOR_IDS.has(id);
  return false;
}

export function evaluateCorrelations(
  factors: RiskFactor[],
  input: CorrelationInput,
): RiskFactor[] {
  const bonuses: RiskFactor[] = [];
  const ids = new Set(factors.map((f) => f.id));

  // §3: a page that asks for an OTP, a CVV, or banking credentials is
  // collecting high-value secrets regardless of whether it is a "login form".
  const hasSensitiveCollection =
    ids.has("page-login-form") ||
    ids.has("page-payment-form") ||
    ids.has("page-otp-collection") ||
    ids.has("page-banking-credentials");
  const hasCredentialForm = hasSensitiveCollection;
  const hasPaymentForm =
    ids.has("page-payment-form") || ids.has("page-upi-collection");
  const hasUrgency = ids.has("page-urgency-language");
  const hasFakeWarning = ids.has("page-fake-warnings");

  const strongImpersonation =
    ids.has("url-lookalike-domain-strong") ||
    ids.has("url-brand-in-subdomain") ||
    ids.has("url-lookalike-domain");
  const relationship = input.domainIdentity?.relationship;
  const isUnrelatedOrWorse =
    relationship !== undefined &&
    relationship !== "official" &&
    relationship !== "trusted-subdomain";
  // Security blogs and help centres quote warning text ("your computer has a
  // virus") as part of an article. The text patterns still contribute points,
  // but they must not combine with a site-wide login form into a phishing
  // correlation on an editorial path.
  const editorialPath = isEditorialPath(input.url);

  // §13 strong: impersonation + credential collection
  if (strongImpersonation && hasCredentialForm) {
    bonuses.push({
      id: "corr-impersonation-credentials",
      title: "Impersonation combined with credential collection",
      description:
        "This page both imitates a well-known brand AND asks for credentials or payment details — a high-confidence phishing pattern.",
      severity: "high",
      points: 15,
      source: "rule",
    });
  }

  // §13 critical: impersonation + credentials + urgency
  if (strongImpersonation && hasCredentialForm && hasUrgency) {
    bonuses.push({
      id: "corr-impersonation-credentials-urgency",
      title: "Deceptive pattern: impersonation + credentials + urgency",
      description:
        "Brand impersonation, credential/payment collection, and urgency pressure appear together — a critical phishing combination.",
      severity: "critical",
      points: 20,
      source: "rule",
    });
  }

  // §13 critical: impersonation + fake security warning
  if (strongImpersonation && hasFakeWarning) {
    bonuses.push({
      id: "corr-impersonation-fakewarning",
      title: "Impersonation combined with fake security warning",
      description:
        "The page imitates a known brand and displays fake security warnings — classic scareware/phishing.",
      severity: "critical",
      points: 18,
      source: "rule",
    });
  }

  // Generic phishing (§21): unrelated domain + credentials + ANY pressure/
  // deception signal. This is what makes non-brand phishing score risky.
  // Giveaway language is deliberately excluded here. "You won / claim your
  // prize" is also ordinary contest copy; on its own it should not combine
  // with a login form into a phishing verdict. Fake security warnings and
  // pressure language are the stronger deception signals. A giveaway still
  // contributes 12 points and combines with impersonation or a fake warning.
  const deceptionSignals = [hasUrgency, hasFakeWarning].filter(Boolean).length;
  // Long and percent-encoded URLs are routine on course pages, search
  // results, and checkout return flows. Require at least one genuinely
  // structural anomaly (odd TLD, hyphen overload, nested subdomains, punycode)
  // AND a second URL anomaly before treating the URL as part of a phishing
  // pattern. This is what stops a normal 130-character Udemy lecture URL from
  // becoming "suspicious URL structure" evidence.
  const urlAnomalyCount = [
    "url-suspicious-tld",
    "url-hyphen-overload",
    "url-nested-subdomains",
    "url-excessive-length",
    "url-encoded-chars",
    "url-punycode",
  ].filter((id) => ids.has(id)).length;
  const hasStructuralAnomaly =
    ids.has("url-suspicious-tld") ||
    ids.has("url-hyphen-overload") ||
    ids.has("url-nested-subdomains") ||
    ids.has("url-punycode");
  const weakUrlCluster = hasStructuralAnomaly && urlAnomalyCount >= 2;

  if (
    isUnrelatedOrWorse &&
    hasCredentialForm &&
    !editorialPath &&
    (deceptionSignals >= 2 || ids.has("page-cross-origin-credentials"))
  ) {
    bonuses.push({
      id: "corr-unknown-credentials-pressure",
      title: "Unknown website collecting credentials under pressure",
      description:
        "An unrecognized domain collects credentials or payment details while applying urgency, rewards, or deceptive content — a common phishing pattern.",
      severity: "medium",
      points: 12,
      source: "rule",
    });
  }

  // Weak URL cluster on a credential page: still meaningful in aggregate.
  if (isUnrelatedOrWorse && hasCredentialForm && weakUrlCluster) {
    bonuses.push({
      id: "corr-weak-url-credentials",
      title: "Suspicious URL structure on a credential page",
      description:
        "Multiple structural URL anomalies appear together with a login or payment form.",
      severity: "low",
      points: 6,
      source: "rule",
    });
  }

  // §10 contextual TLD.
  if (ids.has("url-suspicious-tld") && (hasCredentialForm || strongImpersonation)) {
    bonuses.push({
      id: "corr-suspicious-tld-context",
      title: "Uncommon TLD combined with sensitive-page indicators",
      description:
        "An uncommon top-level domain appears together with credential collection or impersonation evidence.",
      severity: "low",
      points: 5,
      source: "rule",
    });
  }

  // §3: OTP + any impersonation is a critical combination. Services ask users
  // to type OTPs into native apps, never into a browser form on a
  // brand-impersonating site.
  if (ids.has("page-otp-collection") && strongImpersonation) {
    bonuses.push({
      id: "corr-impersonation-otp",
      title: "Impersonation combined with an OTP request",
      description:
        "The page imitates a known brand and asks for a one-time password. Legitimate services never collect OTPs through a web form.",
      severity: "critical",
      points: 22,
      source: "rule",
    });
  }

  // §3/§14: India-specific fake-KYC/refund cluster. A UPI field on its own is
  // an ordinary checkout control (Paytm, PhonePe, every D2C store); requiring
  // fake verification/refund language is what separates the scam pattern from
  // a normal UPI payment page.
  const upiScam =
    ids.has("page-fake-verification") &&
    hasPaymentForm &&
    isUnrelatedOrWorse;
  if (upiScam) {
    bonuses.push({
      id: "corr-upi-refund-scam",
      title: "Fake KYC / refund scam pattern",
      description:
        "An unrecognized site combines fake-KYC or refund language with a payment form — a common refund-fraud pattern.",
      severity: "high",
      points: 20,
      source: "rule",
    });
  }

  return bonuses;
}

// ---------------------------------------------------------------------------
// Final verdict derivation (§3, §30): evidence + confidence over arithmetic.
// ---------------------------------------------------------------------------

export interface VerdictInput {
  score: number;
  threatMatch?: ThreatIntelMatch;
  domainIdentity?: DomainIdentity;
  /** True when page analysis produced data. */
  pageAnalyzed: boolean;
  /** All rule + correlation + AI factor ids — used for evidence-based verdicts. */
  factorIds?: string[];
}

export function deriveVerdict(input: VerdictInput): RiskVerdict {
  const { score, threatMatch, domainIdentity, pageAnalyzed, factorIds } = input;

  // §6: confirmed threat intel overrides everything.
  if (threatMatch?.available && threatMatch.matched) {
    if (threatMatch.confidence === "confirmed" || threatMatch.confidence === "high") {
      return "DANGEROUS";
    }
    return "HIGH_RISK";
  }

  const ids = new Set(factorIds ?? []);
  const relationship = domainIdentity?.relationship;
  const official = relationship === "official" || relationship === "trusted-subdomain";

  // Evidence-based escalations independent of arithmetic score.
  if (ids.has("page-cross-origin-credentials")) {
    return score <= 49 ? "DANGEROUS" : "HIGH_RISK";
  }

  // §3: credentials or payment details leaving for an unrelated registrable
  // domain is a deterministic, hard-to-explain-away pattern.
  if (ids.has("page-offdomain-sensitive-submit")) {
    return score <= 49 ? "DANGEROUS" : "HIGH_RISK";
  }

  // Passwords sent over public plain HTTP are exposed in transit. The
  // transport evidence cap must not suppress this critical finding.
  if (ids.has("page-password-over-http")) {
    return score <= 49 ? "HIGH_RISK" : "SUSPICIOUS";
  }

  // OTP combined with brand impersonation is a strong phishing pattern, so
  // it still escalates even though OTP alone does not.
  if (ids.has("corr-impersonation-otp")) {
    return score <= 49 ? "DANGEROUS" : "HIGH_RISK";
  }

  // OTP is deliberately not a standalone escalation. Banks and 3-D Secure
  // checkout flows collect OTPs in browser forms, so an OTP field on its own
  // must stay supporting evidence. Phishing OTP pages escalate through
  // impersonation, off-domain submission, or pressure correlations instead.

  // Only a near-identical lookalike is decisive on its own. A moderate
  // similarity (a missing/extra letter) is real evidence, but the same edit
  // distance also occurs between ordinary words ("apply" / "apple"), so it
  // must earn its verdict through the score and its correlations.
  //
  // A brand in a subdomain follows the same rule: `apple.example.com` can be a
  // perfectly ordinary product/customer subdomain. It contributes 22 points
  // and combines with credential collection, but no longer hard-escalates by
  // itself.
  const strongLookalike =
    ids.has("url-lookalike-domain-strong") ||
    (relationship === "lookalike" &&
      (domainIdentity?.similarity ?? 0) >= LOOKALIKE_HIGH_SIMILARITY);
  if (strongLookalike) {
    if (score <= 49) return "DANGEROUS";
    return "SUSPICIOUS";
  }

  if (ids.has("url-explicit-phishing-name")) return "SUSPICIOUS";

  // Generic phishing pattern: unknown domain + credentials + pressure signals
  // (correlation bonuses present) → at least suspicious even at high scores.
  const genericPhishing =
    (ids.has("corr-unknown-credentials-pressure") ||
      ids.has("corr-weak-url-credentials")) &&
    (ids.has("page-login-form") || ids.has("page-payment-form"));
  if (genericPhishing && score <= 84) {
    return "SUSPICIOUS";
  }

  // An allowlisted official domain with only weak structural evidence can
  // never be escalated by arithmetic. Official-brand domains legitimately
  // produce long, percent-encoded, parameter-heavy URLs (Amazon OpenID
  // sign-in, Google search, YouTube playlists) and legitimately contain login
  // forms and billing fields. Requiring substantive evidence here is what
  // keeps spec §21 rule 8 (minimise false positives) honest.
  const hasSubstantiveEvidence = [...ids].some((id) =>
    SUBSTANTIVE_FACTOR_IDS.has(id),
  );
  if (official && !hasSubstantiveEvidence && score < OFFICIAL_CLEAN_SCORE) {
    // Structural noise on an allowlisted domain: real, but never enough on its
    // own. Falls back to LOW_RISK (or UNKNOWN when the page was not analysed)
    // instead of being allowed into the SUSPICIOUS band.
    return pageAnalyzed ? "LOW_RISK" : "UNKNOWN";
  }

  // The same discipline applies to ordinary unrecognised sites. A normal
  // checkout is new, has a long URL, collects a phone number, and displays
  // "limited time" language; summing those weak signals must not manufacture
  // a phishing warning. If nothing but weak evidence fired, cap the verdict at
  // LOW_RISK. Correlations and every strong rule above are unaffected.
  if (ids.size > 0 && [...ids].every(isWeakFactorId)) {
    return pageAnalyzed ? "LOW_RISK" : "UNKNOWN";
  }

  if (score <= 29) return "DANGEROUS";
  if (score <= 49) return "HIGH_RISK";
  if (score <= 69) return "SUSPICIOUS";

  // A provider no-match means no known threat, not proof of safety. Keep SAFE
  // reserved for an official domain when threat intelligence is unavailable
  // only because this scan has no provider configured; a clean provider
  // response remains LOW_RISK.
  //
  // SAFE additionally requires a near-clean score. Being on an official domain
  // does not make an active finding disappear: an official-looking page that
  // still asks for an OTP has real indicators, so it must not render as
  // "Verified safe". A score of 90+ means at most weak supporting signals.
  if (official && threatMatch?.status !== "NO_KNOWN_THREAT" && score >= 90) {
    return "SAFE";
  }
  if (!pageAnalyzed) return "UNKNOWN";
  return "LOW_RISK";
}
