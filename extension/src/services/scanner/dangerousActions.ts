import {
  isOffDomainFormAction,
  isTrustedSensitiveDestination,
} from "@/utils/trustedServices";
import type { DetectionRule, ScanContext } from "./ruleEngine";

/**
 * Dangerous-action detection (spec §3, §6, §14).
 *
 * These rules describe what a page ASKS for and WHERE it sends it. They are
 * structural observations only — no field values are ever read or stored.
 *
 * False-positive discipline (spec §3: "Do not flag every login/payment form
 * as malicious", §21 rule 8):
 * - A credential form ALONE is low severity. Hundreds of legitimate sites
 *   have login forms.
 * - Risk comes from CORRELATION: a credential form on a lookalike domain, or
 *   submitting off-domain, is what makes it phishing. That correlation lives
 *   in correlationEngine.ts, not here.
 * - CVV is intentionally not a standalone rule. Legitimate card checkouts
 *   collect it; its presence still contributes through page-payment-form and
 *   off-domain/cross-origin payment detection.
 */

type PageSignals = ScanContext["pageSignals"];

function hasKind(page: PageSignals, kind: string): boolean {
  return (page?.sensitiveKinds ?? []).includes(kind);
}

/**
 * Brand-owned destinations are not automatically safe, but an ordinary OTP
 * field there is not evidence of phishing. Legitimate banks and 3-D Secure
 * payment flows collect OTPs in browser forms. Real danger on an official
 * domain still escalates through off-domain submission, impersonation, or
 * threat intelligence.
 */
function isTrustedDomain(context: ScanContext): boolean {
  const relationship = context.domainIdentity?.relationship;
  return relationship === "official" || relationship === "trusted-subdomain";
}

export const dangerousActionRules: DetectionRule[] = [
  {
    id: "page-otp-collection",
    name: "One-time password field present",
    description:
      "The page contains a one-time-password (OTP) input. This is common on legitimate bank and 3-D Secure payment flows, so it is only weak supporting evidence. It becomes meaningful when combined with impersonation, off-domain submission, or deceptive pressure.",
    severity: "low",
    points: 6,
    category: "page",
    evaluate: (context: ScanContext) => {
      // Do not report a normal OTP field on a brand-owned domain. The field is
      // still visible to the correlation engine on lookalike/unrelated pages.
      const matched =
        !isTrustedDomain(context) && hasKind(context.pageSignals, "otp");
      return {
        matched,
        explanation: matched
          ? "A one-time-password (OTP) input is present on this page."
          : undefined,
      };
    },
  },
  {
    id: "page-upi-collection",
    name: "UPI payment information requested",
    description:
      "The page asks for UPI identifiers or payment details. Legitimate Indian checkouts collect these too, so this is supporting evidence only; refund/KYC language is what creates the scam correlation.",
    severity: "medium",
    points: 8,
    category: "page",
    evaluate: ({ pageSignals }: ScanContext) => {
      const matched = hasKind(pageSignals, "upi");
      return {
        matched,
        explanation: matched
          ? "A UPI or virtual-payment-address input is present on this page."
          : undefined,
      };
    },
  },
  {
    id: "page-sensitive-personal-data",
    name: "Sensitive personal information requested",
    description:
      "The page asks for government identifiers, passport numbers, date of birth, or similar high-value personal data.",
    severity: "medium",
    points: 8,
    category: "page",
    evaluate: ({ pageSignals }: ScanContext) => {
      const matched = hasKind(pageSignals, "personal");
      return {
        matched,
        explanation: matched
          ? "The page requests sensitive personal information (ID, passport, or date-of-birth style fields)."
          : undefined,
      };
    },
  },
  {
    id: "page-banking-credentials",
    name: "Banking credential fields present",
    description:
      "The page asks for banking identifiers such as an account number, routing number, IBAN, or net-banking PIN. This is weak supporting evidence on its own: legitimate bank logins and retailer billing pages do exactly this. It becomes meaningful only alongside an unrecognised domain, off-domain submission, or pressure language.",
    severity: "medium",
    points: 6,
    category: "page",
    evaluate: ({ pageSignals }: ScanContext) => {
      const matched = hasKind(pageSignals, "banking");
      return {
        matched,
        explanation: matched
          ? "Banking credential fields (account, routing, IBAN, or net-banking PIN) are present."
          : undefined,
      };
    },
  },
  {
    id: "page-offdomain-sensitive-submit",
    name: "Sensitive form submits to an unrelated domain",
    description:
      "A form that collects credentials or payment details sends the data to a different registrable domain than the one serving the page. This is a much stronger signal than a sibling subdomain, which legitimate sites use routinely.",
    severity: "critical",
    points: 30,
    category: "page",
    evaluate: ({ pageSignals, urlSignals }: ScanContext) => {
      const forms = pageSignals?.formActions;
      let count = 0;
      if (forms && forms.length > 0) {
        count = forms.filter(
          (form) =>
            isOffDomainFormAction(form.actionOrigin, urlSignals.hostname) &&
            !isTrustedSensitiveDestination(form),
        ).length;
      } else {
        // Older/partial signal payloads only carry the aggregate count. The
        // current content script supplies formActions; this fallback keeps the
        // earlier behaviour for callers that do not.
        count = pageSignals?.offDomainSensitiveForms ?? 0;
      }
      return {
        matched: count > 0,
        explanation:
          count > 0
            ? `${count} sensitive form(s) submit to an unrelated domain.`
            : undefined,
      };
    },
  },
  {
    id: "page-suspicious-download",
    name: "Suspicious download offered",
    description:
      "The page links to an executable, script, or archive file. Malware is commonly delivered as an attachment to a fake invoice, KYC update, or support offer.",
    severity: "medium",
    points: 10,
    category: "page",
    evaluate: ({ pageSignals }: ScanContext) => {
      const count = pageSignals?.suspiciousDownloadCount ?? 0;
      return {
        matched: count > 0,
        explanation:
          count > 0
            ? `${count} link(s) point to an executable, script, or archive file.`
            : undefined,
      };
    },
  },
  {
    id: "page-fake-verification",
    name: "Fake verification or KYC pressure",
    description:
      "The page uses fake KYC-verification or refund language — a hallmark of Indian payment-refund and fake-KYC scams.",
    severity: "medium",
    points: 10,
    category: "page",
    evaluate: ({ pageSignals }: ScanContext) => {
      // This used to read giveawayPatterns, so every giveaway page was also
      // counted as fake KYC and one text signal produced two deductions. The
      // content script now reports the two pattern families separately.
      const count = pageSignals?.fakeVerificationPatterns ?? 0;
      const matched = count >= 1;
      return {
        matched,
        explanation: matched
          ? "The page contains fake-KYC, refund, or verification-pressure language."
          : undefined,
      };
    },
  },
];
