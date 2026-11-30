import {
  isOffDomainFormAction,
  isTrustedAuthDestination,
  isTrustedPaymentDestination,
} from "@/utils/trustedServices";
import { brandDisplayName } from "@/utils/pageProfile";
import type { DetectionRule } from "./ruleEngine";

/**
 * Page-content rules (spec §12). These evaluate signals collected by the
 * on-demand content script — never raw page contents.
 */
export const contentRules: DetectionRule[] = [
  {
    id: "page-login-form",
    name: "Login form detected",
    description:
      "The page contains a login form. Combined with other indicators this can suggest credential harvesting.",
    severity: "low",
    points: 5,
    category: "page",
    evaluate: ({ pageSignals }) => ({
      matched: pageSignals?.hasLoginForm ?? false,
      explanation: "A form with password input fields was found.",
    }),
  },
  {
    id: "page-cross-origin-credentials",
    name: "Credentials submit to an unrelated website",
    description:
      "This page's password form sends data to an unrelated registrable domain — the hallmark of credential-harvesting phishing pages. Sibling subdomains and known identity providers are not treated as unrelated.",
    severity: "critical",
    points: 30,
    category: "page",
    evaluate: ({ pageSignals, urlSignals }) => {
      const offDomain = (pageSignals?.formActions ?? []).find(
        (f) =>
          f.containsPassword &&
          isOffDomainFormAction(f.actionOrigin, urlSignals.hostname) &&
          !isTrustedAuthDestination(f.actionOrigin),
      );
      return {
        matched: offDomain !== undefined,
        explanation: offDomain
          ? `Password form submits to unrelated domain ${offDomain.actionOrigin ?? "unknown"}.`
          : undefined,
      };
    },
  },
  {
    id: "page-payment-cross-origin",
    name: "Payment details submit to an unrelated website",
    description:
      "This page's payment form sends card data to an unrelated registrable domain. Hosted payment processors are excluded; unusual destinations are not.",
    severity: "high",
    points: 24,
    category: "page",
    evaluate: ({ pageSignals, urlSignals }) => {
      const offDomain = (pageSignals?.formActions ?? []).find(
        (f) =>
          f.containsPaymentFields &&
          !f.containsPassword &&
          isOffDomainFormAction(f.actionOrigin, urlSignals.hostname) &&
          !isTrustedPaymentDestination(f.actionOrigin),
      );
      return {
        matched: offDomain !== undefined,
        explanation: offDomain
          ? `Payment form submits to unrelated domain ${offDomain.actionOrigin ?? "unknown"}.`
          : undefined,
      };
    },
  },
  {
    id: "page-brand-claim-mismatch",
    name: "Page claims to be a brand it does not belong to",
    description:
      "The page titles itself as a well-known brand and asks for credentials or payment details, but the website is not one of that brand's official domains — the typical shape of a copied phishing page.",
    severity: "high",
    points: 22,
    category: "page",
    evaluate: ({ pageClaimedBrand, urlSignals }) => ({
      matched: typeof pageClaimedBrand === "string" && pageClaimedBrand.length > 0,
      explanation: pageClaimedBrand
        ? `The page presents itself as ${brandDisplayName(pageClaimedBrand)}, but ${urlSignals.registrableDomain || urlSignals.hostname} is not an official ${brandDisplayName(pageClaimedBrand)} domain.`
        : undefined,
    }),
  },
  {
    id: "page-payment-form",
    name: "Payment form detected",
    description:
      "The page requests card or payment information. Verify the site's legitimacy before entering payment details.",
    severity: "low",
    points: 5,
    category: "page",
    evaluate: ({ pageSignals }) => ({
      matched: pageSignals?.hasPaymentForm ?? false,
      explanation: "A payment/card input form was detected.",
    }),
  },
  {
    id: "page-urgency-language",
    name: "Urgency / pressure language",
    description:
      "Scam pages frequently pressure users with urgency ('act now', 'account suspended') to prevent careful review.",
    severity: "medium",
    points: 6,
    category: "page",
    evaluate: ({ pageSignals }) => ({
      matched: (pageSignals?.urgencyLanguageCount ?? 0) >= 2,
      explanation: `${pageSignals?.urgencyLanguageCount ?? 0} urgency phrases detected.`,
    }),
  },
  {
    id: "page-account-threat-language",
    name: "Threatens your account to rush you",
    description:
      "The page claims your account is locked, suspended or compromised and must be verified now. This is the most common phishing pretext; genuine sign-in pages do not threaten visitors.",
    severity: "high",
    points: 14,
    category: "page",
    evaluate: ({ pageSignals }) => ({
      matched: (pageSignals?.accountThreatPatterns ?? 0) >= 1,
      explanation: `${pageSignals?.accountThreatPatterns ?? 0} account-threat phrase(s) such as "your account has been locked" or "verify immediately".`,
    }),
  },
  {
    id: "page-account-threat-strong",
    name: "Repeated account-threat pressure",
    description:
      "Several different account-threat phrases appear together (locked, verify immediately, act now to restore access) — scripted pressure typical of phishing kits.",
    severity: "medium",
    points: 6,
    category: "page",
    evaluate: ({ pageSignals }) => ({
      matched: (pageSignals?.accountThreatPatterns ?? 0) >= 2,
      explanation: `${pageSignals?.accountThreatPatterns ?? 0} distinct account-threat phrases.`,
    }),
  },
  {
    id: "page-giveaway-patterns",
    name: "Giveaway / prize scam patterns",
    description:
      "Content promising prizes or rewards for personal data matches known scam patterns.",
    severity: "high",
    points: 12,
    category: "page",
    evaluate: ({ pageSignals }) => ({
      matched: (pageSignals?.giveawayPatterns ?? 0) >= 1,
      explanation: `${pageSignals?.giveawayPatterns ?? 0} giveaway/prize pattern(s) detected.`,
    }),
  },
  {
    id: "page-fake-warnings",
    name: "Fake security warning",
    description:
      "The page imitates browser or antivirus security warnings — a common scareware tactic.",
    severity: "high",
    points: 16,
    category: "page",
    evaluate: ({ pageSignals }) => ({
      matched: (pageSignals?.fakeSecurityWarnings ?? 0) >= 1,
      explanation: `${pageSignals?.fakeSecurityWarnings ?? 0} fake security warning pattern(s) detected.`,
    }),
  },
];

/**
 * Redirect rules (spec §11). Redirects alone are not malicious —
 * many legitimate services use them. Only unusual chains are flagged.
 */
export const redirectRules: DetectionRule[] = [
  {
    id: "redirect-long-chain",
    name: "Multiple redirects",
    description: "The page required an unusually long chain of redirects.",
    severity: "low",
    points: 6,
    category: "redirect",
    evaluate: ({ redirectSignals }) => ({
      matched: (redirectSignals?.chainLength ?? 0) >= 4,
      explanation: `Redirect chain length: ${redirectSignals?.chainLength ?? 0}.`,
    }),
  },
  {
    id: "redirect-cross-origin",
    name: "Cross-origin redirect hops",
    description:
      "The redirect chain crosses between unrelated domains before landing on the final page.",
    severity: "medium",
    points: 12,
    category: "redirect",
    evaluate: ({ redirectSignals }) => ({
      matched: (redirectSignals?.crossOriginHops ?? 0) >= 2,
      explanation: `${redirectSignals?.crossOriginHops ?? 0} cross-origin hops detected.`,
    }),
  },
];
