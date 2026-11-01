import { describe, expect, it } from "vitest";
import type { ScanContext } from "./ruleEngine";
import { runRuleEngine } from "./index";
import { evaluateCorrelations, deriveVerdict } from "./correlationEngine";
import { decideAiNeed } from "./aiDecision";

/**
 * Spec §3 / §6 / §14 / §22 coverage for dangerous-action detection.
 *
 * The two properties that matter most:
 *  1. A legitimate login page must NOT trip these rules (minimise false
 *     positives, spec §3 / §21 rule 8).
 *  2. A page asking for an OTP or submitting credentials off-domain MUST.
 */

function contextWith(pageSignals: NonNullable<ScanContext["pageSignals"]>): ScanContext {
  return {
    url: "https://example.test/login",
    urlSignals: {
      protocol: "https:",
      hostname: "example.test",
      registrableDomain: "example.test",
      isHttps: true,
      isIpHost: false,
      urlLength: 27,
      subdomainDepth: 0,
      hyphenCount: 0,
      hasPunycode: false,
      tld: "test",
      pathLength: 6,
    },
    pageSignals,
  };
}

const EMPTY_PAGE = {
  hasLoginForm: false,
  hasPasswordFieldsOnHttp: false,
  hasPaymentForm: false,
  urgencyLanguageCount: 0,
  giveawayPatterns: 0,
  fakeSecurityWarnings: 0,
  externalScriptOrigins: [] as string[],
  formActions: [] as never[],
  sensitiveKinds: [] as string[],
  crossOriginSensitiveForms: 0,
  offDomainSensitiveForms: 0,
  suspiciousDownloadCount: 0,
};

function idsFor(pageSignals: NonNullable<ScanContext["pageSignals"]>): string[] {
  return runRuleEngine(contextWith(pageSignals)).factors.map((f) => f.id);
}

describe("dangerous action rules (spec §3)", () => {
  it("does not flag a plain legitimate login page", () => {
    const ids = idsFor({
      ...EMPTY_PAGE,
      hasLoginForm: true,
      sensitiveKinds: ["password"],
      formActions: [
        {
          actionOrigin: "https://example.test",
          isCrossOrigin: false,
          containsPassword: true,
          containsPaymentFields: false,
          kinds: ["password"],
        },
      ],
    });

    // A same-origin password form is normal on thousands of real sites.
    expect(ids).not.toContain("page-otp-collection");
    expect(ids).not.toContain("page-cvv-collection");
    expect(ids).not.toContain("page-offdomain-sensitive-submit");
    expect(ids).not.toContain("page-suspicious-download");
  });

  it("reports an OTP field as low-severity supporting evidence", () => {
    const factor = runRuleEngine(
      contextWith({ ...EMPTY_PAGE, sensitiveKinds: ["otp", "password"] }),
    ).factors.find((f) => f.id === "page-otp-collection");

    expect(factor).toBeDefined();
    expect(factor?.severity).toBe("low");
    expect(factor?.points).toBe(6);
  });

  it("does not report a normal OTP field on a brand-owned domain", () => {
    const context = {
      ...contextWith({ ...EMPTY_PAGE, sensitiveKinds: ["otp"] }),
      domainIdentity: {
        hostname: "checkout.razorpay.com",
        registrableDomain: "razorpay.com",
        publicSuffix: "com",
        organizationDomain: "razorpay.com",
        relationship: "trusted-subdomain" as const,
      },
    };
    const ids = runRuleEngine(context).factors.map((f) => f.id);
    expect(ids).not.toContain("page-otp-collection");
  });

  it("treats a normal card/CVV checkout as a payment form, not a phishing finding", () => {
    const ids = idsFor({
      ...EMPTY_PAGE,
      hasPaymentForm: true,
      sensitiveKinds: ["card", "cvv"],
    });
    expect(ids).toContain("page-payment-form");
    // CVV is collected by legitimate card checkouts. It must not be a
    // standalone high-severity finding.
    expect(ids).not.toContain("page-cvv-collection");
  });

  it("flags UPI collection (§14 India-specific)", () => {
    const ids = idsFor({ ...EMPTY_PAGE, sensitiveKinds: ["upi"] });
    expect(ids).toContain("page-upi-collection");
  });

  it("flags banking credentials", () => {
    const ids = idsFor({ ...EMPTY_PAGE, sensitiveKinds: ["banking", "password"] });
    expect(ids).toContain("page-banking-credentials");
  });

  it("flags sensitive personal data", () => {
    const ids = idsFor({ ...EMPTY_PAGE, sensitiveKinds: ["personal"] });
    expect(ids).toContain("page-sensitive-personal-data");
  });

  it("flags an off-domain sensitive submission", () => {
    const ids = idsFor({
      ...EMPTY_PAGE,
      sensitiveKinds: ["password"],
      formActions: [
        {
          actionOrigin: "https://collector.evil.test",
          isCrossOrigin: true,
          containsPassword: true,
          containsPaymentFields: false,
          kinds: ["password"],
        },
      ],
      crossOriginSensitiveForms: 1,
      offDomainSensitiveForms: 1,
    });
    expect(ids).toContain("page-offdomain-sensitive-submit");
  });

  it("flags a suspicious download", () => {
    const ids = idsFor({ ...EMPTY_PAGE, suspiciousDownloadCount: 2 });
    expect(ids).toContain("page-suspicious-download");
  });

  it("does not flag fake verification when no such language is present", () => {
    const ids = idsFor({ ...EMPTY_PAGE, giveawayPatterns: 0 });
    expect(ids).not.toContain("page-fake-verification");
  });
});

describe("correlation with new signals (spec §11)", () => {
  it("combines impersonation with an OTP request", () => {
    const factors = [
      { id: "url-lookalike-domain-strong", title: "t", description: "d", severity: "critical" as const, points: 30, source: "rule" as const },
      { id: "page-otp-collection", title: "t", description: "d", severity: "high" as const, points: 26, source: "rule" as const },
    ];

    const bonuses = evaluateCorrelations(factors, {
      domainIdentity: {
        hostname: "paypa1-secure.test",
        registrableDomain: "paypa1-secure.test",
        publicSuffix: "test",
        organizationDomain: "paypa1-secure.test",
        relationship: "lookalike",
      },
    });

    expect(bonuses.map((b) => b.id)).toContain("corr-impersonation-otp");
  });

  it("does not call a long URL alone 'suspicious URL structure'", () => {
    const factors = [
      { id: "page-login-form", title: "t", description: "d", severity: "low" as const, points: 5, source: "rule" as const },
      { id: "url-excessive-length", title: "t", description: "d", severity: "low" as const, points: 2, source: "rule" as const },
    ];

    const bonuses = evaluateCorrelations(factors, {
      domainIdentity: {
        hostname: "tcsglobal.udemy.com",
        registrableDomain: "udemy.com",
        publicSuffix: "com",
        organizationDomain: "udemy.com",
        relationship: "unrelated",
      },
    });

    expect(bonuses.map((b) => b.id)).not.toContain("corr-weak-url-credentials");
  });

  it("still correlates multiple structural URL anomalies with a credential form", () => {
    const factors = [
      { id: "page-login-form", title: "t", description: "d", severity: "low" as const, points: 5, source: "rule" as const },
      { id: "url-hyphen-overload", title: "t", description: "d", severity: "low" as const, points: 2, source: "rule" as const },
      { id: "url-nested-subdomains", title: "t", description: "d", severity: "low" as const, points: 3, source: "rule" as const },
    ];

    const bonuses = evaluateCorrelations(factors, {
      domainIdentity: {
        hostname: "secure-login-account.verify.example.test",
        registrableDomain: "example.test",
        publicSuffix: "test",
        organizationDomain: "example.test",
        relationship: "unrelated",
      },
    });

    expect(bonuses.map((b) => b.id)).toContain("corr-weak-url-credentials");
  });

  it("combines fake-KYC/refund language with a payment form on an unknown domain (§14)", () => {
    const factors = [
      { id: "page-fake-verification", title: "t", description: "d", severity: "medium" as const, points: 10, source: "rule" as const },
      { id: "page-payment-form", title: "t", description: "d", severity: "medium" as const, points: 5, source: "rule" as const },
    ];

    const bonuses = evaluateCorrelations(factors, {
      domainIdentity: {
        hostname: "refund-claim.test",
        registrableDomain: "refund-claim.test",
        publicSuffix: "test",
        organizationDomain: "refund-claim.test",
        relationship: "unrelated",
      },
    });

    expect(bonuses.map((b) => b.id)).toContain("corr-upi-refund-scam");
  });

  it("does not call a normal UPI checkout a refund scam", () => {
    const factors = [
      { id: "page-upi-collection", title: "t", description: "d", severity: "medium" as const, points: 8, source: "rule" as const },
      { id: "page-payment-form", title: "t", description: "d", severity: "low" as const, points: 5, source: "rule" as const },
    ];

    const bonuses = evaluateCorrelations(factors, {
      domainIdentity: {
        hostname: "shop.example",
        registrableDomain: "example",
        publicSuffix: "example",
        organizationDomain: "example",
        relationship: "unrelated",
      },
    });

    expect(bonuses.map((b) => b.id)).not.toContain("corr-upi-refund-scam");
  });

  it("does not fire the fake-KYC bonus on an official brand domain", () => {
    const factors = [
      { id: "page-fake-verification", title: "t", description: "d", severity: "medium" as const, points: 10, source: "rule" as const },
      { id: "page-payment-form", title: "t", description: "d", severity: "medium" as const, points: 5, source: "rule" as const },
    ];

    const bonuses = evaluateCorrelations(factors, {
      domainIdentity: {
        hostname: "paypal.com",
        registrableDomain: "paypal.com",
        publicSuffix: "com",
        organizationDomain: "paypal.com",
        relationship: "official",
      },
    });

    expect(bonuses.map((b) => b.id)).not.toContain("corr-upi-refund-scam");
  });
});

describe("verdict derivation with dangerous actions", () => {
  it("escalates an off-domain credential submission to at least HIGH_RISK", () => {
    const verdict = deriveVerdict({
      score: 60,
      factorIds: ["page-offdomain-sensitive-submit"],
      pageAnalyzed: true,
    });
    expect(["HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("does not escalate an OTP request on an official brand domain", () => {
    const verdict = deriveVerdict({
      score: 80,
      factorIds: ["page-otp-collection"],
      pageAnalyzed: true,
      domainIdentity: {
        hostname: "bank.example",
        registrableDomain: "bank.example",
        publicSuffix: "example",
        organizationDomain: "bank.example",
        relationship: "official",
      },
    });
    expect(verdict).toBe("LOW_RISK");
  });

  it("does not turn a normal OTP page into HIGH_RISK on its own", () => {
    // OTP is common on legitimate bank and 3-D Secure flows. Only a
    // combination (impersonation, off-domain submission, pressure) may
    // escalate it.
    const verdict = deriveVerdict({
      score: 94,
      factorIds: ["page-otp-collection"],
      pageAnalyzed: true,
      domainIdentity: {
        hostname: "mybank.example",
        registrableDomain: "mybank.example",
        publicSuffix: "example",
        organizationDomain: "mybank.example",
        relationship: "unrelated",
      },
    });
    expect(["LOW_RISK", "UNKNOWN"]).toContain(verdict);
  });

  it("still escalates OTP when it is combined with impersonation", () => {
    const verdict = deriveVerdict({
      score: 80,
      factorIds: ["page-otp-collection", "corr-impersonation-otp"],
      pageAnalyzed: true,
      domainIdentity: {
        hostname: "paypa1-secure.test",
        registrableDomain: "paypa1-secure.test",
        publicSuffix: "test",
        organizationDomain: "paypa1-secure.test",
        relationship: "lookalike",
      },
    });
    expect(["HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });
});

describe("AI gating (spec §9 — do not call AI for every URL)", () => {
  it("does not call the AI for a plain legitimate login page", () => {
    const factors = runRuleEngine(
      contextWith({
        ...EMPTY_PAGE,
        hasLoginForm: true,
        sensitiveKinds: ["password"],
      }),
    ).factors;

    expect(decideAiNeed(factors).needed).toBe(false);
  });

  it("calls the AI for an OTP field on a non-brand page", () => {
    // OTP alone is low severity, but on an unknown domain it is genuinely
    // ambiguous enough to ask for a second opinion.
    const factors = runRuleEngine(
      contextWith({ ...EMPTY_PAGE, sensitiveKinds: ["otp", "password"] }),
    ).factors;

    expect(decideAiNeed(factors).needed).toBe(true);
  });

  it("does not call the AI for an OTP field on a brand-owned domain", () => {
    // The OTP rule is suppressed on official/trusted domains, so a normal
    // bank or 3-D Secure checkout does not spend a provider call.
    const context = {
      ...contextWith({ ...EMPTY_PAGE, sensitiveKinds: ["otp", "password"] }),
      domainIdentity: {
        hostname: "checkout.razorpay.com",
        registrableDomain: "razorpay.com",
        publicSuffix: "com",
        organizationDomain: "razorpay.com",
        relationship: "trusted-subdomain" as const,
      },
    };
    const factors = runRuleEngine(context).factors;

    expect(decideAiNeed(factors).needed).toBe(false);
  });
});
