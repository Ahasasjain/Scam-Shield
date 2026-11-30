import { describe, expect, it } from "vitest";
import type { PageSignals, RiskFactor, RiskVerdict } from "@shared/index";
import { classifyDomain } from "@/utils/domainIdentity";
import { parseUrl } from "@/utils/url";
import { runRuleEngine } from "@/services/scanner";
import {
  deriveVerdict,
  evaluateCorrelations,
} from "@/services/scanner/correlationEngine";
import { calculateScore } from "@/utils/scoring";
import type { ScanContext } from "@/services/scanner/ruleEngine";

/**
 * False-positive audit for the deployed extension.
 *
 * These are not "does the rule fire?" tests. They run the same pipeline as
 * `background/index.ts` (rules -> correlations -> score -> verdict) and assert
 * that ordinary legitimate pages never reach SUSPICIOUS or worse.
 *
 * The cases deliberately cover paths that the existing OTP/CVV/Razorpay/Udemy
 * tests do not:
 *   - forms posting to a sibling subdomain (accounts.example.com)
 *   - hosted payment processors and identity providers
 *   - brands' regional domains and short-link domains
 *   - ordinary one-edit words that resemble brand names
 *   - normal UPI / KYC / phone-number checkout pages on unrecognised domains
 *   - AI findings that have no deterministic corroboration
 */

const NO_THREAT = {
  available: true,
  matched: false,
  status: "NO_KNOWN_THREAT" as const,
  safeBrowsingStatus: "NO_KNOWN_THREAT" as const,
  checkedAt: Date.now(),
};

function signals(overrides: Partial<PageSignals> = {}): PageSignals {
  return {
    hasLoginForm: false,
    hasPasswordFieldsOnHttp: false,
    hasPaymentForm: false,
    urgencyLanguageCount: 0,
    giveawayPatterns: 0,
    fakeSecurityWarnings: 0,
    externalScriptOrigins: [],
    formActions: [],
    sensitiveKinds: [],
    crossOriginSensitiveForms: 0,
    offDomainSensitiveForms: 0,
    suspiciousDownloadCount: 0,
    ...overrides,
  };
}

function contextFor(url: string, page?: PageSignals): ScanContext {
  const parsed = parseUrl(url);
  if (!parsed.valid) throw new Error(parsed.reason);
  const identity = classifyDomain(parsed.hostname, new URL(url).pathname);
  return {
    url,
    urlSignals: parsed,
    domainIdentity: identity,
    ...(page ? { pageSignals: page } : {}),
  };
}

function verdictFor(
  url: string,
  page?: PageSignals,
  aiFactors: RiskFactor[] = [],
): {
  verdict: RiskVerdict;
  score: number;
  factors: RiskFactor[];
  identity: ReturnType<typeof classifyDomain> | undefined;
} {
  const context = contextFor(url, page);
  const { factors: ruleFactors } = runRuleEngine(context);
  const correlations = evaluateCorrelations([...ruleFactors, ...aiFactors], {
    domainIdentity: context.domainIdentity,
    url,
  });
  const allFactors = [...ruleFactors, ...aiFactors, ...correlations];
  const { score } = calculateScore(ruleFactors, aiFactors, {
    domainIdentity: context.domainIdentity,
    url,
  });
  const verdict = deriveVerdict({
    score,
    threatMatch: NO_THREAT,
    domainIdentity: context.domainIdentity,
    pageAnalyzed: page !== undefined,
    factorIds: allFactors.map((factor) => factor.id),
    url,
  });
  return { verdict, score, factors: allFactors, identity: context.domainIdentity };
}

function expectNoWarning(verdict: RiskVerdict): void {
  expect(["SAFE", "LOW_RISK"]).toContain(verdict);
}

function sameOriginForm(url: string, containsPassword = false, payment = false) {
  return {
    actionOrigin: new URL(url).origin,
    isCrossOrigin: false,
    containsPassword,
    containsPaymentFields: payment,
    kinds: containsPassword ? ["password"] : ["card", "cvv"],
  };
}

const LOGIN_PAGE = (url: string) =>
  signals({
    hasLoginForm: true,
    sensitiveKinds: ["password"],
    formActions: [sameOriginForm(url, true)],
  });

const CHECKOUT_PAGE = (url: string) =>
  signals({
    hasLoginForm: true,
    hasPaymentForm: true,
    sensitiveKinds: ["password", "card", "cvv", "otp", "upi", "banking", "personal"],
    formActions: [
      {
        ...sameOriginForm(url, true, true),
        kinds: ["password", "card", "cvv", "otp", "upi", "banking"],
      },
    ],
  });

describe("legitimate page structure (no verdict warning)", () => {
  it("does not warn on a normal checkout on an unrecognised shop", () => {
    const url =
      "https://secure.checkout.my-little-shop.example.com/checkout/payment?return=%2Forders";
    const { verdict, factors } = verdictFor(url, CHECKOUT_PAGE(url));
    expectNoWarning(verdict);
    // The arithmetic may still land in the medium band because ordinary
    // checkout fields are weak evidence; the verdict must not.
    expect(factors.map((f) => f.id)).not.toContain("corr-upi-refund-scam");
  });

  it("does not treat a sibling auth subdomain as off-domain", () => {
    const url = "https://www.example.com/login";
    const page = signals({
      hasLoginForm: true,
      sensitiveKinds: ["password"],
      formActions: [
        {
          actionOrigin: "https://accounts.example.com",
          isCrossOrigin: true,
          containsPassword: true,
          containsPaymentFields: false,
          kinds: ["password"],
        },
      ],
      crossOriginSensitiveForms: 1,
      offDomainSensitiveForms: 0,
    });
    const { verdict } = verdictFor(url, page);
    expectNoWarning(verdict);
  });

  it("does not treat a known hosted checkout (Stripe) as an off-domain attack", () => {
    const url = "https://shop.example.com/checkout";
    const page = signals({
      hasPaymentForm: true,
      sensitiveKinds: ["card", "cvv"],
      formActions: [
        {
          actionOrigin: "https://checkout.stripe.com",
          isCrossOrigin: true,
          containsPassword: false,
          containsPaymentFields: true,
          kinds: ["card", "cvv"],
        },
      ],
      crossOriginSensitiveForms: 1,
      offDomainSensitiveForms: 1,
    });
    const { verdict } = verdictFor(url, page);
    expectNoWarning(verdict);
  });

  it("does not treat a known identity provider (Okta) as credential theft", () => {
    const url = "https://app.example.com/login";
    const page = signals({
      hasLoginForm: true,
      sensitiveKinds: ["password"],
      formActions: [
        {
          actionOrigin: "https://example.okta.com",
          isCrossOrigin: true,
          containsPassword: true,
          containsPaymentFields: false,
          kinds: ["password"],
        },
      ],
      crossOriginSensitiveForms: 1,
      offDomainSensitiveForms: 1,
    });
    const { verdict } = verdictFor(url, page);
    expectNoWarning(verdict);
  });

  it("does not warn on an ordinary unknown-domain login with a long URL", () => {
    // A neutral TLD: this case is about length alone. A login on a high-abuse
    // TLD (`.xyz`, `.top`, ...) is covered as a true positive below.
    const url =
      "https://login.very-long-subdomain.example.com/account/signin?redirect=%2Fdashboard%3Ftab%3Doverview";
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expectNoWarning(verdict);
  });

  it("does not turn a normal UPI checkout into a refund scam", () => {
    const url = "https://pay.example.com/checkout";
    const page = signals({
      hasPaymentForm: true,
      sensitiveKinds: ["upi", "banking"],
      formActions: [
        {
          actionOrigin: "https://pay.example.com",
          isCrossOrigin: false,
          containsPassword: false,
          containsPaymentFields: true,
          kinds: ["upi", "banking"],
        },
      ],
    });
    const { verdict } = verdictFor(url, page);
    expectNoWarning(verdict);
  });

  it("does not flag a normal phone-number checkout as sensitive personal data", () => {
    const url = "https://shop.example.com/checkout";
    const page = signals({
      hasPaymentForm: true,
      sensitiveKinds: ["card", "contact"],
      formActions: [sameOriginForm(url, false, true)],
    });
    const { verdict, factors } = verdictFor(url, page);
    expectNoWarning(verdict);
    expect(factors.map((f) => f.id)).not.toContain("page-sensitive-personal-data");
  });

  it("does not flag a normal KYC page without a payment form", () => {
    const url = "https://mybank.example.com/kyc";
    const page = signals({
      hasLoginForm: true,
      sensitiveKinds: ["password", "banking", "personal"],
      fakeVerificationPatterns: 1,
      formActions: [sameOriginForm(url, true)],
    });
    const { verdict } = verdictFor(url, page);
    expectNoWarning(verdict);
  });

  it("does not warn on a security article quoting fake-warning text", () => {
    const url = "https://www.example.com/blog/how-to-spot-a-virus-warning";
    const page = signals({ fakeSecurityWarnings: 2 });
    const { verdict } = verdictFor(url, page);
    expectNoWarning(verdict);
  });

  it("does not combine a site login form with warning text on an editorial path", () => {
    const url = "https://www.example.com/blog/phishing-warning-signs";
    const page = signals({
      hasLoginForm: true,
      sensitiveKinds: ["password"],
      fakeSecurityWarnings: 1,
      urgencyLanguageCount: 1,
      formActions: [sameOriginForm(url, true)],
    });
    const { verdict } = verdictFor(url, page);
    expectNoWarning(verdict);
  });

  // Product decision (2026-12): prize copy + pressure + a password form on an
  // unverified domain is the classic giveaway-phishing shape and must warn.
  it("warns on a prize page that asks for a password under time pressure", () => {
    const url = "https://contests.example.com/win-a-hamper";
    const page = signals({
      hasLoginForm: true,
      sensitiveKinds: ["password"],
      urgencyLanguageCount: 2,
      giveawayPatterns: 2,
      formActions: [sameOriginForm(url, true)],
    });
    const { verdict } = verdictFor(url, page);
    expect(["HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("does not warn on a contest page that collects no password or payment", () => {
    const url = "https://contests.example.com/win-a-hamper";
    const page = signals({ urgencyLanguageCount: 2, giveawayPatterns: 2 });
    const { verdict } = verdictFor(url, page);
    expectNoWarning(verdict);
  });

  it("does not treat a local router admin page as a public raw-IP phish", () => {
    const url = "http://192.168.1.1/login";
    const page = signals({
      ...LOGIN_PAGE(url),
      hasPasswordFieldsOnHttp: true,
    });
    const { verdict, factors } = verdictFor(url, page);
    expectNoWarning(verdict);
    expect(factors.map((f) => f.id)).not.toContain("url-ip-host");
    expect(factors.map((f) => f.id)).not.toContain("page-password-over-http");
  });

  it("does not warn on a localhost development/admin page", () => {
    const url = "http://localhost:3000/admin/login";
    const page = signals({
      ...LOGIN_PAGE(url),
      hasPasswordFieldsOnHttp: true,
    });
    const { verdict } = verdictFor(url, page);
    expectNoWarning(verdict);
  });

  it.each([
    "http://localhost:3000/paypal/login",
    "http://192.168.1.1/paypal/login",
  ])("does not treat a local brand path as phishing: %s", (url) => {
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expectNoWarning(verdict);
  });

  it("does not flag a legitimate internationalised domain", () => {
    const url = "https://münchen.example/login";
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expectNoWarning(verdict);
  });

  it.each([
    "https://www.example.com/docs/paypal-login",
    "https://www.example.com/blog/paypal-login",
    "https://www.example.com/support/paypal-login",
    "https://www.example.com/tutorials/apple-id-verify",
  ])("does not treat the editorial page %s as brand impersonation", (url) => {
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expectNoWarning(verdict);
  });

  it("does not flag an unrelated path that merely mentions a brand", () => {
    const url = "https://www.example.com/paypal-checkout";
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expectNoWarning(verdict);
  });

  it.each([
    "https://medium.com/@user/paypal-login",
    "https://example.com/paypal-how-to-login",
    "https://example.com/paypal/how-to-login",
    "https://example.com/paypal-support/login",
    "https://example.com/paypal/login-help",
    "https://example.com/my-paypal-login",
    "https://example.com/www-paypal-login",
    "https://example.com/my-paypalverify/login",
    "https://example.com/www-paypalverify/login",
    "https://example.com/paypalverify/how-to-login",
    "https://example.com/paypalverify/login-help",
    "https://example.com/appleaccount/login",
    "https://example.com/purchaseaccount/login",
    "https://example.com/integrations/paypal/login",
    "https://www.reddit.com/r/paypal/comments/login",
  ])("does not flag the article path %s", (url) => {
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expectNoWarning(verdict);
  });

  it("does not flag a community login page discussing a brand", () => {
    const url = "https://www.example.com/apple/community/login";
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expectNoWarning(verdict);
  });

  it("does not treat a basic-auth username without a brand as deception", () => {
    const url = "https://user:password@example.com/login";
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expectNoWarning(verdict);
  });

  it.each([
    "https://apple:password@example.com/login",
    "https://apple.com:password@localhost/login",
    "https://paypal.com@192.168.1.1/login",
    "https://user@apple.com:password@example.com/login",
  ])("does not treat internal basic auth as brand deception: %s", (url) => {
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expectNoWarning(verdict);
  });

  it("does not mistake Apple Accounting or Ledger Account for brand phish", () => {
    for (const url of [
      "https://appleaccounting.example/login",
      "https://ledgeraccount.example/login",
      "https://chaseaccount.example/login",
    ]) {
      const { verdict } = verdictFor(url, LOGIN_PAGE(url));
      expectNoWarning(verdict);
    }
  });
});

describe("brand domains and one-edit lookalikes", () => {
  it.each([
    "https://www.google.co.jp/search?q=scamshield",
    "https://www.google.com.br/search?q=scamshield",
    "https://www.google.co.id/search?q=scamshield",
    "https://www.apple.com.tr/",
    "https://www.apple.com.br/",
    "https://www.apple.co.jp/",
    "https://www.apple.co.in/",
    "https://www.amazon.com.be/",
    "https://www.amazon.ie/",
    "https://www.amazon.co.za/",
    "https://www.amazon.de/gp/cart/view.html",
    "https://www.ebay.co.uk/",
    "https://www.ebay.de/",
    "https://www.yahoo.co.jp/",
    "https://www.samsung.com.mx/",
    "https://www.disney.com.br/",
    "https://www.hsbc.co.uk/",
    "https://www.hsbc.co.in/",
    "https://www.citibank.co.in/",
    "https://www.icicibank.co.in/",
    "https://www.walmart.com.mx/",
    "https://www.zoom.com/",
    "https://www.paypal.me/example",
    "https://discord.gg/example",
    "https://youtu.be/example",
    "https://www.walmart.ca/en",
    "https://www.chase.co.uk/",
    "https://www.disney.co.uk/",
    "https://www.spotify.link/example",
    "https://www.nintendo.co.jp/",
    "https://www.fedex.co.uk/",
  ])("does not call %s a lookalike or impersonation", (url) => {
    const identity = classifyDomain(new URL(url).hostname);
    expect(identity.relationship).not.toBe("lookalike");
    expect(identity.relationship).not.toBe("brand-in-subdomain");

    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expectNoWarning(verdict);
  });

  it.each(["https://apply.com/", "https://stack.com/", "https://stream.com/"])(
    "does not treat the ordinary word %s as a brand lookalike",
    (url) => {
      const identity = classifyDomain(new URL(url).hostname);
      expect(identity.relationship).not.toBe("lookalike");

      const { verdict } = verdictFor(url, LOGIN_PAGE(url));
      expectNoWarning(verdict);
    },
  );

  it.each([
    "https://apple.co/login",
    "https://apple.net/login",
    "https://proton.com/login",
    "https://proton.co/login",
    "https://max.io/login",
    "https://zoom.co/login",
    "https://slack.co/login",
    "https://ledger.co/login",
    "https://chase.co/login",
    "https://kraken.co/login",
  ])(
    "does not warn on an ambiguous generic brand label with a login form: %s",
    (url) => {
      const identity = classifyDomain(new URL(url).hostname);
      expect(identity.relationship).toBe("brand-on-unlisted-tld");

      const { verdict } = verdictFor(url, LOGIN_PAGE(url));
      expectNoWarning(verdict);
    },
  );

  it.each([
    "https://apple-support.example/login",
    "https://proton-support.example/login",
    "https://applesupport.example/login",
  ])("does not treat a generic brand support page as phishing: %s", (url) => {
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expectNoWarning(verdict);
  });

  it("does not warn on a normal official-brand contest page", () => {
    const url = "https://www.amazon.in/contest";
    const page = signals({
      hasLoginForm: true,
      urgencyLanguageCount: 2,
      giveawayPatterns: 1,
      sensitiveKinds: ["password"],
      formActions: [sameOriginForm(url, true)],
    });
    const { verdict } = verdictFor(url, page);
    expectNoWarning(verdict);
  });
});

describe("AI cannot decide the verdict on its own", () => {
  it("caps advisory AI evidence at 10 points", () => {
    const aiFactor: RiskFactor = {
      id: "ai-speculative-warning",
      title: "AI warning",
      description: "Speculative",
      severity: "critical",
      points: 40,
      source: "ai",
    };
    const { score } = calculateScore([], [aiFactor]);
    expect(score).toBeGreaterThanOrEqual(90);
  });

  it("does not raise a weak page to suspicious because of AI alone", () => {
    const url = "https://www.example.com/login";
    const page = LOGIN_PAGE(url);
    const aiFactors: RiskFactor[] = [
      {
        id: "ai-speculative-warning",
        title: "AI warning",
        description: "Speculative",
        severity: "critical",
        points: 40,
        source: "ai",
      },
    ];
    const { verdict } = verdictFor(url, page, aiFactors);
    expectNoWarning(verdict);
  });
});

describe("true positives still escalate", () => {
  it("escalates a credential form posting to an unrelated collector", () => {
    const url = "https://www.example.com/login";
    const page = signals({
      hasLoginForm: true,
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
    const { verdict } = verdictFor(url, page);
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("escalates a homoglyph lookalike with a credential form", () => {
    const url = "https://g00gle.example/login";
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("escalates a brand-plus-login-keyword domain with a credential form", () => {
    const url = "https://google-login.example/login";
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("escalates a concatenated brand + phishing keyword domain", () => {
    const url = "https://paypalverify.example/login";
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("escalates a concatenated brand in a subdomain with a credential form", () => {
    const url = "https://paypalverify.evil.example/login";
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it.each([
    "https://micros0ft-login.example/",
    "https://faceb00k-login.example/",
    "https://g00gle-login.example/",
    "https://secure-micros0ft-login.example/",
    "https://g00gle.evil.example/",
    "https://paypalverify.example/",
    "https://paypalverify.evil.example/",
    "https://netflixaccount.example/",
    "https://applelogin.example/",
  ])("escalates %s without page analysis", (url) => {
    const { verdict, identity } = verdictFor(url);
    expect(identity?.relationship).not.toBe("unrelated");
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("escalates a brand on a credential path without page analysis", () => {
    const url = "https://evil.example/paypal/login";
    const { verdict } = verdictFor(url);
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it.each([
    "https://evil.example/secure/paypal/login",
    "https://evil.example/account/verify/paypal",
    "https://evil.example/paypal-account-verify",
    "https://evil.example/google/analytics/login",
    "https://evil.example/apple/account/login",
    "https://evil.example/paypalverify/login",
    "https://evil.example/secure-paypalverify/login",
    "https://evil.example/p%D0%B0ypal/login",
  ])("escalates the credential-path shape %s", (url) => {
    const { verdict } = verdictFor(url);
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it.each([
    "https://paypal.com@evil.example/login",
    "https://p%D0%B0ypal.com@evil.example/login",
  ])("escalates a brand in URL userinfo: %s", (url) => {
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("escalates an IDN homograph of a brand", () => {
    const url = "https://xn--pple-43d.example/login";
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("still flags an exact brand label on a high-abuse TLD", () => {
    const url = "https://paypal.xyz/login";
    const { verdict, identity } = verdictFor(url, LOGIN_PAGE(url));
    expect(identity?.relationship).toBe("lookalike");
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("still escalates a real password form on public plain HTTP", () => {
    const url = "http://public.example.com/login";
    const page = signals({
      ...LOGIN_PAGE(url),
      hasPasswordFieldsOnHttp: true,
    });
    const { verdict } = verdictFor(url, page);
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("escalates a reviewed payment form posting to an unrelated collector", () => {
    const url = "https://shop.example.com/checkout";
    const page = signals({
      hasPaymentForm: true,
      sensitiveKinds: ["card", "cvv"],
      formActions: [
        {
          actionOrigin: "https://collector.evil.test",
          isCrossOrigin: true,
          containsPassword: false,
          containsPaymentFields: true,
          kinds: ["card", "cvv"],
        },
      ],
      crossOriginSensitiveForms: 1,
      offDomainSensitiveForms: 1,
    });
    const { verdict } = verdictFor(url, page);
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it.each([
    ["https://paypal.co/login", "lookalike"],
    ["https://paypal.net/login", "lookalike"],
    ["https://google.net/login", "lookalike"],
    ["https://microsoft.org/login", "lookalike"],
  ])(
    "escalates the exact brand label on an unverified TLD (%s)",
    (url, expectedRelationship) => {
      const { verdict, identity } = verdictFor(url, LOGIN_PAGE(url));
      expect(identity?.relationship).toBe(expectedRelationship);
      expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
    },
  );

  it.each([
    "https://paypal-login.com/login",
    "https://google.com.secure-login.example/",
    "https://apple.xyz/login",
    "https://proton.xyz/login",
  ])("escalates impersonation even without page analysis (%s)", (url) => {
    const { verdict } = verdictFor(url);
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("escalates a credential form combined with a fake security warning", () => {
    const url = "https://www.example.com/login";
    const page = signals({
      ...LOGIN_PAGE(url),
      fakeSecurityWarnings: 1,
    });
    const { verdict } = verdictFor(url, page);
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("escalates a scareware page even without a form", () => {
    const url = "https://www.example.com/security-alert";
    const { verdict } = verdictFor(
      url,
      signals({ fakeSecurityWarnings: 2 }),
    );
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("escalates a credential form on a high-abuse TLD", () => {
    const url = "https://account-verify-login.top/session";
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expect(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });

  it("escalates a public raw IP serving a login form", () => {
    const url = "https://192.0.2.10/login";
    const { verdict } = verdictFor(url, LOGIN_PAGE(url));
    expect(["HIGH_RISK", "DANGEROUS"]).toContain(verdict);
  });
});
