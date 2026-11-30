import { describe, expect, it } from "vitest";
import { classifyDomain } from "@/utils/domainIdentity";
import {
  buildPageContext,
  classifyPage,
  describePage,
  findUnbackedBrandClaim,
  type PageProfile,
  type ProfileSignals,
} from "@/utils/pageProfile";
import { deriveVerdict } from "@/services/scanner/correlationEngine";
import { runRuleEngine } from "@/services/scanner";

function profile(overrides: Partial<PageProfile> = {}): PageProfile {
  return {
    title: null,
    description: null,
    siteName: null,
    heading: null,
    language: "en",
    ogType: null,
    structuredTypes: [],
    wordCount: 200,
    formCount: 0,
    linkCount: 20,
    imageCount: 3,
    hasVideo: false,
    hasArticle: false,
    hasSearchInput: false,
    priceMentions: 0,
    ...overrides,
  };
}

const LOGIN: ProfileSignals = {
  hasLoginForm: true,
  hasPaymentForm: false,
  sensitiveKinds: ["password"],
};
const PLAIN: ProfileSignals = { hasLoginForm: false, hasPaymentForm: false };

function claim(url: string, p: PageProfile, signals: ProfileSignals = LOGIN) {
  const { hostname, pathname } = new URL(url);
  return findUnbackedBrandClaim({
    url,
    profile: p,
    signals,
    domainIdentity: classifyDomain(hostname, pathname),
  });
}

describe("findUnbackedBrandClaim", () => {
  const EMAIL_STEP: ProfileSignals = {
    hasLoginForm: false,
    hasPaymentForm: false,
    emailCredentialForms: 1,
  };

  it("flags an email-first sign-in step titled as a brand", () => {
    expect(
      claim(
        "https://docs-portal.example/start",
        profile({ title: "Sign in to your Microsoft account" }),
        EMAIL_STEP,
      ),
    ).toBe("microsoft");
  });

  it("does not flag a brand-named newsletter that only asks for an email", () => {
    expect(
      claim(
        "https://newsletter.example/",
        profile({ title: "Microsoft news digest" }),
        EMAIL_STEP,
      ),
    ).toBeUndefined();
  });

  it("never flags an established (top-list) domain", () => {
    expect(
      findUnbackedBrandClaim({
        url: "https://popular.example/login",
        profile: profile({ title: "Log in with Google" }),
        signals: LOGIN,
        domainIdentity: classifyDomain("popular.example", "/login"),
        popularDomain: true,
      }),
    ).toBeUndefined();
  });
  it("flags a PayPal-titled login page on an unrelated domain", () => {
    expect(
      claim(
        "https://secure-check.example/signin",
        profile({ title: "PayPal: Log in to your account" }),
      ),
    ).toBe("paypal");
  });

  it("flags a Microsoft-titled login on a free host", () => {
    expect(
      claim(
        "https://docs-share.example.net/auth",
        profile({ title: "Sign in to your Microsoft account" }),
      ),
    ).toBe("microsoft");
  });

  it("flags a login page hotlinking Microsoft sign-in assets on an unrelated domain", () => {
    expect(
      claim(
        "https://invoice-portal.example/auth",
        profile({ title: "Sign in", resourceHosts: ["aadcdn.msftauth.net"] }),
      ),
    ).toBe("microsoft");
  });

  it("does not flag widely embedded brand CDNs", () => {
    expect(
      claim(
        "https://shop.example/checkout",
        profile({
          title: "Checkout",
          resourceHosts: [
            "www.paypalobjects.com",
            "appleid.cdn-apple.com",
            "alcdn.msauth.net",
          ],
        }),
      ),
    ).toBeUndefined();
  });

  it("does not flag the genuine brand domain", () => {
    expect(
      claim(
        "https://www.paypal.com/signin",
        profile({ title: "PayPal: Log in to your account" }),
      ),
    ).toBeUndefined();
  });

  it("does not flag pages without credential collection", () => {
    expect(
      claim(
        "https://news.example/paypal-earnings",
        profile({ title: "PayPal earnings beat" }),
        PLAIN,
      ),
    ).toBeUndefined();
  });

  it("does not flag a third-party product that names itself", () => {
    expect(
      claim(
        "https://app.sellertools.example/login",
        profile({ title: "Log in | SellerTools – Amazon seller analytics" }),
      ),
    ).toBeUndefined();
  });

  it("does not flag generic-word brands or self-hosted GitHub/Outlook", () => {
    expect(
      claim("https://orchard.example/login", profile({ title: "Apple orchard login" })),
    ).toBeUndefined();
    expect(
      claim(
        "https://git.corp.example/login",
        profile({ title: "Sign in to GitHub · GitHub" }),
      ),
    ).toBeUndefined();
    expect(
      claim("https://mail.corp.example/owa/", profile({ title: "Outlook" })),
    ).toBeUndefined();
  });

  it("does not flag editorial paths", () => {
    expect(
      claim(
        "https://blog.example/blog/how-to-spot-paypal-phishing",
        profile({ title: "PayPal phishing guide" }),
      ),
    ).toBeUndefined();
  });

  it("escalates the verdict through the rule engine", () => {
    const url = "https://secure-check.example/signin";
    const { factors } = runRuleEngine({
      url,
      urlSignals: {
        protocol: "https",
        hostname: "secure-check.example",
        registrableDomain: "secure-check.example",
        isHttps: true,
        isIpHost: false,
        urlLength: url.length,
        subdomainDepth: 0,
        hyphenCount: 1,
        hasPunycode: false,
        tld: "example",
        pathLength: 7,
      },
      pageSignals: {
        hasLoginForm: true,
        hasPasswordFieldsOnHttp: false,
        hasPaymentForm: false,
        urgencyLanguageCount: 0,
        giveawayPatterns: 0,
        fakeSecurityWarnings: 0,
        externalScriptOrigins: [],
      },
      pageClaimedBrand: "paypal",
    });
    const ids = factors.map((f) => f.id);
    expect(ids).toContain("page-brand-claim-mismatch");
    expect(deriveVerdict({ score: 75, pageAnalyzed: true, factorIds: ids, url })).toBe(
      "SUSPICIOUS",
    );
  });
});

describe("classifyPage", () => {
  it("prefers the sign-in category when a password field exists", () => {
    expect(classifyPage("https://a.example/", profile(), LOGIN)).toBe("sign-in");
  });

  it("uses structured data and og:type", () => {
    expect(
      classifyPage(
        "https://a.example/p/1",
        profile({ structuredTypes: ["Product"] }),
        PLAIN,
      ),
    ).toBe("product");
    expect(
      classifyPage("https://a.example/x", profile({ ogType: "article" }), PLAIN),
    ).toBe("article");
    expect(
      classifyPage("https://a.example/w", profile({ ogType: "video.other" }), PLAIN),
    ).toBe("video");
  });

  it("recognises search, docs, and homepages", () => {
    expect(classifyPage("https://a.example/search?q=x", profile(), PLAIN)).toBe(
      "search",
    );
    expect(classifyPage("https://docs.a.example/start", profile(), PLAIN)).toBe(
      "documentation",
    );
    expect(classifyPage("https://a.example/", profile(), PLAIN)).toBe("homepage");
  });
});

describe("buildPageContext", () => {
  it("includes a redacted excerpt on ordinary domains", () => {
    const context = buildPageContext({
      url: "https://shop.example.com/",
      profile: profile({
        title: "Contact jane@example.com",
        textExcerpt: "Call +1 415 555 0100 or card 4111 1111 1111 1111",
      }),
      signals: PLAIN,
      domainIdentity: classifyDomain("shop.example.com"),
    });
    expect(context?.title).toBe("Contact [email]");
    expect(context?.textExcerpt).toBe("Call [number] or card [number]");
  });

  it("withholds the text excerpt on verified brand domains", () => {
    const context = buildPageContext({
      url: "https://mail.google.com/mail/u/0/",
      profile: profile({ title: "Inbox", textExcerpt: "private message" }),
      signals: PLAIN,
      domainIdentity: classifyDomain("mail.google.com"),
    });
    expect(context?.textExcerpt).toBeNull();
  });
});

describe("AI verdict escalation", () => {
  const base = {
    score: 95,
    pageAnalyzed: true,
    factorIds: [],
    url: "https://a.example.com/",
  };

  it("lifts a clean verdict to SUSPICIOUS only on a confident high-risk opinion", () => {
    expect(deriveVerdict({ ...base, ai: { riskLevel: "high", confidence: 85 } })).toBe(
      "SUSPICIOUS",
    );
    expect(deriveVerdict({ ...base, ai: { riskLevel: "high", confidence: 60 } })).toBe(
      "LOW_RISK",
    );
    expect(
      deriveVerdict({ ...base, ai: { riskLevel: "medium", confidence: 95 } }),
    ).toBe("LOW_RISK");
  });

  it("cautions on a tentative AI concern only when the page collects secrets", () => {
    const tentative = { riskLevel: "medium", confidence: 55 };
    expect(
      deriveVerdict({ ...base, factorIds: ["page-login-form"], ai: tentative }),
    ).toBe("SUSPICIOUS");
    expect(deriveVerdict({ ...base, ai: tentative })).toBe("LOW_RISK");
    expect(
      deriveVerdict({
        ...base,
        factorIds: ["page-login-form"],
        ai: { riskLevel: "medium", confidence: 40 },
      }),
    ).toBe("LOW_RISK");
  });

  it("lifts to HIGH_RISK when the AI agrees with on-page pressure around a form", () => {
    expect(
      deriveVerdict({
        ...base,
        factorIds: ["page-login-form", "page-urgency-language"],
        ai: { riskLevel: "medium", confidence: 70 },
      }),
    ).toBe("HIGH_RISK");
  });

  it("never escalates a verified brand domain or lowers a verdict", () => {
    expect(
      deriveVerdict({
        ...base,
        domainIdentity: classifyDomain("www.google.com"),
        ai: { riskLevel: "critical", confidence: 99 },
      }),
    ).not.toBe("SUSPICIOUS");
    expect(
      deriveVerdict({
        ...base,
        score: 20,
        factorIds: ["page-fake-warnings"],
        ai: { riskLevel: "safe", confidence: 99 },
      }),
    ).toBe("HIGH_RISK");
  });
});

describe("describePage", () => {
  it("summarises an official sign-in page", () => {
    const overview = describePage({
      url: "https://accounts.google.com/signin",
      profile: profile({ title: "Sign in - Google Accounts" }),
      signals: LOGIN,
      domainIdentity: classifyDomain("accounts.google.com", "/signin"),
    });
    expect(overview.category).toBe("sign-in");
    expect(overview.summary).toContain("official Google domain");
    expect(overview.asksFor).toEqual(["a password"]);
    expect(overview.claimedBrand).toBeUndefined();
  });

  it("does not treat an unrecognised domain as a warning", () => {
    const overview = describePage({
      url: "https://smallbakery.example/",
      profile: profile({ siteName: "Small Bakery", description: "Fresh bread daily" }),
      signals: PLAIN,
      domainIdentity: classifyDomain("smallbakery.example"),
    });
    expect(overview.identity).toBeUndefined();
    expect(overview.summary).not.toMatch(/list|recognis/i);
    expect(overview.description).toBe("Fresh bread daily");
    expect(overview.summary).toContain("does not ask for passwords");
  });

  it("explains an unbacked brand claim", () => {
    const overview = describePage({
      url: "https://secure-check.example/signin",
      profile: profile({ title: "PayPal" }),
      signals: LOGIN,
      domainIdentity: classifyDomain("secure-check.example", "/signin"),
      claimedBrand: "paypal",
    });
    expect(overview.claimedBrand).toBe("PayPal");
    expect(overview.summary).toContain("presents itself as PayPal");
  });
});
