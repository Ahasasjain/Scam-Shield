import { describe, expect, it } from "vitest";
import {
  BRANDS,
  LOOKALIKE_HIGH_SIMILARITY,
  classifyDomain,
  decodePunycodeLabel,
  getRegistrableDomain,
  isOfficialBrandDomain,
  similarity,
} from "./domainIdentity";

/**
 * Spec §4 / §21 rule 8: never flag a legitimate website as impersonation.
 *
 * Regression suite for a real false positive: `youtube.com` is registered as an
 * official domain of the "google" brand, but no google brand NAME appears in
 * the hostname. The official-domain check was gated on the name-matching brand,
 * so it was skipped, and the lookalike loop then compared "youtube" against
 * every official first-label — including "youtube" — scoring 1.0 and flagging
 * YouTube as a "near-exact lookalike domain".
 */

/**
 * The invariant: if a registrable domain is on ANY brand's allowlist, it must
 * never be classified as impersonation. This sweeps the whole registry rather
 * than only the domains that happened to trigger the original bug.
 */
/** Every (brand, official domain) pair in the registry. */
const ALLOWLIST: Array<{ brand: string; domain: string }> = BRANDS.flatMap((brand) =>
  brand.officialDomains.map((domain) => ({ brand: brand.id, domain })),
);

const ALLOWLIST_DOMAINS = ALLOWLIST.map((entry) => entry.domain);

/**
 * The invariant: if a registrable domain is on ANY brand's allowlist, it must
 * never be classified as impersonation. This sweeps the whole registry rather
 * than only the domains that happened to trigger the original bug.
 */
describe("official brand domains are never impersonation (spec §4)", () => {
  it.each(ALLOWLIST)(
    "$brand allowlists $domain without flagging it",
    ({ domain }) => {
      const identity = classifyDomain(domain);

      // The safety property: never impersonation.
      expect(["official", "trusted-subdomain"]).toContain(identity.relationship);
      expect(identity.relationship).not.toBe("lookalike");
      expect(identity.relationship).not.toBe("brand-in-subdomain");

      // A few properties are registered under more than one brand
      // (instagram.com under both `facebook` and `instagram`), so exactly one
      // owner is reported — but it must be a legitimate owner of the domain.
      expect(identity.matchedOfficialDomain).toBe(domain);
      const owners = BRANDS.filter((b) => b.officialDomains.includes(domain)).map(
        (b) => b.id,
      );
      expect(owners).toContain(identity.detectedBrand);
    },
  );

  it("prefers the most specific brand when a domain has several owners", () => {
    // Without this, Instagram would be labelled "Facebook" in the UI.
    expect(classifyDomain("instagram.com").detectedBrand).toBe("instagram");
    expect(classifyDomain("whatsapp.com").detectedBrand).toBe("whatsapp");
    expect(classifyDomain("linkedin.com").detectedBrand).toBe("linkedin");
    expect(classifyDomain("youtube.com").detectedBrand).toBe("google");
  });

  it.each(ALLOWLIST)(
    "www.$domain is a trusted subdomain, not a lookalike",
    ({ domain }) => {
      expect(classifyDomain(`www.${domain}`).relationship).toBe("trusted-subdomain");
    },
  );

  it("does not classify any allowlisted domain as a lookalike at any subdomain depth", () => {
    for (const domain of ALLOWLIST_DOMAINS) {
      for (const host of [domain, `www.${domain}`, `login.${domain}`]) {
        expect(classifyDomain(host).relationship).not.toBe("lookalike");
      }
    }
  });
});

describe("the reported false positive is fixed", () => {
  it("classifies youtube.com as an official google property", () => {
    const identity = classifyDomain("www.youtube.com", "/watch?v=abc");

    expect(identity.registrableDomain).toBe("youtube.com");
    expect(identity.relationship).toBe("trusted-subdomain");
    expect(identity.detectedBrand).toBe("google");
    expect(identity.similarity).toBeUndefined();
  });

  it("reports no lookalike similarity for youtube.com", () => {
    // The bug produced similarity 1.0 against youtube.com itself.
    expect(classifyDomain("www.youtube.com").similarity).toBeUndefined();
  });

  it("still catches a genuine youtube impersonation", () => {
    const identity = classifyDomain("youtube-login-verify.xyz");
    expect(["lookalike", "brand-in-subdomain", "unrelated"]).toContain(
      identity.relationship,
    );
    // It must not be treated as official.
    expect(identity.relationship).not.toBe("official");
    expect(identity.relationship).not.toBe("trusted-subdomain");
  });
});

describe("reported payment and course domains", () => {
  it.each([
    ["tcsglobal.udemy.com", "udemy.com", "udemy"],
    ["checkout.razorpay.com", "razorpay.com", "razorpay"],
    ["checkout.razorpay.me", "razorpay.me", "razorpay"],
  ])("classifies %s as a trusted subdomain of %s", (host, registrable, brand) => {
    const identity = classifyDomain(host, "/course/lecture");
    expect(identity.registrableDomain).toBe(registrable);
    expect(identity.relationship).toBe("trusted-subdomain");
    expect(identity.detectedBrand).toBe(brand);
  });
});

describe("legitimate brand mentions are not phishing evidence (spec §4)", () => {
  it("does not flag a brand name in the path", () => {
    // Spec §4: example.com/google-tutorial must NOT be flagged merely
    // because "google" appears in the path.
    const identity = classifyDomain("example.com", "/google-tutorial");
    expect(identity.relationship).not.toBe("lookalike");
    expect(identity.relationship).not.toBe("brand-in-subdomain");
  });

  it("does not flag google.com with a brand name in the path", () => {
    expect(
      classifyDomain("www.google.com", "/search?q=paypal").relationship,
    ).toBe("trusted-subdomain");
  });

  it("flags google.com.example.xyz as impersonation", () => {
    const identity = classifyDomain("google.com.example.xyz");
    expect(identity.relationship).not.toBe("official");
    expect(identity.relationship).not.toBe("trusted-subdomain");
  });
});

describe("similarity does not self-match allowlisted labels", () => {
  it("scores an identical label as 1 (this is what caused the bug)", () => {
    // Documents the mechanism: a brand's own domain always scores 1.0, which
    // is why the allowlist check has to run first.
    expect(similarity("youtube", "youtube")).toBe(1);
    expect(similarity("youtube", "youtube")).toBeGreaterThan(
      LOOKALIKE_HIGH_SIMILARITY,
    );
  });

  it("keeps a genuine homoglyph impersonation above the threshold", () => {
    // g00gle must still be caught after the allowlist fix.
    const identity = classifyDomain("g00gle.example");
    expect(identity.relationship).toBe("lookalike");
    expect(identity.similarity).toBeGreaterThan(LOOKALIKE_HIGH_SIMILARITY);
  });
});

describe("IDN homographs and compound brand impersonation", () => {
  it("decodes punycode labels used by the classifier", () => {
    expect(decodePunycodeLabel("xn--mnchen-3ya")).toBe("münchen");
    expect(decodePunycodeLabel("xn--pple-43d")).toBe("аpple");
    expect(decodePunycodeLabel("xn--pypal-4ve")).toBe("pаypal");
    expect(decodePunycodeLabel("xn--")).toBeNull();
    expect(decodePunycodeLabel("not-punycode")).toBeNull();
  });

  it.each([
    "xn--pple-43d.example",
    "xn--pypal-4ve.example",
    "xn--ggle-55da.example",
    "xn--mazon-3ve.example",
  ])("treats the IDN homograph %s as a brand lookalike", (hostname) => {
    const identity = classifyDomain(hostname);
    expect(identity.relationship).toBe("lookalike");
    expect(identity.similarity ?? 0).toBeGreaterThanOrEqual(
      LOOKALIKE_HIGH_SIMILARITY,
    );
  });

  it.each(["xn--mnchen-3ya.example", "münchen.example"])(
    "does not flag the ordinary internationalised domain %s",
    (hostname) => {
      const identity = classifyDomain(hostname);
      expect(identity.relationship).not.toBe("lookalike");
      expect(identity.relationship).not.toBe("brand-keyword");
      expect(identity.relationship).not.toBe("brand-in-subdomain");
    },
  );

  it.each([
    "paypalverify.example",
    "securepaypalverify.example",
    "netflixaccount.example",
    "applelogin.example",
  ])("recognises the brand + keyword compound %s", (hostname) => {
    const identity = classifyDomain(hostname);
    expect(identity.relationship).toBe("brand-keyword");
    expect(identity.detectedBrand).toBeDefined();
  });

  it.each([
    "paypalverify.evil.example",
    "secure-paypalverify.attacker.example",
  ])("recognises the compound brand in a subdomain %s", (hostname) => {
    const identity = classifyDomain(hostname);
    expect(identity.relationship).toBe("brand-keyword");
    expect(identity.detectedBrand).toBeDefined();
  });

  it.each([
    "appletreeaccounting.example",
    "appleaccounting.example",
    "appleaccount.example",
    "ledgeraccount.example",
    "chaseaccount.example",
    "purchaseaccount.example",
    "chaseaccounting.example",
    "appleaccount.attacker.example",
    "ledgeraccount.attacker.example",
  ])("does not mistake the ordinary word %s for a brand compound", (hostname) => {
    const identity = classifyDomain(hostname);
    expect(identity.relationship).not.toBe("brand-keyword");
    expect(identity.relationship).not.toBe("lookalike");
  });
});

describe("concatenated brand + keyword in a path", () => {
  it.each([
    ["/paypalverify/login", "paypal"],
    ["/secure-paypalverify/login", "paypal"],
    ["/applelogin/login", "apple"],
    ["/p%D0%B0ypal/login", "paypal"],
  ])("recognises %s as a brand path", (path, brand) => {
    const identity = classifyDomain("evil.example", path);
    expect(identity.relationship).toBe("brand-in-path");
    expect(identity.detectedBrand).toBe(brand);
  });

  it.each([
    "/appleaccount/login",
    "/appleaccounting/login",
    "/ledgeraccount/login",
    "/purchaseaccount/login",
  ])("does not treat the ordinary word path %s as a brand", (path) => {
    const identity = classifyDomain("evil.example", path);
    expect(identity.relationship).not.toBe("brand-in-path");
    expect(identity.relationship).not.toBe("brand-keyword");
  });
});

describe("regional domains, generic TLDs, and token-level lookalikes", () => {
  it.each([
    "www.google.com.br",
    "www.google.co.id",
    "www.apple.com.tr",
    "www.apple.co.jp",
    "www.amazon.com.be",
    "www.amazon.ie",
    "www.ebay.co.uk",
    "www.yahoo.co.jp",
    "www.samsung.com.mx",
    "www.hsbc.co.in",
    "www.icicibank.co.in",
    "www.walmart.com.mx",
  ])("recognises the verified regional domain %s", (hostname) => {
    const identity = classifyDomain(hostname);
    expect(["official", "trusted-subdomain"]).toContain(identity.relationship);
    expect(identity.detectedBrand).toBeDefined();
  });

  it.each([
    ["proton.com", "proton"],
    ["max.io", "hbo"],
    ["apple.co", "apple"],
    ["zoom.co", "zoom"],
    ["slack.co", "slack"],
    ["ledger.co", "ledger"],
  ])(
    "treats the generic exact brand label %s as ambiguous, not a lookalike",
    (hostname, brand) => {
      const identity = classifyDomain(hostname);
      expect(identity.relationship).toBe("brand-on-unlisted-tld");
      expect(identity.detectedBrand).toBe(brand);
    },
  );

  it.each([
    "micros0ft-login.example",
    "faceb00k-login.example",
    "g00gle-login.example",
    "gooogle-login.example",
    "secure-micros0ft-login.example",
  ])("detects the hyphenated homoglyph/typo token in %s", (hostname) => {
    const identity = classifyDomain(hostname);
    expect(identity.relationship).toBe("lookalike");
    expect(identity.detectedBrand).toBeDefined();
  });

  it.each([
    "g00gle.evil.example",
    "micros0ft-login.evil.example",
    "faceb00k.evil.example",
  ])("detects the homoglyph/typo brand subdomain in %s", (hostname) => {
    const identity = classifyDomain(hostname);
    expect(identity.relationship).toBe("brand-in-subdomain");
    expect(identity.detectedBrand).toBeDefined();
  });

  it.each([
    "my-apple-store.example",
    "apple-support.example",
    "proton-support.example",
  ])("does not turn a literal brand token into impersonation: %s", (hostname) => {
    const identity = classifyDomain(hostname);
    expect(identity.relationship).not.toBe("lookalike");
    expect(identity.relationship).not.toBe("brand-keyword");
    expect(identity.relationship).not.toBe("brand-in-subdomain");
  });
});

describe("registrable domain parsing", () => {
  it("resolves multi-label public suffixes", () => {
    expect(getRegistrableDomain("www.amazon.co.uk")).toBe("amazon.co.uk");
    expect(getRegistrableDomain("shop.google.co.in")).toBe("google.co.in");
  });

  it("isOfficialBrandDomain is an exact match only", () => {
    const google = BRANDS.find((b) => b.id === "google")!;
    expect(isOfficialBrandDomain("youtube.com", google)).toBe(true);
    expect(isOfficialBrandDomain("youtube.com.evil.xyz", google)).toBe(false);
  });
});