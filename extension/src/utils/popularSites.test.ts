import { describe, expect, it } from "vitest";
import { classifyDomain } from "@/utils/domainIdentity";
import {
  applyPopularity,
  classifyDomainForScan,
  isPopularDomain,
} from "@/utils/popularSites";
import { isOffDomainFormAction } from "@/utils/trustedServices";
import { deriveVerdict } from "@/services/scanner/correlationEngine";

describe("popular sites", () => {
  it("recognises established domains and rejects user-content hosts", () => {
    expect(isPopularDomain("chatgpt.com")).toBe(true);
    expect(isPopularDomain("claude.ai")).toBe(true);
    expect(isPopularDomain("weebly.com")).toBe(false);
    expect(isPopularDomain("totally-unknown-site-1234.example")).toBe(false);
    expect(isPopularDomain(null)).toBe(false);
  });

  it("neutralises name-based brand matches on established domains only", () => {
    const raw = classifyDomain("www.paypay.ne.jp");
    expect(raw.relationship).not.toBe("unrelated");
    expect(applyPopularity(raw).relationship).toBe("unrelated");
    expect(classifyDomainForScan("paypa1.com").relationship).toBe("lookalike");
    expect(classifyDomainForScan("paypal.com").relationship).toBe("official");
  });

  it("does not treat logins between two established domains as off-domain", () => {
    expect(isOffDomainFormAction("https://twitter.com", "x.com")).toBe(false);
    expect(isOffDomainFormAction("https://collector.example", "x.com")).toBe(true);
  });

  it("keeps weak heuristics from escalating an established domain", () => {
    const factorIds = ["url-suspicious-tld", "page-login-form"];
    const base = {
      score: 80,
      pageAnalyzed: true,
      factorIds,
      url: "https://abc.xyz/login",
    };
    expect(deriveVerdict(base)).toBe("SUSPICIOUS");
    expect(deriveVerdict({ ...base, popularDomain: true })).toBe("LOW_RISK");
  });

  it("still escalates hard evidence on an established domain", () => {
    expect(
      deriveVerdict({
        score: 60,
        pageAnalyzed: true,
        factorIds: ["page-cross-origin-credentials", "page-login-form"],
        popularDomain: true,
      }),
    ).toBe("HIGH_RISK");
    expect(
      deriveVerdict({
        score: 95,
        pageAnalyzed: true,
        factorIds: [],
        popularDomain: true,
        ai: { riskLevel: "critical", confidence: 99 },
      }),
    ).toBe("LOW_RISK");
  });
});
