import type { RiskVerdict } from "@shared/index";
import { runRuleEngine } from "@/services/scanner";
import {
  alignScoreWithVerdict,
  deriveVerdict,
  evaluateCorrelations,
} from "@/services/scanner/correlationEngine";
import type { ScanContext } from "@/services/scanner/ruleEngine";
import { classifyDomainForScan, isPopularDomain } from "@/utils/popularSites";
import { calculateScore } from "@/utils/scoring";
import { parseUrl } from "@/utils/url";

export interface OfflineScanResult {
  verdict: RiskVerdict;
  score: number;
  factorIds: string[];
}

/**
 * The deterministic part of the background pipeline with no network: URL,
 * domain identity, popularity and (optionally) page signals. Used by the
 * accuracy evaluation so it measures exactly the shipped rules.
 */
export function scanOffline(
  url: string,
  pageSignals?: ScanContext["pageSignals"],
): OfflineScanResult | null {
  const parsed = parseUrl(url);
  if (!parsed.valid) return null;
  const domainIdentity = classifyDomainForScan(parsed.hostname, new URL(url).pathname);
  const context: ScanContext = {
    url,
    urlSignals: parsed,
    domainIdentity,
    ...(pageSignals ? { pageSignals } : {}),
  };
  const { factors } = runRuleEngine(context);
  const popularDomain = isPopularDomain(domainIdentity.registrableDomain);
  const correlations = evaluateCorrelations(factors, { domainIdentity, url, popularDomain });
  const { score } = calculateScore(factors, [], { domainIdentity, url, popularDomain });
  const factorIds = [...factors, ...correlations].map((f) => f.id);
  const verdict = deriveVerdict({
    score,
    domainIdentity,
    pageAnalyzed: pageSignals !== undefined,
    factorIds,
    url,
    popularDomain,
  });
  return { verdict, score: alignScoreWithVerdict(score, verdict), factorIds };
}
