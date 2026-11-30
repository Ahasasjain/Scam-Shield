import { POPULAR_SITES } from "@/data/popularSites.generated";
import { classifyDomain, type DomainIdentity } from "@/utils/domainIdentity";

let popular: ReadonlySet<string> | null = null;

function popularSet(): ReadonlySet<string> {
  popular ??= new Set(POPULAR_SITES.split("\n"));
  return popular;
}

/**
 * True when the registrable domain is in the bundled Tranco top list.
 *
 * Popularity is evidence of an established site, not of safety: it is used
 * only to stop WEAK heuristics (odd TLD, brand-like name, generic pressure
 * text) from flagging well-known sites. Threat-list matches, off-domain
 * credential submission, fake warnings and HTTP passwords still apply.
 */
export function isPopularDomain(registrableDomain: string | null | undefined): boolean {
  if (!registrableDomain) return false;
  return popularSet().has(registrableDomain.toLowerCase());
}

const NAME_BASED_RELATIONSHIPS: ReadonlySet<DomainIdentity["relationship"]> = new Set([
  "lookalike",
  "brand-keyword",
  "brand-on-unlisted-tld",
  "brand-in-subdomain",
  "brand-in-path",
]);

/**
 * A top-10k domain that merely resembles a brand by name (paypay.ne.jp vs
 * PayPal, a subdomain the site owner created) is a different established
 * business, not an impersonation. Official/trusted relationships are kept.
 */
export function applyPopularity(identity: DomainIdentity): DomainIdentity {
  if (!NAME_BASED_RELATIONSHIPS.has(identity.relationship)) return identity;
  if (!isPopularDomain(identity.registrableDomain)) return identity;
  return {
    hostname: identity.hostname,
    registrableDomain: identity.registrableDomain,
    publicSuffix: identity.publicSuffix,
    organizationDomain: identity.organizationDomain,
    relationship: "unrelated",
  };
}

/** classifyDomain() plus the popularity correction — what the scan pipeline uses. */
export function classifyDomainForScan(hostname: string, pathname = ""): DomainIdentity {
  return applyPopularity(classifyDomain(hostname, pathname));
}
