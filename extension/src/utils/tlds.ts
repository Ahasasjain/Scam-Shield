/**
 * TLD risk labels shared by URL parsing and domain-identity classification.
 *
 * Kept in its own module so `domainIdentity.ts` can use the same list without
 * importing `url.ts` (which would create a cycle: url.ts already imports
 * `getRegistrableDomain` from domainIdentity.ts).
 *
 * This is a weak signal, not a blocklist. It is listed here only so the
 * lookalike classifier can distinguish a brand's exact label on a normal
 * ccTLD (google.co.jp) from the same label on a TLD with a much higher abuse
 * rate (paypal.xyz).
 */
const SUSPICIOUS_TLDS = new Set([
  "zip",
  "mov",
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "top",
  "xyz",
  "club",
  "loan",
  "work",
  "click",
  "link",
  "fit",
  "rest",
  "cam",
  "quest",
  "cfd",
  "sbs",
]);

export function isSuspiciousTld(tld: string): boolean {
  return SUSPICIOUS_TLDS.has(tld.toLowerCase());
}
