/**
 * URL parsing and classification helpers used by the rule engine.
 * Pure functions — no Chrome APIs — so they are trivially testable.
 *
 * Brand/impersonation logic has moved to `domainIdentity.ts`, which uses
 * the Public Suffix List and a brand registry. This module keeps only
 * structural URL parsing.
 */

import { getRegistrableDomain } from "@/utils/domainIdentity";
import { isSuspiciousTld } from "@/utils/tlds";

export { isSuspiciousTld } from "@/utils/tlds";

const URL_SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "ow.ly",
  "is.gd",
  "buff.ly",
  "cutt.ly",
  "rb.gy",
]);

/** Well-known brand keywords — used only for path-based weak signals now. */
const BRAND_KEYWORDS = [
  "paypal",
  "google",
  "facebook",
  "microsoft",
  "apple",
  "amazon",
  "netflix",
  "instagram",
  "whatsapp",
  "linkedin",
  "wellsfargo",
  "chase",
  "hsbc",
  "sbi",
  "hdfcbank",
  "icicibank",
  "axisbank",
  "coinbase",
  "binance",
  "steamcommunity",
];

const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export interface ParsedUrlInfo {
  valid: true;
  href: string;
  protocol: string;
  hostname: string;
  registrableDomain: string;
  isHttps: boolean;
  isIpHost: boolean;
  /**
   * RFC1918 / loopback / link-local / CGNAT literal. A raw IP is a meaningful
   * phishing signal on the public internet, but `http://192.168.1.1` is the
   * normal way to reach a home router's admin page.
   */
  isPrivateIpHost: boolean;
  urlLength: number;
  subdomainDepth: number;
  hyphenCount: number;
  hasPunycode: boolean;
  tld: string;
  pathLength: number;
  suspiciousTld: boolean;
}

function isPrivateIpv4(hostname: string): boolean {
  const match = IPV4_PATTERN.exec(hostname);
  if (!match) return false;
  const octets = match.slice(1).map(Number);
  const [a, b] = octets;
  if (octets.some((octet) => octet > 255)) return false;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b !== undefined && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b !== undefined && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19))
  );
}

function isPrivateIpv6(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (host === "::" || host === "::1") return true;
  return (
    host.startsWith("fc") ||
    host.startsWith("fd") ||
    host.startsWith("fe8") ||
    host.startsWith("fe9") ||
    host.startsWith("fea") ||
    host.startsWith("feb")
  );
}

export type ParsedUrl = ParsedUrlInfo | { valid: false; reason: string };

export function parseUrl(rawUrl: string): ParsedUrl {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return { valid: false, reason: "Malformed URL" };
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { valid: false, reason: `Unsupported protocol: ${url.protocol}` };
  }

  const hostname = url.hostname.toLowerCase();
  // IPv4 literals match the dotted-quad pattern; IPv6 literals (brackets are
  // already stripped by URL.hostname) contain colons. Both evade domain
  // reputation and must hit the url-ip-host rule instead of being parsed as
  // ordinary domains.
  const isIpHost = IPV4_PATTERN.test(hostname) || hostname.includes(":");
  const isPrivateIpHost = isIpHost
    ? isPrivateIpv4(hostname) || isPrivateIpv6(hostname)
    : false;
  const parts = hostname.split(".");
  const tld = parts.length > 1 ? (parts.at(-1) ?? "") : "";
  const registrableDomain = getRegistrableDomain(hostname) ?? hostname;

  return {
    valid: true,
    href: url.href,
    protocol: url.protocol.replace(":", ""),
    hostname,
    registrableDomain,
    isHttps: url.protocol === "https:",
    isIpHost,
    isPrivateIpHost,
    urlLength: url.href.length,
    subdomainDepth: Math.max(0, parts.length - 2),
    // Hyphens inside an IDN's punycode label are encoding syntax, not
    // evidence of a hyphen-stuffed phishing hostname.
    hyphenCount: (
      hostname
        .split(".")
        .filter((label) => !label.startsWith("xn--"))
        .join(".")
        .match(/-/g) ?? []
    ).length,
    hasPunycode: hostname.includes("xn--"),
    tld,
    pathLength: url.pathname.length,
    suspiciousTld: isSuspiciousTld(tld),
  };
}

export function isUrlShortener(hostname: string): boolean {
  return URL_SHORTENERS.has(hostname.toLowerCase());
}

/**
 * Path prefixes that commonly contain an article, tutorial, help page, or
 * documentation quoting a brand or security warning. Used to keep legitimate
 * editorial content from being treated as the page's own claim.
 */
export function isEditorialPath(rawUrl: string | undefined): boolean {
  if (!rawUrl) return false;
  try {
    const pathname = new URL(rawUrl).pathname.toLowerCase();
    const editorialSegment =
      /\/(blog|news|article|articles|learn|docs|documentation|help|support|security|wiki|guide|guides|knowledge|resources|tutorial|tutorials|faq|answers|forum|forums|community|discussion|discussions)(\/|$)/;
    // Tutorial slugs often hyphenate the marker (`paypal-how-to-login`)
    // instead of using it as a standalone path segment. Only these clearly
    // editorial words get the looser hyphen-boundary match; words such as
    // "security" must stay path-delimited so `/security-alert` is still
    // treated as a scareware page, not an article.
    const tutorialSlug =
      /(?:^|[/_-])(how-to|howto|tutorial|tutorials)(?:[/_-]|$)/;
    return editorialSegment.test(pathname) || tutorialSlug.test(pathname);
  } catch {
    return false;
  }
}

export function hasExcessiveEncoding(url: string): boolean {
  const encoded = url.match(/%[0-9a-fA-F]{2}/g);
  return (encoded?.length ?? 0) >= 5;
}

export function containsBrandKeyword(text: string): boolean {
  const lower = text.toLowerCase();
  return BRAND_KEYWORDS.some((brand) => lower.includes(brand));
}

export function isChromeInternalUrl(url: string): boolean {
  return /^(chrome|edge|about|chrome-extension|devtools|view-source):/i.test(url);
}
