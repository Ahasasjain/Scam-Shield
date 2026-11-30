import type { DetectionRule } from "./ruleEngine";
import {
  LOOKALIKE_HIGH_SIMILARITY,
  LOOKALIKE_MODERATE_SIMILARITY,
  findBrandByName,
  findCompoundBrandInLabel,
  normalizeConfusableText,
  type DomainIdentity,
} from "@/utils/domainIdentity";
import { isEditorialPath } from "@/utils/url";

/**
 * URL-based detection rules (see docs/rule-engine.md §4.1).
 *
 * Design principles:
 * - Brand/impersonation findings come from the DomainIdentity classifier,
 *   never from "hostname contains brand string".
 * - Weak structural signals are supporting evidence only (§9) — small points.
 * - Official/trusted domains suppress ONLY brand-impersonation rules (§5);
 *   they do not suppress HTTPS/page/redirect findings.
 */

function identityOf(context: {
  domainIdentity?: DomainIdentity;
}): DomainIdentity | null {
  return context.domainIdentity ?? null;
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/** Credential/account terms that make a brand-in-path mention meaningful. */
const CREDENTIAL_PATH_PATTERN =
  /(?:^|[-_/])(?:login|signin|sign-in|verify|verification|secure|account|update|billing|recover|unlock|confirm|password|credential)(?:[-_/]|$)/i;

/**
 * Words that mark an editorial/help path even when they are joined to the
 * brand or credential term by a hyphen (`/paypal-login-help`,
 * `/paypal-how-to-login`). Kept local to the brand-path rule so the global
 * scareware exemption does not become trivially bypassable.
 */
const PATH_EDITORIAL_TOKEN =
  /(?:^|[-_])(help|support|faq|guide|tutorial|tutorials|how-to|howto)(?:[-_]|$)/;

/** Exact path segments that indicate an authentication flow. */
const AUTH_PATH_SEGMENTS: ReadonlySet<string> = new Set([
  "login",
  "signin",
  "sign-in",
  "verify",
  "verification",
  "secure",
  "account",
  "auth",
  "update",
  "billing",
  "recover",
  "unlock",
  "confirm",
  "password",
  "credential",
  "id",
  "otp",
  "2fa",
  "mfa",
  "kyc",
]);

function isCredentialSegment(segment: string): boolean {
  if (PATH_EDITORIAL_TOKEN.test(segment)) return false;
  if (AUTH_PATH_SEGMENTS.has(segment)) return true;
  // Accept an auth-first compound such as `verify-account` or `id-verify`,
  // but not an article slug such as `how-to-login`.
  const firstToken = segment.split(/[-_.]/)[0] ?? "";
  return AUTH_PATH_SEGMENTS.has(firstToken);
}

/**
 * The classic `https://brand.example@attacker.example/` deception: the real
 * host is after the @, but the visible URL text still contains the brand.
 * Basic-auth usernames are the only legitimate source of this shape, and a
 * brand name there on an unrelated domain has no normal consumer use case.
 */
function brandInUserInfo(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (!parsed.username) return null;
    const username = normalizeConfusableText(safeDecode(parsed.username));
    // A bare brand as a basic-auth username (`apple:password@host`) is a
    // plausible internal service. The deceptive shape users actually see in
    // links is domain-like: `paypal.com@attacker.example`. Email-style
    // usernames (`user@apple.com:password@host`) are also common basic auth.
    if (!username.includes(".") || username.includes("@")) return null;
    return findBrandByName(username)?.id ?? null;
  } catch {
    return null;
  }
}

interface HostSafetySignals {
  hostname: string;
  isPrivateIpHost?: boolean;
  isIpHost?: boolean;
}

function isLocalHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return (
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal")
  );
}

/**
 * Brand name plus a credential-path term on an unrelated domain
 * (`/paypal/login`, `/apple-id/verify`). Editorial paths are excluded because
 * security articles and help pages legitimately contain both strings.
 */
function brandInSensitivePath(
  url: string,
  identity: DomainIdentity | null,
  hostSignals?: HostSafetySignals,
): string | null {
  // A raw public IP has no brand relationship of its own, so its path is checked directly.
  const publicIp =
    hostSignals?.isIpHost === true && hostSignals.isPrivateIpHost !== true;
  if (
    !identity ||
    (!publicIp &&
      (identity.relationship !== "brand-in-path" ||
        identity.detectedBrand === undefined)) ||
    isEditorialPath(url) ||
    hostSignals?.isPrivateIpHost === true ||
    (hostSignals !== undefined && isLocalHostname(hostSignals.hostname))
  ) {
    return null;
  }
  try {
    const pathname = safeDecode(new URL(url).pathname);
    const segments = pathname
      .split("/")
      .filter((segment) => segment.length > 0)
      .map((segment) => normalizeConfusableText(segment));
    if (segments.length === 0) return null;
    if (segments.slice(0, 3).some((segment) => PATH_EDITORIAL_TOKEN.test(segment))) {
      return null;
    }

    // Only look at the beginning of the path. Phishing URLs put the brand in
    // the first segment (`/paypal/login`) or immediately after an auth segment
    // (`/secure/paypal/login`). Article slugs put it later
    // (`/@user/paypal-login`) and are intentionally not escalated.
    const brandLimit = Math.min(segments.length, 3);
    let brandIndex = -1;
    let brandDefinition: ReturnType<typeof findBrandByName> = null;
    for (let index = 0; index < brandLimit; index += 1) {
      const segment = segments[index] ?? "";
      const definition = findBrandByName(segment) ?? findCompoundBrandInLabel(segment);
      if (definition) {
        brandIndex = index;
        brandDefinition = definition;
        break;
      }
    }
    if (brandIndex === -1 || !brandDefinition) return null;

    const brandAtStart = brandIndex === 0;
    const brandAfterAuth =
      brandIndex > 0 &&
      segments.slice(0, brandIndex).every((segment) => isCredentialSegment(segment));
    if (!brandAtStart && !brandAfterAuth) return null;

    const brandSegment = segments[brandIndex] ?? "";
    const brandName =
      brandDefinition.names.find((name) => brandSegment.includes(name)) ?? "";
    const beforeBrand = brandName
      ? brandSegment.slice(0, brandSegment.indexOf(brandName))
      : "";
    const prefixToken = beforeBrand.replace(/[-_]+$/, "");
    const brandAtSegmentStart =
      beforeBrand === "" ||
      (/[-_]$/.test(beforeBrand) && isCredentialSegment(prefixToken));
    if (!brandAtSegmentStart) return null;

    const nextSegment = segments[brandIndex + 1];
    const followingSegment = segments[brandIndex + 2];
    const brandAndKeywordInSameSegment = CREDENTIAL_PATH_PATTERN.test(brandSegment);
    const followedByCredential =
      (nextSegment !== undefined && isCredentialSegment(nextSegment)) ||
      (followingSegment !== undefined && isCredentialSegment(followingSegment));

    if (brandAndKeywordInSameSegment || followedByCredential || brandAfterAuth) {
      return identity.detectedBrand ?? brandDefinition.id;
    }
    return null;
  } catch {
    return null;
  }
}

export const urlRules: DetectionRule[] = [
  {
    id: "url-explicit-phishing-name",
    name: "Domain uses a phishing-related name",
    description:
      "The registrable domain contains an explicit phishing, scam, malware, or credential-theft term. This is a warning, not proof by itself.",
    severity: "high",
    points: 22,
    category: "url",
    evaluate: ({ urlSignals, domainIdentity }) => ({
      matched:
        domainIdentity?.relationship === "unrelated" &&
        /(^|[-.])(phishing|scam|malware|credential|steal)([-.]|$)/i.test(
          urlSignals.registrableDomain,
        ),
      explanation: `Registrable domain is ${urlSignals.registrableDomain}.`,
    }),
  },
  // ------------------------------------------------------------------
  // §9 — weak structural evidence. Small points; never decisive alone.
  // ------------------------------------------------------------------
  {
    id: "url-excessive-length",
    name: "Excessive URL length",
    description:
      "Very long URLs can hide the real destination. Weak signal on its own; ordinary course, search, and checkout URLs are routinely this long.",
    severity: "low",
    points: 2,
    category: "url",
    evaluate: ({ urlSignals }) => ({
      // 120 characters is routine for a course slug, a search result, or a
      // checkout return URL. Keep this for genuinely exceptional lengths so
      // it cannot become a false-positive tax on normal sites.
      matched: urlSignals.urlLength > 200,
      explanation: `URL is ${urlSignals.urlLength} characters long.`,
    }),
  },
  {
    id: "url-ip-host",
    name: "IP address instead of domain",
    description:
      "Legitimate services almost never serve logins or payments directly from a raw IP address.",
    severity: "high",
    points: 18,
    category: "url",
    evaluate: ({ urlSignals }) => ({
      matched: urlSignals.isIpHost && !urlSignals.isPrivateIpHost,
      explanation:
        urlSignals.isIpHost && !urlSignals.isPrivateIpHost
          ? `Host is a raw public IP address (${urlSignals.hostname}).`
          : undefined,
    }),
  },
  {
    id: "url-suspicious-tld",
    name: "Uncommon TLD frequently abused",
    description:
      "This top-level domain appears in phishing campaigns more often than average. Weak signal alone — meaningful mainly in combination with other indicators.",
    severity: "low",
    points: 3,
    category: "url",
    evaluate: ({ urlSignals }) => ({
      matched: !urlSignals.isIpHost && urlSignals.suspiciousTld === true,
      explanation: `Domain uses the .${urlSignals.tld} TLD.`,
    }),
  },
  {
    id: "url-punycode",
    name: "Punycode domain",
    description:
      "Punycode (xn--) can render lookalike characters that visually imitate trusted domains, but it is also the normal encoding for legitimate internationalized domains. Weak supporting evidence only.",
    severity: "low",
    points: 3,
    category: "url",
    evaluate: ({ urlSignals }) => ({
      matched: urlSignals.hasPunycode,
      explanation: `Hostname contains punycode encoding (${urlSignals.hostname}).`,
    }),
  },
  {
    id: "url-nested-subdomains",
    name: "Multiple nested subdomains",
    description:
      "Deeply nested subdomains can disguise the true registrable domain. Only meaningful when combined with brand keywords on unrelated domains.",
    severity: "low",
    points: 3,
    category: "url",
    evaluate: ({ urlSignals, domainIdentity }) => ({
      matched:
        urlSignals.subdomainDepth >= 3 &&
        domainIdentity?.relationship !== "official" &&
        domainIdentity?.relationship !== "trusted-subdomain",
      explanation: `Hostname has ${urlSignals.subdomainDepth} subdomain levels.`,
    }),
  },
  {
    id: "url-hyphen-overload",
    name: "Excessive hyphens in domain",
    description:
      "Many hyphens are typical of throwaway phishing domains built to read like real ones.",
    severity: "low",
    points: 2,
    category: "url",
    evaluate: ({ urlSignals }) => ({
      matched: urlSignals.hyphenCount >= 3,
      explanation: `Hostname contains ${urlSignals.hyphenCount} hyphens.`,
    }),
  },
  {
    id: "url-encoded-chars",
    name: "URL encoding abuse",
    description: "Heavy percent-encoding can hide the real destination of a link.",
    severity: "low",
    points: 3,
    category: "url",
    evaluate: ({ url }) => ({
      matched: hasHeavyEncoding(url),
      explanation: "URL contains heavy percent-encoding.",
    }),
  },

  // ------------------------------------------------------------------
  // §6 — brand impersonation via the classifier. Strong evidence.
  // ------------------------------------------------------------------
  {
    id: "url-brand-in-subdomain",
    name: "Brand name in unrelated subdomain",
    description:
      "The hostname places a well-known brand in a subdomain of an unrelated registrable domain — the classic 'google.login.attacker.example' pattern used to trick users into trusting the page.",
    severity: "high",
    points: 22,
    category: "url",
    evaluate: (ctx) => {
      const id = identityOf(ctx);
      const matched = id?.relationship === "brand-in-subdomain";
      return {
        matched,
        explanation: matched
          ? `"${id?.detectedBrand}" appears in the subdomain of an unrelated domain (${id?.registrableDomain}).`
          : undefined,
      };
    },
  },
  {
    id: "url-lookalike-domain",
    name: "Lookalike domain",
    description:
      "The registrable domain closely resembles a well-known brand's official domain after character-substitution normalization.",
    severity: "high",
    points: 24,
    category: "url",
    evaluate: (ctx) => {
      const id = identityOf(ctx);
      const similarity = id?.similarity ?? 0;
      // Tiered with url-lookalike-domain-strong below: a near-identical
      // domain must produce ONE impersonation finding, not two for the same
      // underlying signal (spec §10 no-double-counting).
      const matched =
        id?.relationship === "lookalike" &&
        similarity >= LOOKALIKE_MODERATE_SIMILARITY &&
        similarity < LOOKALIKE_HIGH_SIMILARITY;
      return {
        matched,
        explanation: matched
          ? `${id?.registrableDomain} resembles ${id?.matchedOfficialDomain} (similarity ${(100 * (id?.similarity ?? 0)).toFixed(0)}%).`
          : undefined,
      };
    },
  },
  {
    id: "url-lookalike-domain-strong",
    name: "Near-exact lookalike domain",
    description:
      "The registrable domain is nearly identical to a well-known brand's official domain — very strong impersonation evidence.",
    severity: "critical",
    points: 30,
    category: "url",
    evaluate: (ctx) => {
      const id = identityOf(ctx);
      const matched =
        id?.relationship === "lookalike" &&
        (id.similarity ?? 0) >= LOOKALIKE_HIGH_SIMILARITY;
      return {
        matched,
        explanation: matched
          ? `${id?.registrableDomain} is near-identical to ${id?.matchedOfficialDomain} (${(100 * (id?.similarity ?? 0)).toFixed(0)}% similar).`
          : undefined,
      };
    },
  },
  {
    id: "url-brand-on-unlisted-tld",
    name: "Brand name on an unverified top-level domain",
    description:
      "A brand's exact name appears on a top-level domain that is not in the verified official list. Regional brand domains are common, so this is supporting evidence unless the page collects credentials or the TLD itself is high-abuse.",
    severity: "medium",
    points: 10,
    category: "url",
    evaluate: (ctx) => {
      const id = identityOf(ctx);
      const matched = id?.relationship === "brand-on-unlisted-tld";
      return {
        matched,
        explanation: matched
          ? `${id?.registrableDomain} uses the brand "${id?.detectedBrand}" on an unverified top-level domain.`
          : undefined,
      };
    },
  },
  {
    id: "url-brand-keyword-domain",
    name: "Brand name combined with a phishing term",
    description:
      "A well-known brand is concatenated with a credential or account term (for example paypalverify) on a domain that is not the brand's official domain. Escalates when the page asks for credentials.",
    severity: "high",
    points: 18,
    category: "url",
    evaluate: (ctx) => {
      const id = identityOf(ctx);
      const matched = id?.relationship === "brand-keyword";
      return {
        matched,
        explanation: matched
          ? `${id?.registrableDomain} combines the brand "${id?.detectedBrand}" with a phishing term.`
          : undefined,
      };
    },
  },
  {
    id: "url-brand-in-userinfo",
    name: "Brand name in URL credentials",
    description:
      "The URL embeds a brand name before an @ sign. Browsers connect to the host AFTER the @, so this is a classic way to make a malicious link look like the brand.",
    severity: "critical",
    points: 28,
    category: "url",
    evaluate: (ctx) => {
      const id = identityOf(ctx);
      if (
        id?.relationship === "official" ||
        id?.relationship === "trusted-subdomain" ||
        ctx.urlSignals.isPrivateIpHost ||
        ctx.urlSignals.hostname === "localhost" ||
        ctx.urlSignals.hostname.endsWith(".local") ||
        ctx.urlSignals.hostname.endsWith(".internal")
      ) {
        return { matched: false };
      }
      const brand = brandInUserInfo(ctx.url);
      return {
        matched: brand !== null,
        explanation:
          brand !== null
            ? `URL userinfo references "${brand}" but the real host is ${id?.hostname ?? "a different domain"}.`
            : undefined,
      };
    },
  },

  // ------------------------------------------------------------------
  // §8 — brand-in-path is weak on its own, but a brand plus a credential
  // path term on an unrelated domain is the classic phishing URL shape.
  // ------------------------------------------------------------------
  {
    id: "url-brand-in-path",
    name: "Brand keyword in URL path",
    description:
      "A brand name appears in the path of an unrelated domain. Common and usually harmless — meaningful only alongside other indicators.",
    severity: "low",
    points: 2,
    category: "url",
    evaluate: (ctx) => {
      const id = identityOf(ctx);
      if (!id || id.detectedBrand === undefined) {
        return { matched: false };
      }
      const weaker =
        id.relationship !== "official" &&
        id.relationship !== "trusted-subdomain" &&
        id.relationship !== "brand-in-subdomain" &&
        id.relationship !== "lookalike" &&
        id.relationship !== "brand-keyword" &&
        id.relationship !== "brand-on-unlisted-tld";
      // Do not double-count the same path mention when the strong
      // brand + credential-path rule below already explains it.
      const sensitivePath = brandInSensitivePath(ctx.url, id, ctx.urlSignals) !== null;
      return {
        matched: weaker && ctx.url.length > 40 && !sensitivePath,
        explanation: weaker
          ? `Path references "${id.detectedBrand}" on an unrelated domain.`
          : undefined,
      };
    },
  },
  {
    id: "url-brand-in-sensitive-path",
    name: "Brand name on a credential path",
    description:
      "An unrelated domain uses a well-known brand together with a login, verify, account, or secure path. On an editorial page this is legitimate; elsewhere it is a common phishing URL shape.",
    severity: "high",
    points: 22,
    category: "url",
    evaluate: (ctx) => {
      const brand = brandInSensitivePath(ctx.url, identityOf(ctx), ctx.urlSignals);
      return {
        matched: brand !== null,
        explanation:
          brand !== null
            ? `URL path combines the brand "${brand}" with a credential or account term.`
            : undefined,
      };
    },
  },
];

/** ≥5 percent-encoded sequences — kept here so url.ts stays parsing-only. */
function hasHeavyEncoding(url: string): boolean {
  return (url.match(/%[0-9a-fA-F]{2}/g)?.length ?? 0) >= 5;
}
