import type { PageContext } from "@shared/index";
import type { DomainIdentity } from "@/utils/domainIdentity";
import { isEditorialPath } from "@/utils/url";

/**
 * Descriptive page metadata collected by the content script.
 *
 * Kept LOCAL: it is shown in the UI and used to detect brand claims, but it is
 * never sent to the AI backend and never written to scan history. Titles can
 * contain personal data (an inbox title holds the account email), so the
 * content script redacts email addresses before they leave the page.
 */
export interface PageProfile {
  title: string | null;
  description: string | null;
  siteName: string | null;
  heading: string | null;
  language: string | null;
  ogType: string | null;
  structuredTypes: string[];
  wordCount: number;
  formCount: number;
  linkCount: number;
  imageCount: number;
  hasVideo: boolean;
  hasArticle: boolean;
  hasSearchInput: boolean;
  priceMentions: number;
  textExcerpt?: string | null;
  /** Hostnames of images, icons and stylesheets loaded from other origins. */
  resourceHosts?: string[];
}

export type PageCategory =
  | "sign-in"
  | "payment"
  | "product"
  | "shopping"
  | "video"
  | "article"
  | "profile"
  | "search"
  | "documentation"
  | "download"
  | "homepage"
  | "general";

const CATEGORY_LABELS: Record<PageCategory, string> = {
  "sign-in": "Sign-in page",
  payment: "Payment / checkout page",
  product: "Product page",
  shopping: "Online store",
  video: "Video page",
  article: "Article or blog post",
  profile: "Profile page",
  search: "Search results",
  documentation: "Documentation",
  download: "Download page",
  homepage: "Homepage",
  general: "Web page",
};

const CATEGORY_PHRASES: Record<PageCategory, string> = {
  "sign-in": "a sign-in page",
  payment: "a payment or checkout page",
  product: "a product page",
  shopping: "an online store page",
  video: "a video page",
  article: "an article or blog post",
  profile: "a profile page",
  search: "a search results page",
  documentation: "a documentation page",
  download: "a page offering file downloads",
  homepage: "the homepage",
  general: "a web page",
};

/** Minimal slice of the collected page signals this module needs. */
export interface ProfileSignals {
  hasLoginForm: boolean;
  hasPaymentForm: boolean;
  sensitiveKinds?: string[];
  suspiciousDownloadCount?: number;
  emailCredentialForms?: number;
}

const ASKS_FOR_LABELS: Record<string, string> = {
  password: "a password",
  otp: "a one-time code (OTP)",
  card: "card details",
  cvv: "a card security code",
  upi: "UPI payment details",
  banking: "banking details",
  personal: "personal ID details",
  contact: "contact details",
};

function hasType(types: string[], pattern: RegExp): boolean {
  return types.some((type) => pattern.test(type));
}

export function classifyPage(
  url: string,
  profile: PageProfile | null,
  signals: ProfileSignals | null,
): PageCategory {
  if (signals?.hasLoginForm) return "sign-in";
  if (signals?.hasPaymentForm) return "payment";

  let parsed: URL | null = null;
  try {
    parsed = new URL(url);
  } catch {
    parsed = null;
  }
  const path = parsed?.pathname.toLowerCase() ?? "";
  const hostname = parsed?.hostname.toLowerCase() ?? "";

  if (profile) {
    const types = profile.structuredTypes;
    const og = (profile.ogType ?? "").toLowerCase();
    if (hasType(types, /^product$/i) || og === "product" || og.startsWith("product."))
      return "product";
    if (hasType(types, /^videoobject$/i) || og.startsWith("video")) return "video";
    if (
      hasType(types, /^(newsarticle|article|blogposting|report|scholarlyarticle)$/i) ||
      og === "article" ||
      (profile.hasArticle && profile.wordCount >= 300)
    )
      return "article";
    if (hasType(types, /^profilepage$/i) || og === "profile") return "profile";
  }

  const query = parsed?.searchParams;
  if (
    /(^|\/)(search|results)(\/|$)/.test(path) ||
    (query && ["q", "query", "search_query", "k", "s"].some((key) => query.get(key)))
  )
    return "search";

  if (
    /(^|\/)(docs?|documentation|manual|reference|wiki|guide|guides|api)(\/|$)/.test(
      path,
    ) ||
    /^(docs|developer|developers|learn|wiki)\./.test(hostname)
  )
    return "documentation";

  if ((signals?.suspiciousDownloadCount ?? 0) > 0) return "download";
  if (profile && profile.priceMentions >= 3) return "shopping";
  if (path === "/" || path === "") return "homepage";
  if (profile?.hasVideo) return "video";
  return "general";
}

// ---------------------------------------------------------------------------
// Brand claims: "this page says it is PayPal"
// ---------------------------------------------------------------------------

/**
 * Distinctive, frequently-phished brands and how they name themselves in a
 * page title. Every id MUST exist in `BRANDS` so the official-domain check in
 * `classifyDomain()` already covers the genuine sites.
 *
 * Deliberately excluded to avoid false positives:
 * - generic-word brands (apple, chase, zoom, slack, steam, max, ledger, ...),
 *   except the unambiguous "Apple ID" / "iCloud" phrases;
 * - GitHub (self-hosted GitHub Enterprise titles every login "Sign in to GitHub");
 * - Outlook (on-premises Outlook Web App runs on every company's own domain).
 */
const TITLE_BRAND_PATTERNS: ReadonlyArray<
  [brandId: string, display: string, pattern: RegExp]
> = [
  ["paypal", "PayPal", /\bpay\s?pal\b/i],
  ["microsoft", "Microsoft", /\bmicrosoft\b|\boffice\s?365\b|\bonedrive\b/i],
  ["google", "Google", /\bgoogle\b|\bgmail\b/i],
  ["apple", "Apple", /\bapple\s?id\b|\bicloud\b/i],
  ["facebook", "Facebook", /\bfacebook\b/i],
  ["instagram", "Instagram", /\binstagram\b/i],
  ["whatsapp", "WhatsApp", /\bwhatsapp\b/i],
  ["linkedin", "LinkedIn", /\blinkedin\b/i],
  ["netflix", "Netflix", /\bnetflix\b/i],
  ["amazon", "Amazon", /\bamazon\b/i],
  ["coinbase", "Coinbase", /\bcoinbase\b/i],
  ["binance", "Binance", /\bbinance\b/i],
  ["metamask", "MetaMask", /\bmetamask\b/i],
  ["wellsfargo", "Wells Fargo", /\bwells\s?fargo\b/i],
  ["bankofamerica", "Bank of America", /\bbank\s+of\s+america\b/i],
  ["capitalone", "Capital One", /\bcapital\s?one\b/i],
  ["americanexpress", "American Express", /\bamerican\s+express\b/i],
  ["hsbc", "HSBC", /\bhsbc\b/i],
  ["icici", "ICICI Bank", /\bicici\b/i],
  ["hdfc", "HDFC Bank", /\bhdfc\b/i],
  ["dropbox", "Dropbox", /\bdropbox\b/i],
  ["adobe", "Adobe", /\badobe\b/i],
  ["yahoo", "Yahoo", /\byahoo\b/i],
  ["ebay", "eBay", /\bebay\b/i],
  ["walmart", "Walmart", /\bwalmart\b/i],
  ["flipkart", "Flipkart", /\bflipkart\b/i],
  ["paytm", "Paytm", /\bpaytm\b/i],
  ["phonepe", "PhonePe", /\bphonepe\b/i],
  ["venmo", "Venmo", /\bvenmo\b/i],
  ["cashapp", "Cash App", /\bcash\s?app\b/i],
  ["spotify", "Spotify", /\bspotify\b/i],
  ["roblox", "Roblox", /\broblox\b/i],
  ["fedex", "FedEx", /\bfedex\b/i],
  ["usps", "USPS", /\busps\b/i],
  ["dhl", "DHL", /\bdhl\b/i],
  ["telegram", "Telegram", /\btelegram\b/i],
  ["discord", "Discord", /\bdiscord\b/i],
  ["twitter", "Twitter", /\btwitter\b/i],
  ["tiktok", "TikTok", /\btiktok\b/i],
];

const BRAND_DISPLAY: Record<string, string> = Object.fromEntries(
  TITLE_BRAND_PATTERNS.map(([id, display]) => [id, display]),
);

/**
 * Hosts that serve a brand's OWN sign-in page assets and are not embedded by
 * third-party sites. Deliberately excludes widely embedded CDNs (PayPal
 * buttons, Sign in with Apple JS, MSAL's alcdn, Facebook SDK, gstatic).
 */
const BRAND_SIGNIN_ASSET_HOSTS: ReadonlyArray<[brandId: string, hosts: string[]]> = [
  [
    "microsoft",
    [
      "aadcdn.msftauth.net",
      "aadcdn.msauth.net",
      "logincdn.msftauth.net",
      "logincdn.msauth.net",
      "aadcdn.msauthimages.net",
      "aadcdn.microsoftonline-p.com",
    ],
  ],
  ["netflix", ["assets.nflxext.com"]],
  ["wellsfargo", ["wellsfargomedia.com"]],
];

export function brandDisplayName(id: string): string {
  return BRAND_DISPLAY[id] ?? id.charAt(0).toUpperCase() + id.slice(1);
}

function lettersOnly(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]/g, "");
}

/**
 * Returns the brand a credential page claims to be, when that claim is NOT
 * backed by the domain. `undefined` means "no unbacked claim".
 *
 * Conservative by design (spec §21 rule 8): it only fires on an unrelated
 * domain that collects credentials/payment data, on a non-editorial path,
 * and when the page does not also name itself after its own domain
 * ("Acme – Google Ads tools" on acme.com is a third-party product, not
 * an impersonation).
 */
export function findUnbackedBrandClaim(input: {
  url: string;
  profile: PageProfile | null;
  signals: ProfileSignals | null;
  domainIdentity: DomainIdentity;
  /** Top-list domains are established businesses, not throwaway phishing hosts. */
  popularDomain?: boolean;
}): string | undefined {
  const { url, profile, signals, domainIdentity } = input;
  if (!profile || !signals) return undefined;
  if (domainIdentity.relationship !== "unrelated") return undefined;
  if (input.popularDomain) return undefined;

  const kinds = signals.sensitiveKinds ?? [];
  const collectsSecrets =
    signals.hasLoginForm ||
    signals.hasPaymentForm ||
    kinds.some((kind) => ["password", "otp", "card", "cvv", "upi"].includes(kind));
  // Two-step kits ("Enter your email" first) never show a password field on page one.
  const identifierStep = (signals.emailCredentialForms ?? 0) > 0;
  if (!collectsSecrets && !identifierStep) return undefined;

  let pathname = "";
  try {
    const parsed = new URL(url);
    pathname = parsed.pathname.toLowerCase();
    const host = parsed.hostname.toLowerCase();
    if (!host.includes(".") || host === "localhost" || host.endsWith(".local")) {
      return undefined;
    }
  } catch {
    return undefined;
  }
  if (isEditorialPath(url)) return undefined;
  // On-premises Exchange / Outlook Web App lives on every company's domain.
  if (/^\/(owa|ecp)(\/|$)/.test(pathname)) return undefined;

  // Copied phishing kits often still load the brand's own sign-in CDN assets.
  for (const host of profile.resourceHosts ?? []) {
    const lower = host.toLowerCase();
    for (const [brandId, assetHosts] of BRAND_SIGNIN_ASSET_HOSTS) {
      if (assetHosts.some((h) => lower === h || lower.endsWith(`.${h}`)))
        return brandId;
    }
  }

  const claimText = [profile.siteName, profile.title].filter(Boolean).join(" | ");
  if (!claimText) return undefined;

  const hostLabels = domainIdentity.hostname.split(".");
  const ownLabel = lettersOnly(
    domainIdentity.registrableDomain?.split(".")[0] ??
      hostLabels[hostLabels.length - 2] ??
      "",
  );
  if (ownLabel.length >= 3 && lettersOnly(claimText).includes(ownLabel)) {
    return undefined;
  }
  // Newsletters also ask only for an email; the title must itself be a sign-in screen.
  if (!collectsSecrets && !SIGN_IN_TITLE.test(claimText)) return undefined;

  for (const [brandId, , pattern] of TITLE_BRAND_PATTERNS) {
    if (pattern.test(claimText)) return brandId;
  }
  return undefined;
}

const SIGN_IN_TITLE =
  /\b(sign[\s-]?in|log[\s-]?in|login|account|verify|verification|password)\b/i;

// ---------------------------------------------------------------------------
// Plain-language overview for the UI
// ---------------------------------------------------------------------------

export interface PageOverview {
  category: PageCategory;
  categoryLabel: string;
  title: string | null;
  siteName: string | null;
  /** The page's OWN description of itself — a claim, not a verified fact. */
  description: string | null;
  language: string | null;
  /** One-paragraph explanation of what the user is looking at. */
  summary: string;
  /** Who the domain belongs to, in plain words; absent for ordinary sites. */
  identity?: string;
  asksFor: string[];
  /** Brand the page claims to be without the domain backing it. */
  claimedBrand?: string;
  /** AI-written description of the site (advisory, may be absent). */
  aiSummary?: string;
  aiCategory?: string;
}

function identitySentence(
  identity: DomainIdentity,
  registrable: string,
): string | null {
  const brand = identity.detectedBrand
    ? brandDisplayName(identity.detectedBrand)
    : null;
  switch (identity.relationship) {
    case "official":
    case "trusted-subdomain":
      return brand
        ? `${registrable} is an official ${brand} domain.`
        : `${registrable} is a recognised official domain.`;
    case "lookalike":
      return brand
        ? `${registrable} looks similar to ${brand}, but is not an official ${brand} domain.`
        : `${registrable} resembles a well-known brand's domain.`;
    case "brand-in-subdomain":
    case "brand-keyword":
    case "brand-in-path":
      return brand
        ? `The address mentions ${brand}, but ${registrable} is not owned by ${brand}.`
        : `The address mentions a well-known brand it does not belong to.`;
    case "brand-on-unlisted-tld":
      return brand
        ? `${registrable} uses the ${brand} name on a domain ${brand} is not known to use. It may be unrelated.`
        : `${registrable} uses a brand name on an unlisted domain.`;
    default:
      // The brand list only exists to catch impersonation; most legitimate sites are not on it.
      return null;
  }
}

function domainAgeSentence(days: number | undefined): string | null {
  if (typeof days !== "number" || !Number.isFinite(days)) return null;
  if (days < 30)
    return `The domain was registered only ${days} day${days === 1 ? "" : "s"} ago — be extra careful with new sites.`;
  if (days < 365)
    return `The domain was registered about ${Math.round(days / 30)} months ago.`;
  const years = Math.floor(days / 365);
  return `The domain has been registered for about ${years} year${years === 1 ? "" : "s"}.`;
}

export function describePage(input: {
  url: string;
  profile: PageProfile | null;
  signals: ProfileSignals | null;
  domainIdentity: DomainIdentity;
  claimedBrand?: string;
  domainAgeDays?: number;
  popularDomain?: boolean;
}): PageOverview {
  const { url, profile, signals, domainIdentity, claimedBrand, domainAgeDays } = input;
  const category = classifyPage(url, profile, signals);
  let hostname = domainIdentity.hostname;
  try {
    hostname = new URL(url).hostname;
  } catch {
    // keep the classifier's hostname
  }
  const registrable = domainIdentity.registrableDomain ?? hostname;

  const asksFor = (signals?.sensitiveKinds ?? [])
    .map((kind) => ASKS_FOR_LABELS[kind])
    .filter((label): label is string => typeof label === "string");
  if ((signals?.emailCredentialForms ?? 0) > 0 && !signals?.hasLoginForm) {
    asksFor.push("an email or username to sign in");
  }

  const name = profile?.siteName ?? null;
  const parts: string[] = [];
  parts.push(
    `You are viewing ${CATEGORY_PHRASES[category]} on ${hostname}${name && !lettersOnly(hostname).includes(lettersOnly(name)) ? ` (it calls itself “${name}”)` : ""}.`,
  );
  const identity = identitySentence(domainIdentity, registrable);
  if (identity) parts.push(identity);
  else if (input.popularDomain)
    parts.push(`${registrable} is one of the most visited websites worldwide.`);
  const age = domainAgeSentence(domainAgeDays);
  if (age) parts.push(age);
  if (claimedBrand) {
    const brand = brandDisplayName(claimedBrand);
    parts.push(
      `The page presents itself as ${brand}, but this website is not an official ${brand} domain.`,
    );
  }
  if (asksFor.length > 0) {
    parts.push(`It asks for ${joinList(asksFor)}.`);
  } else if (signals) {
    parts.push("It does not ask for passwords or payment details.");
  } else {
    parts.push("The page content could not be inspected.");
  }

  return {
    category,
    categoryLabel: CATEGORY_LABELS[category],
    title: profile?.title ?? null,
    siteName: name,
    description: profile?.description ?? profile?.heading ?? null,
    language: profile?.language ?? null,
    summary: parts.join(" "),
    ...(identity ? { identity } : {}),
    asksFor,
    ...(claimedBrand ? { claimedBrand: brandDisplayName(claimedBrand) } : {}),
  };
}

function joinList(items: string[]): string {
  if (items.length <= 1) return items[0] ?? "";
  return `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

const LONG_NUMBER = /\+?\d(?:[\s.-]?\d){6,}/g;
const EMAIL = /[^\s@<>()"']+@[^\s@<>()"']+\.[a-z]{2,}/gi;

function redact(value: string | null | undefined, max: number): string | null {
  if (!value) return null;
  const text = value.replace(EMAIL, "[email]").replace(LONG_NUMBER, "[number]").trim();
  return text ? text.slice(0, max) : null;
}

/**
 * Page content for the AI analyst. The visible-text excerpt is withheld on
 * verified brand domains: those are where signed-in mailboxes, bank
 * dashboards and documents live, and the AI adds nothing to their identity.
 */
export function buildPageContext(input: {
  url: string;
  profile: PageProfile | null;
  signals: ProfileSignals | null;
  domainIdentity: DomainIdentity;
}): PageContext | undefined {
  const { url, profile, signals, domainIdentity } = input;
  if (!profile) return undefined;
  const verifiedBrand =
    domainIdentity.relationship === "official" ||
    domainIdentity.relationship === "trusted-subdomain";
  return {
    title: redact(profile.title, 200),
    description: redact(profile.description, 400),
    siteName: redact(profile.siteName, 80),
    heading: redact(profile.heading, 200),
    language: profile.language ? profile.language.slice(0, 16) : null,
    category: classifyPage(url, profile, signals),
    structuredTypes: profile.structuredTypes.slice(0, 8).map((t) => t.slice(0, 40)),
    textExcerpt: verifiedBrand ? null : redact(profile.textExcerpt, 1500),
    wordCount: Math.max(0, Math.floor(profile.wordCount)),
    linkCount: Math.max(0, Math.floor(profile.linkCount)),
    formCount: Math.max(0, Math.floor(profile.formCount)),
  };
}
