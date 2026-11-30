// The `psl` package's "exports" map omits a "types" condition, so TS can't
// resolve its bundled declarations under bundler resolution. This ambient
// declaration (in a .d.ts consumed via tsconfig include) fixes that.
import psl from "psl";

/**
 * Domain identity module — the single source of truth for deciding whether a
 * hostname genuinely belongs to a claimed brand (docs/rule-engine.md).
 *
 * Key principle: impersonation is judged on the REGISTRABLE DOMAIN, never on
 * whether the hostname merely contains a brand string. `accounts.google.com`
 * is official; `google.login.attacker.example` is not.
 */

// ---------------------------------------------------------------------------
// Brand registry (§3) — authoritative, exact registrable-domain matching only.
// ---------------------------------------------------------------------------

export interface BrandDefinition {
  id: string;
  names: string[];
  /** Verified official registrable domains. Exact match against PSL domain. */
  officialDomains: string[];
}

/**
 * Google's own machine-readable list (https://www.google.com/supported_domains).
 * Regional Google domains are a major source of false positives when the
 * classifier treats any exact brand label on an unlisted TLD as a lookalike:
 * google.com.br, google.co.id, google.co.za, etc. are all genuine.
 *
 * Keep this list authoritative; do not infer ownership from the label alone.
 */
const GOOGLE_SUPPORTED_DOMAINS = [
  "google.com",
  "google.ad",
  "google.ae",
  "google.com.af",
  "google.com.ag",
  "google.al",
  "google.am",
  "google.co.ao",
  "google.com.ar",
  "google.as",
  "google.at",
  "google.com.au",
  "google.az",
  "google.ba",
  "google.com.bd",
  "google.be",
  "google.bf",
  "google.bg",
  "google.com.bh",
  "google.bi",
  "google.bj",
  "google.com.bn",
  "google.com.bo",
  "google.com.br",
  "google.bs",
  "google.bt",
  "google.co.bw",
  "google.by",
  "google.com.bz",
  "google.ca",
  "google.cd",
  "google.cf",
  "google.cg",
  "google.ch",
  "google.ci",
  "google.co.ck",
  "google.cl",
  "google.cm",
  "google.cn",
  "google.com.co",
  "google.co.cr",
  "google.com.cu",
  "google.cv",
  "google.com.cy",
  "google.cz",
  "google.de",
  "google.dj",
  "google.dk",
  "google.dm",
  "google.com.do",
  "google.dz",
  "google.com.ec",
  "google.ee",
  "google.com.eg",
  "google.es",
  "google.com.et",
  "google.fi",
  "google.com.fj",
  "google.fm",
  "google.fr",
  "google.ga",
  "google.ge",
  "google.gg",
  "google.com.gh",
  "google.com.gi",
  "google.gl",
  "google.gm",
  "google.gr",
  "google.com.gt",
  "google.gy",
  "google.com.hk",
  "google.hn",
  "google.hr",
  "google.ht",
  "google.hu",
  "google.co.id",
  "google.ie",
  "google.co.il",
  "google.im",
  "google.co.in",
  "google.iq",
  "google.is",
  "google.it",
  "google.je",
  "google.com.jm",
  "google.jo",
  "google.co.jp",
  "google.co.ke",
  "google.com.kh",
  "google.ki",
  "google.kg",
  "google.co.kr",
  "google.com.kw",
  "google.kz",
  "google.la",
  "google.com.lb",
  "google.li",
  "google.lk",
  "google.co.ls",
  "google.lt",
  "google.lu",
  "google.lv",
  "google.com.ly",
  "google.co.ma",
  "google.md",
  "google.me",
  "google.mg",
  "google.mk",
  "google.ml",
  "google.com.mm",
  "google.mn",
  "google.com.mt",
  "google.mu",
  "google.mv",
  "google.mw",
  "google.com.mx",
  "google.com.my",
  "google.co.mz",
  "google.com.na",
  "google.com.ng",
  "google.com.ni",
  "google.ne",
  "google.nl",
  "google.no",
  "google.com.np",
  "google.nr",
  "google.nu",
  "google.co.nz",
  "google.com.om",
  "google.com.pa",
  "google.com.pe",
  "google.com.pg",
  "google.com.ph",
  "google.com.pk",
  "google.pl",
  "google.pn",
  "google.com.pr",
  "google.ps",
  "google.pt",
  "google.com.py",
  "google.com.qa",
  "google.ro",
  "google.ru",
  "google.rw",
  "google.com.sa",
  "google.com.sb",
  "google.sc",
  "google.se",
  "google.com.sg",
  "google.sh",
  "google.si",
  "google.sk",
  "google.com.sl",
  "google.sn",
  "google.so",
  "google.sm",
  "google.sr",
  "google.st",
  "google.com.sv",
  "google.td",
  "google.tg",
  "google.co.th",
  "google.com.tj",
  "google.tl",
  "google.tm",
  "google.tn",
  "google.to",
  "google.com.tr",
  "google.tt",
  "google.com.tw",
  "google.co.tz",
  "google.com.ua",
  "google.co.ug",
  "google.co.uk",
  "google.com.uy",
  "google.co.uz",
  "google.com.vc",
  "google.co.ve",
  "google.co.vi",
  "google.com.vn",
  "google.vu",
  "google.ws",
  "google.rs",
  "google.co.za",
  "google.co.zm",
  "google.co.zw",
  "google.cat",
] as const;

export const BRANDS: readonly BrandDefinition[] = [
  {
    id: "google",
    names: ["google", "gogle", "googel"],
    officialDomains: [
      ...GOOGLE_SUPPORTED_DOMAINS,
      "youtube.com",
      "youtu.be",
      "youtube-nocookie.com",
      "gmail.com",
      "goo.gl",
    ],
  },
  {
    id: "facebook",
    names: ["facebook", "fakebook", "facebok", "facbook"],
    officialDomains: [
      "facebook.com",
      "fb.com",
      "fb.me",
      "m.me",
      "messenger.com",
      "meta.com",
    ],
  },
  {
    id: "paypal",
    names: ["paypal", "paypa1", "pay pal"],
    officialDomains: ["paypal.com", "paypal.me"],
  },
  {
    id: "razorpay",
    names: ["razorpay"],
    officialDomains: ["razorpay.com", "razorpay.me", "rzp.io"],
  },
  {
    id: "udemy",
    names: ["udemy"],
    officialDomains: ["udemy.com"],
  },
  {
    id: "microsoft",
    names: ["microsoft", "micrsoft", "microsft"],
    officialDomains: [
      "microsoft.com",
      "microsoftonline.com",
      "microsoft365.com",
      "live.com",
      "office.com",
      "office.net",
      "outlook.com",
      "bing.com",
      "sharepoint.com",
      "onedrive.com",
      "azure.com",
      "linkedin.com",
    ],
  },
  {
    id: "apple",
    names: ["apple", "aple"],
    officialDomains: [
      "apple.com",
      "apple.com.cn",
      "apple.com.au",
      "apple.com.mx",
      "apple.com.br",
      "apple.com.tr",
      "apple.com.sg",
      "apple.com.my",
      "apple.com.tw",
      "apple.com.co",
      "apple.com.pe",
      "apple.co.uk",
      "apple.co.nz",
      "apple.co.jp",
      "apple.co.in",
      "apple.de",
      "apple.fr",
      "apple.it",
      "apple.es",
      "apple.nl",
      "apple.be",
      "apple.ch",
      "apple.at",
      "apple.se",
      "apple.no",
      "apple.dk",
      "apple.fi",
      "apple.pl",
      "apple.cz",
      "apple.sk",
      "apple.hu",
      "apple.ro",
      "apple.bg",
      "apple.gr",
      "apple.pt",
      "apple.ru",
      "apple.ie",
      "apple.ae",
      "apple.lu",
      "apple.lt",
      "apple.lv",
      "apple.ee",
      "icloud.com",
    ],
  },
  {
    id: "amazon",
    names: ["amazon", "amazn"],
    officialDomains: [
      "amazon.com",
      "amazon.in",
      "amazon.co.uk",
      "amazon.co.jp",
      "amazon.de",
      "amazon.fr",
      "amazon.ca",
      "amazon.com.au",
      "amazon.es",
      "amazon.it",
      "amazon.nl",
      "amazon.se",
      "amazon.pl",
      "amazon.com.br",
      "amazon.com.mx",
      "amazon.ae",
      "amazon.sa",
      "amazon.sg",
      "amazon.eg",
      "amazon.com.tr",
      "amazon.com.be",
      "amazon.ie",
      "amazon.co.za",
      "primevideo.com",
    ],
  },
  {
    id: "netflix",
    names: ["netflix", "netflx"],
    officialDomains: ["netflix.com"],
  },
  {
    id: "instagram",
    names: ["instagram", "instgram"],
    officialDomains: ["instagram.com", "instagr.am"],
  },
  {
    id: "whatsapp",
    names: ["whatsapp", "whatspp"],
    officialDomains: ["whatsapp.com", "wa.me"],
  },
  {
    id: "linkedin",
    names: ["linkedin", "linkdin"],
    officialDomains: ["linkedin.com", "lnkd.in"],
  },
  {
    id: "coinbase",
    names: ["coinbase", "coinbse"],
    officialDomains: ["coinbase.com"],
  },
  {
    id: "binance",
    names: ["binance", "binane"],
    officialDomains: ["binance.com"],
  },
  {
    id: "steam",
    names: ["steam", "steamcommunity"],
    officialDomains: ["steampowered.com", "steamcommunity.com"],
  },
  {
    id: "wellsfargo",
    names: ["wellsfargo", "wells fargo"],
    officialDomains: ["wellsfargo.com"],
  },
  {
    id: "chase",
    names: ["chase"],
    officialDomains: ["chase.com", "chase.co.uk"],
  },
  {
    id: "hsbc",
    names: ["hsbc"],
    officialDomains: [
      "hsbc.com",
      "hsbc.co.uk",
      "hsbc.co.in",
      "hsbc.bank.in",
      "hsbc.com.au",
      "hsbc.com.hk",
      "hsbc.com.sg",
      "hsbc.com.mx",
      "hsbc.com.br",
      "hsbc.ae",
      "hsbc.co.jp",
      "hsbc.com.tr",
      "hsbc.com.my",
      "hsbc.com.ph",
      "hsbc.com.vn",
      "hsbc.com.tw",
      "hsbc.co.th",
      "hsbc.co.id",
      "hsbc.com.cn",
      "hsbc.lk",
      "hsbc.com.bd",
      "hsbc.com.eg",
      "hsbc.com.sa",
      "hsbc.co.za",
      "hsbc.ie",
      "hsbc.de",
      "hsbc.it",
      "hsbc.es",
      "hsbc.nl",
      "hsbc.be",
      "hsbc.ch",
      "hsbc.pl",
      "hsbc.cz",
    ],
  },
  {
    id: "sbi",
    names: ["sbi", "statebank"],
    officialDomains: ["sbi.co.in", "onlinesbi.sbi"],
  },
  {
    id: "hdfcbank",
    names: ["hdfc", "hdfcbank"],
    officialDomains: ["hdfcbank.com"],
  },
  {
    id: "icicibank",
    names: ["icici", "icicibank"],
    officialDomains: ["icicibank.com", "icicibank.co.in"],
  },
  {
    id: "axisbank",
    names: ["axisbank"],
    officialDomains: ["axisbank.com"],
  },
  {
    id: "x",
    names: ["twitter", "twiter"],
    officialDomains: ["x.com", "twitter.com", "t.co"],
  },
  {
    id: "yahoo",
    names: ["yahoo", "yaho"],
    officialDomains: [
      "yahoo.com",
      "yahoo.co.jp",
      "yahoo.co.uk",
      "yahoo.com.au",
      "yahoo.de",
      "yahoo.fr",
      "yahoo.it",
      "yahoo.es",
      "yahoo.ca",
      "yahoo.com.hk",
      "yahoo.com.tw",
      "yahoo.com.sg",
      "yahoo.com.my",
      "yahoo.com.ph",
      "yahoo.co.id",
      "yahoo.com.vn",
      "yahoo.com.ar",
      "yahoo.co.in",
      "yahoo.com.br",
      "yahoo.com.mx",
      "yahoo.co.nz",
      "yahoo.ie",
      "yahoo.bg",
      "yahoo.pt",
    ],
  },
  {
    id: "tiktok",
    names: ["tiktok", "tiktock"],
    officialDomains: ["tiktok.com"],
  },
  {
    id: "snapchat",
    names: ["snapchat", "snapchatt"],
    officialDomains: ["snapchat.com"],
  },
  {
    id: "pinterest",
    names: ["pinterest", "pintrest"],
    officialDomains: ["pinterest.com"],
  },
  {
    id: "reddit",
    names: ["reddit", "reditt"],
    officialDomains: ["reddit.com", "redd.it"],
  },
  {
    id: "discord",
    names: ["discord", "disscord"],
    officialDomains: ["discord.com", "discord.gg", "discordapp.com"],
  },
  {
    id: "telegram",
    names: ["telegram", "telegrm"],
    officialDomains: ["telegram.org", "telegram.me", "t.me"],
  },
  {
    id: "adobe",
    names: ["adobe", "adob"],
    officialDomains: ["adobe.com"],
  },
  {
    id: "dropbox",
    names: ["dropbox", "dropbx"],
    officialDomains: ["dropbox.com"],
  },
  {
    id: "github",
    names: ["github", "githib"],
    officialDomains: ["github.com"],
  },
  {
    id: "zoom",
    names: ["zoom"],
    officialDomains: ["zoom.us", "zoom.com"],
  },
  {
    id: "slack",
    names: ["slack"],
    officialDomains: ["slack.com"],
  },
  {
    id: "samsung",
    names: ["samsung", "samsng"],
    officialDomains: [
      "samsung.com",
      "samsung.com.br",
      "samsung.de",
      "samsung.co.in",
      "samsung.com.au",
      "samsung.com.sg",
      "samsung.com.ph",
      "samsung.com.tw",
      "samsung.com.mx",
      "samsung.com.tr",
      "samsung.com.my",
      "samsung.com.vn",
      "samsung.com.hk",
      "samsung.co.uk",
      "samsung.co.nz",
      "samsung.com.ar",
      "samsung.com.pe",
      "samsung.com.cn",
      "samsung.com.co",
    ],
  },
  {
    id: "ebay",
    names: ["ebay"],
    officialDomains: [
      "ebay.com",
      "ebay.co.uk",
      "ebay.de",
      "ebay.fr",
      "ebay.it",
      "ebay.es",
      "ebay.ca",
      "ebay.com.au",
      "ebay.at",
      "ebay.be",
      "ebay.ch",
      "ebay.ie",
      "ebay.nl",
      "ebay.pl",
      "ebay.com.sg",
      "ebay.com.my",
      "ebay.ph",
      "ebay.com.hk",
      "ebay.com.tw",
      "ebay.co.kr",
      "ebay.com.mx",
      "ebay.co.nz",
    ],
  },
  {
    id: "walmart",
    names: ["walmart", "wallmart"],
    officialDomains: ["walmart.com", "walmart.ca", "walmart.co.uk", "walmart.com.mx"],
  },
  {
    id: "alibaba",
    names: ["alibaba", "aliexpress"],
    officialDomains: ["alibaba.com", "aliexpress.com"],
  },
  {
    id: "flipkart",
    names: ["flipkart", "flipkrt"],
    officialDomains: ["flipkart.com"],
  },
  {
    id: "phonepe",
    names: ["phonepe", "phonepay"],
    officialDomains: ["phonepe.com"],
  },
  {
    id: "paytm",
    names: ["paytm", "paytmm"],
    officialDomains: ["paytm.com"],
  },
  {
    id: "bankofamerica",
    names: ["bankofamerica", "bankamerica"],
    officialDomains: ["bankofamerica.com"],
  },
  {
    id: "citi",
    names: ["citi", "citibank"],
    officialDomains: [
      "citi.com",
      "citibank.com",
      "citi.co.uk",
      "citi.be",
      "citi.com.mx",
      "citi.co.id",
      "citibank.co.uk",
      "citibank.co.in",
      "citibank.com.hk",
      "citibank.com.sg",
      "citibank.com.br",
      "citibank.ae",
      "citibank.com.tr",
      "citibank.com.tw",
      "citibank.co.id",
      "citibank.com.cn",
      "citibank.pl",
      "citibank.cz",
    ],
  },
  {
    id: "capitalone",
    names: ["capitalone", "capitolone"],
    officialDomains: ["capitalone.com"],
  },
  {
    id: "americanexpress",
    names: ["americanexpress", "amex"],
    officialDomains: ["americanexpress.com"],
  },
  {
    id: "venmo",
    names: ["venmo"],
    officialDomains: ["venmo.com"],
  },
  {
    id: "cashapp",
    names: ["cashapp"],
    officialDomains: ["cash.app"],
  },
  {
    id: "zelle",
    names: ["zelle", "zellepay"],
    officialDomains: ["zellepay.com"],
  },
  {
    id: "kraken",
    names: ["kraken"],
    officialDomains: ["kraken.com"],
  },
  {
    id: "metamask",
    names: ["metamask", "metemask"],
    officialDomains: ["metamask.io"],
  },
  {
    id: "ledger",
    names: ["ledger"],
    officialDomains: ["ledger.com"],
  },
  {
    id: "disney",
    names: ["disney", "disny"],
    officialDomains: [
      "disney.com",
      "disney.co.uk",
      "disneyplus.com",
      "disney.com.br",
      "disney.de",
      "disney.fr",
      "disney.it",
      "disney.es",
      "disney.nl",
      "disney.com.au",
      "disney.co.jp",
      "disney.com.tr",
      "disney.co.za",
    ],
  },
  {
    id: "hbo",
    names: ["hbo", "hbomax", "max"],
    officialDomains: ["max.com", "hbo.com"],
  },
  {
    id: "spotify",
    names: ["spotify", "spotfy"],
    officialDomains: ["spotify.com", "spotify.link"],
  },
  {
    id: "twitch",
    names: ["twitch", "twich"],
    officialDomains: ["twitch.tv"],
  },
  {
    id: "roblox",
    names: ["roblox", "roblok"],
    officialDomains: ["roblox.com"],
  },
  {
    id: "epicgames",
    names: ["epicgames", "epic"],
    officialDomains: ["epicgames.com"],
  },
  {
    id: "playstation",
    names: ["playstation", "playstaion"],
    officialDomains: ["playstation.com"],
  },
  {
    id: "xbox",
    names: ["xbox"],
    officialDomains: ["xbox.com"],
  },
  {
    id: "minecraft",
    names: ["minecraft", "minecarft"],
    officialDomains: ["minecraft.net", "mojang.com"],
  },
  {
    id: "nintendo",
    names: ["nintendo", "nintento"],
    officialDomains: [
      "nintendo.com",
      "nintendo.co.jp",
      "nintendo.co.uk",
      "nintendo.de",
      "nintendo.fr",
      "nintendo.es",
      "nintendo.it",
      "nintendo.nl",
      "nintendo.be",
      "nintendo.at",
      "nintendo.ch",
      "nintendo.pt",
      "nintendo.pl",
      "nintendo.cz",
      "nintendo.com.au",
      "nintendo.co.za",
    ],
  },
  {
    id: "fedex",
    names: ["fedex", "fedx"],
    officialDomains: ["fedex.com", "fedex.co.uk"],
  },
  {
    id: "ups",
    names: ["ups"],
    officialDomains: ["ups.com"],
  },
  {
    id: "usps",
    names: ["usps"],
    officialDomains: ["usps.com"],
  },
  {
    id: "dhl",
    names: ["dhl"],
    officialDomains: ["dhl.com"],
  },
  {
    id: "irs",
    names: ["irs"],
    officialDomains: ["irs.gov"],
  },
  {
    id: "incometaxindia",
    names: ["incometax"],
    officialDomains: ["incometax.gov.in"],
  },
  {
    id: "proton",
    names: ["proton", "protonmail"],
    officialDomains: ["proton.me", "protonmail.com"],
  },
  {
    id: "onlyfans",
    names: ["onlyfans", "onlyfan"],
    officialDomains: ["onlyfans.com"],
  },
];

// ---------------------------------------------------------------------------
// Domain relationship model (§2)
// ---------------------------------------------------------------------------

export type DomainRelationship =
  | "official"
  | "trusted-subdomain"
  | "brand-in-subdomain"
  | "lookalike"
  | "brand-keyword"
  | "brand-on-unlisted-tld"
  | "brand-in-path"
  | "unrelated";

export interface DomainIdentity {
  hostname: string;
  registrableDomain: string | null;
  publicSuffix: string | null;
  organizationDomain: string | null;

  detectedBrand?: string;
  matchedOfficialDomain?: string;

  relationship: DomainRelationship;

  normalizedRegistrableDomain?: string;
  /** 0..1 similarity to the matched official domain (1 = identical). */
  similarity?: number;
}

// ---------------------------------------------------------------------------
// PSL-based parsing (§1.2)
// ---------------------------------------------------------------------------

export function getRegistrableDomain(hostname: string): string | null {
  const parsed = psl.get(hostname);
  return typeof parsed === "string" ? parsed : null;
}

export function getPublicSuffix(hostname: string): string | null {
  const parsed = psl.parse(hostname);
  return typeof parsed.suffix === "string" ? parsed.suffix : null;
}

export function getOrganizationDomain(hostname: string): string | null {
  const parsed = psl.parse(hostname);
  return typeof parsed.domain === "string" ? parsed.domain : null;
}

// ---------------------------------------------------------------------------
// Official-domain check (§4)
// ---------------------------------------------------------------------------

export function findBrandByName(hostname: string): BrandDefinition | null {
  const lower = hostname.toLowerCase();
  for (const brand of BRANDS) {
    for (const name of brand.names) {
      // Word-boundary-ish match so "chase" doesn't hit "purchase".
      const pattern = new RegExp(`(^|[^a-z0-9])${name}([^a-z0-9]|$)`, "i");
      if (pattern.test(lower)) return brand;
    }
  }
  return null;
}

export function isOfficialBrandDomain(
  registrableDomain: string,
  brandDefinition: BrandDefinition,
): boolean {
  const lower = registrableDomain.toLowerCase();
  return brandDefinition.officialDomains.some((d) => d === lower);
}

/**
 * Finds the brand that owns a registrable domain.
 *
 * Several properties appear in more than one registry (instagram.com and
 * whatsapp.com sit under both `facebook` and their own brand; linkedin.com
 * under both `microsoft` and `linkedin`). Reporting the conglomerate would
 * label Instagram as "Facebook" in the UI, so the brand whose own name
 * appears in the domain wins. Falls back to the first registrant.
 */
export function findOwningBrand(registrableDomain: string): BrandDefinition | null {
  const owners = BRANDS.filter((candidate) =>
    isOfficialBrandDomain(registrableDomain, candidate),
  );
  if (owners.length === 0) return null;
  if (owners.length === 1) return owners[0]!;

  const label = registrableDomain.toLowerCase().split(".")[0] ?? "";
  const specific = owners.find((candidate) =>
    candidate.names.some(
      (name) => label === name || label.startsWith(name) || label.includes(name),
    ),
  );
  return specific ?? owners[0]!;
}

/**
 * Finds the official domain that covers a hostname, including subdomains and
 * multi-label regional domains the PSL cannot always parse as one registrable
 * unit.
 *
 * `psl.get("amazon.com.be")` returns `com.be`, not `amazon.com.be`, because
 * `com.be` is not in the PSL. Without this suffix check the classifier sees
 * `amazon` as an attacker-controlled subdomain of `com.be` — a false positive
 * on Amazon's Belgian store. The check is deliberately suffix-anchored: an
 * official domain must be the whole hostname or end at a label boundary, so
 * `paypal.com.evil.example` or `notamazon.com` never match.
 */
function findOwningBrandForHostname(
  hostname: string,
  registrableDomain: string,
): { brand: BrandDefinition; officialDomain: string } | null {
  const direct = findOwningBrand(registrableDomain);
  if (direct) {
    return { brand: direct, officialDomain: registrableDomain };
  }

  const lower = hostname.toLowerCase();
  let best: { brand: BrandDefinition; officialDomain: string } | null = null;
  for (const brand of BRANDS) {
    for (const officialDomain of brand.officialDomains) {
      const domain = officialDomain.toLowerCase();
      if (lower !== domain && !lower.endsWith(`.${domain}`)) continue;
      if (!best || domain.length > best.officialDomain.length) {
        best = { brand, officialDomain: domain };
      }
    }
  }
  return best;
}

// ---------------------------------------------------------------------------
// Phishing-keyword vocabulary (§6)
// ---------------------------------------------------------------------------

/**
 * Account/credential terms used to distinguish a harmless brand mention from
 * a brand-impersonation construction. Kept narrow on purpose: words such as
 * "app", "pay", or "online" appear in too many ordinary domains to be useful.
 */
const PHISHING_KEYWORDS = [
  "support",
  "login",
  "secure",
  "verify",
  "account",
  "update",
  "billing",
  "help",
  "service",
  "recover",
  "unlock",
  "confirm",
  "signin",
  "alert",
  "notice",
  "case",
  "id",
  // Delivery, wallet and account-lock lures seen in brand-compound scam domains.
  "security",
  "check",
  "locked",
  "suspend",
  "restore",
  "wallet",
  "airdrop",
  "claim",
  "refund",
  "kyc",
  "parcel",
  "package",
  "redelivery",
  "delivery",
] as const;

function hasPhishingKeyword(value: string): boolean {
  const lower = value.toLowerCase();
  return PHISHING_KEYWORDS.some((keyword) => lower.includes(keyword));
}

/**
 * Brands whose names are also ordinary English words. For these, an
 * `account`/`help` compound alone is too ambiguous (`ledgeraccount.com` is a
 * normal accounting phrase), so the compound detector requires a stronger
 * credential term such as login, verify, or secure.
 */
const GENERIC_BRAND_NAMES: ReadonlySet<string> = new Set([
  "apple",
  "chase",
  "epic",
  "kraken",
  "ledger",
  "max",
  "proton",
  "slack",
  "steam",
  "x",
  "zoom",
]);

const STRONG_COMPOUND_KEYWORDS = [
  "login",
  "secure",
  "verify",
  "update",
  "billing",
  "recover",
  "unlock",
  "confirm",
  "signin",
  "password",
  "credential",
  "locked",
  "suspend",
  "restore",
  "kyc",
  "refund",
] as const;

function hasStrongCompoundKeyword(value: string): boolean {
  const lower = value.toLowerCase();
  return STRONG_COMPOUND_KEYWORDS.some((keyword) => lower.includes(keyword));
}

// ---------------------------------------------------------------------------
// IDN / homoglyph normalization + similarity (§7)
// ---------------------------------------------------------------------------

const HOMOGLYPHS: Array<[RegExp, string]> = [
  [/0/g, "o"],
  [/1/g, "l"],
  [/3/g, "e"],
  [/4/g, "a"],
  [/5/g, "s"],
  [/7/g, "t"],
  [/8/g, "b"],
  [/\$/g, "s"],
  [/@/g, "a"],
];

/**
 * Common non-Latin characters that render like Latin letters. This is not a
 * complete Unicode confusables table; it covers the scripts most often used
 * for brand homographs (Cyrillic and Greek) plus common IPA/fullwidth forms.
 */
const UNICODE_HOMOGLYPHS: Readonly<Record<string, string>> = {
  а: "a",
  в: "b",
  с: "c",
  ԁ: "d",
  е: "e",
  ё: "e",
  һ: "h",
  і: "i",
  ј: "j",
  к: "k",
  ӏ: "l",
  м: "m",
  н: "h",
  о: "o",
  р: "p",
  ԛ: "q",
  г: "r",
  ѕ: "s",
  т: "t",
  у: "y",
  ѵ: "v",
  ԝ: "w",
  х: "x",
  α: "a",
  β: "b",
  γ: "y",
  δ: "d",
  ε: "e",
  ι: "i",
  κ: "k",
  μ: "u",
  ν: "v",
  ο: "o",
  ρ: "p",
  σ: "o",
  τ: "t",
  υ: "u",
  χ: "x",
  ω: "w",
  ı: "i",
  ɡ: "g",
  ʟ: "l",
  ᴀ: "a",
  ʙ: "b",
  ᴄ: "c",
  ᴅ: "d",
  ᴇ: "e",
  ꜰ: "f",
  ɢ: "g",
  ʜ: "h",
  ᴊ: "j",
  ᴋ: "k",
  ᴍ: "m",
  ɴ: "n",
  ᴏ: "o",
  ᴘ: "p",
  ʀ: "r",
  ꜱ: "s",
  ᴛ: "t",
  ᴜ: "u",
  ᴠ: "v",
  ᴡ: "w",
  ᴢ: "z",
};

/**
 * Applies the non-Latin confusable map without stripping punctuation. Brand
 * detection needs the original boundaries (`google-login`, not `googlelogin`),
 * so this is separate from `normalizeDomainLabel()`.
 */
export function normalizeConfusableText(value: string): string {
  let out = "";
  const normalized = value
    .toLowerCase()
    .normalize("NFKC")
    .replace(/[\u200B-\u200D\uFEFF]/g, "");
  for (const character of normalized) {
    out += UNICODE_HOMOGLYPHS[character] ?? character;
  }
  return out;
}

/**
 * Decodes one `xn--` punycode label (the prefix is included in `label`).
 *
 * This is deliberately self-contained: the extension already carries `psl`
 * for registrable-domain parsing, but adding the deprecated `punycode`
 * package just to reverse one label would grow the content-script-adjacent
 * bundle for a single pure function. Returns null for malformed input.
 */
export function decodePunycodeLabel(label: string): string | null {
  const lower = label.toLowerCase();
  if (!lower.startsWith("xn--")) return null;
  const input = label.slice(4);
  if (input.length === 0) return null;

  const output: number[] = [];
  const inputLength = input.length;
  const base = 36;
  const tMin = 1;
  const tMax = 26;
  const skew = 38;
  const damp = 700;
  const maxInt = 0x7fffffff;
  let i = 0;
  let n = 128;
  let bias = 72;

  let basic = input.lastIndexOf("-");
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; j++) {
    const code = input.charCodeAt(j);
    if (code >= 0x80) return null;
    output.push(code);
  }

  for (
    let index = basic > 0 ? basic + 1 : 0;
    index < inputLength;
  ) /* advanced inside the loop */
  {
    const oldi = i;
    let w = 1;
    for (let k = base; ; k += base) {
      if (index >= inputLength) return null;
      const code = input.charCodeAt(index++);
      let digit: number;
      if (code >= 0x30 && code <= 0x39) {
        digit = 26 + (code - 0x30);
      } else if (code >= 0x41 && code <= 0x5a) {
        digit = code - 0x41;
      } else if (code >= 0x61 && code <= 0x7a) {
        digit = code - 0x61;
      } else {
        return null;
      }
      if (digit > Math.floor((maxInt - i) / w)) return null;
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      const baseMinusT = base - t;
      if (w > Math.floor(maxInt / baseMinusT)) return null;
      w *= baseMinusT;
    }

    const outLength = output.length + 1;
    let delta = i - oldi;
    delta = oldi === 0 ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / outLength);
    let k2 = 0;
    while (delta > ((base - tMin) * tMax) >> 1) {
      delta = Math.floor(delta / (base - tMin));
      k2 += base;
    }
    bias = Math.floor(k2 + ((base - tMin + 1) * delta) / (delta + skew));

    if (Math.floor(i / outLength) > maxInt - n) return null;
    n += Math.floor(i / outLength);
    i %= outLength;
    output.splice(i++, 0, n);
  }

  try {
    return String.fromCodePoint(...output);
  } catch {
    return null;
  }
}

/** Decodes every `xn--` label in a hostname, leaving other labels untouched. */
function decodeIdnHostname(hostname: string): string {
  return hostname
    .split(".")
    .map((label) => {
      if (!label.toLowerCase().startsWith("xn--")) return label;
      return decodePunycodeLabel(label) ?? label;
    })
    .join(".");
}

/** Strips hyphens/dots and applies homoglyph substitutions. */
export function normalizeDomainLabel(label: string): string {
  let out = normalizeConfusableText(label).replaceAll("-", "").replaceAll(".", "");
  for (const [from, to] of HOMOGLYPHS) out = out.replace(from, to);
  return out;
}

/**
 * Levenshtein-based similarity in [0, 1].
 * Deterministic and dependency-free — adequate for short domain labels.
 */
export function similarity(a: string, b: string): number {
  if (a === b) return 1;
  const m = a.length;
  const n = b.length;
  if (m === 0 || n === 0) return 0;
  let prev: number[] = Array.from({ length: n + 1 }, (_, i) => i);
  for (let i = 1; i <= m; i++) {
    const curr: number[] = new Array<number>(n + 1).fill(0);
    curr[0] = i;
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j]! + 1, curr[j - 1]! + 1, prev[j - 1]! + cost);
    }
    prev = curr;
  }
  return 1 - (prev[n] ?? 0) / Math.max(m, n);
}

/**
 * Returns true when `value` starts with a phishing keyword as a whole token.
 * The trailing boundary check keeps `appleaccounting` from being read as
 * "apple + account", while still accepting `appleaccount` and
 * `appleaccountupdate`.
 */
function startsWithPhishingKeyword(value: string): boolean {
  return PHISHING_KEYWORDS.some((keyword) => {
    if (!value.startsWith(keyword)) return false;
    const rest = value.slice(keyword.length);
    return (
      rest === "" ||
      /^[-_0-9]/.test(rest) ||
      PHISHING_KEYWORDS.some((next) => rest.startsWith(next))
    );
  });
}

/** Mirror of `startsWithPhishingKeyword` for the text before the brand. */
function endsWithPhishingKeyword(value: string): boolean {
  return PHISHING_KEYWORDS.some((keyword) => {
    if (!value.endsWith(keyword)) return false;
    const before = value.slice(0, -keyword.length);
    return (
      before === "" ||
      /[-_0-9]$/.test(before) ||
      PHISHING_KEYWORDS.some((previous) => before.endsWith(previous))
    );
  });
}

/**
 * Finds a brand embedded in a registrable-domain label when at least one side
 * is a phishing keyword (`paypalverify`, `securepaypalverify`).
 *
 * This is intentionally stricter than a substring search:
 *   - `purchaseaccount` does NOT match Chase (the brand is inside a word);
 *   - `appletreeaccounting` and `appleaccounting` do NOT match Apple
 *     (the trailing text is a normal word, not an account term);
 *   - `paypalverify` and `appleaccount` do match.
 *
 * It is reported as `brand-keyword`, not `lookalike`: the pattern is strong
 * enough to escalate when the page actually collects credentials, but a bare
 * domain name should not be treated as proof on its own.
 */
function findCompoundBrand(label: string): BrandDefinition | null {
  for (const brand of BRANDS) {
    for (const name of brand.names) {
      // Very short strings ("x", "ups", "irs") create too much noise. Their
      // hyphenated forms are still caught by findBrandByName().
      if (name.length < 4) continue;
      let index = label.indexOf(name);
      while (index !== -1) {
        const before = label.slice(0, index);
        const after = label.slice(index + name.length);
        const beforeIsBoundary =
          index === 0 || label[index - 1] === "-" || endsWithPhishingKeyword(before);
        const afterIsBoundary =
          after === "" || after.startsWith("-") || startsWithPhishingKeyword(after);
        const genericBrand = GENERIC_BRAND_NAMES.has(name);
        const strongEvidence = !genericBrand || hasStrongCompoundKeyword(label);
        if (beforeIsBoundary && afterIsBoundary && strongEvidence) return brand;
        index = label.indexOf(name, index + 1);
      }
    }
  }
  return null;
}

/**
 * Public wrapper for path/segment checks. Unlike the registrable-domain path,
 * a compound must still contain a phishing keyword; a bare `paypal-blog`
 * segment is left to the weaker brand-in-path rule.
 */
export function findCompoundBrandInLabel(label: string): BrandDefinition | null {
  const normalized = normalizeConfusableText(label);
  if (!hasPhishingKeyword(normalized)) return null;
  return findCompoundBrand(normalized);
}

/**
 * Configurable thresholds — tuned by tests, not hard-coded magic (§7).
 *
 * A one-character deletion gives similarity 0.833 for a 6-letter brand, which
 * is useful typo evidence. A one-character substitution gives 0.8 and collides
 * with ordinary English words (`apply` vs `apple`, `stack` vs `slack`,
 * `stream` vs `steam`), so the moderate band starts above that. Exact
 * homoglyph/typo substitutions (`g00gle`, `paypa1`) still score 1.0.
 */
export const LOOKALIKE_HIGH_SIMILARITY = 0.9;
export const LOOKALIKE_MODERATE_SIMILARITY = 0.81;

interface LabelBrandMatch {
  domain: string;
  score: number;
  brand: BrandDefinition;
  officialFirstLabel: string;
  /** True when the whole label equals the brand's official first label. */
  exactRawLabel: boolean;
}

/**
 * Scores a label against a brand's official first label.
 *
 * The whole-label score alone misses the most common phishing construction:
 * `micros0ft-login.example` normalizes to `microsoftlogin`, which is only 64%
 * similar to `microsoft`. Splitting hyphen/underscore-separated tokens lets
 * `micros0ft` score 1.0. A token that is literally the brand (`my-apple-store`)
 * is ignored because the brand registry and brand+keyword rules already handle
 * it; otherwise every legitimate reseller path would become a lookalike.
 */
function labelSimilarity(label: string, officialFirstLabel: string): number {
  const normalizedOfficial = normalizeDomainLabel(officialFirstLabel);
  let best = similarity(normalizeDomainLabel(label), normalizedOfficial);
  for (const token of label.split(/[-_]+/)) {
    if (token.length === 0) continue;
    if (token.toLowerCase() === officialFirstLabel.toLowerCase()) continue;
    const tokenScore = similarity(normalizeDomainLabel(token), normalizedOfficial);
    if (tokenScore > best) best = tokenScore;
  }
  return best;
}

/**
 * Best brand match for one hostname label.
 *
 * Short official labels (`ebay`, `hsbc`, `zoom`, `citi`) used to be skipped
 * entirely, which is why `ebay.xyz` and `hsbc.co` escaped detection. They are
 * now allowed when the label is an exact brand or an exact homoglyph token;
 * approximate matching still stays disabled for short labels to avoid
 * flagging ordinary words.
 */
function bestBrandMatchForLabel(label: string): LabelBrandMatch | null {
  const lowerLabel = label.toLowerCase();
  let best: LabelBrandMatch | null = null;

  for (const brand of BRANDS) {
    for (const officialDomain of brand.officialDomains) {
      const officialFirstLabel = officialDomain.split(".")[0] ?? "";
      if (officialFirstLabel.length === 0) continue;

      const exactRawLabel = lowerLabel === officialFirstLabel.toLowerCase();
      if (officialFirstLabel.length < 5) {
        const exactHomoglyphToken = label.split(/[-_]+/).some((token) => {
          const lowerToken = token.toLowerCase();
          return (
            lowerToken !== officialFirstLabel.toLowerCase() &&
            normalizeDomainLabel(token) === normalizeDomainLabel(officialFirstLabel)
          );
        });
        if (!exactRawLabel && !exactHomoglyphToken) continue;
      }

      const score = labelSimilarity(label, officialFirstLabel);
      if (score < LOOKALIKE_MODERATE_SIMILARITY) continue;
      if (
        !best ||
        score > best.score ||
        (score === best.score && officialDomain.length > best.domain.length)
      ) {
        best = {
          domain: officialDomain,
          score,
          brand,
          officialFirstLabel: officialFirstLabel.toLowerCase(),
          exactRawLabel,
        };
      }
    }
  }

  return best;
}

// ---------------------------------------------------------------------------
// The classifier (§5, §6, §7)
// ---------------------------------------------------------------------------

export function classifyDomain(hostname: string, pathname = ""): DomainIdentity {
  const lower = hostname.toLowerCase();
  const registrableDomain = getRegistrableDomain(lower);
  const publicSuffix = getPublicSuffix(lower);
  const organizationDomain = getOrganizationDomain(lower);

  const base: DomainIdentity = {
    hostname: lower,
    registrableDomain,
    publicSuffix,
    organizationDomain,
    relationship: "unrelated",
  };

  // IP hosts / unparseable hostnames have no brand relationship.
  if (!registrableDomain || /^\d{1,3}(\.\d{1,3}){3}$/.test(lower)) {
    return base;
  }

  // §4 — Official-domain check takes precedence over ALL lookalike scoring.
  //
  // This must compare the registrable domain against EVERY brand's official
  // domains, NOT only the brand whose name happens to appear in the hostname.
  // Two reasons:
  //
  // 1. A brand's own official domain is trivially "similar" to itself. The
  //    lookalike loop below scores similarity 1.0 for any registrable domain
  //    whose first label equals a brand's official first label — which would
  //    otherwise flag youtube.com (an official google property, but with no
  //    "google" in the hostname) as a lookalike of google.com.
  // 2. Brands legitimately own domains whose name differs from the brand
  //    string (gmail.com, icloud.com, primevideo.com, steampowered.com...).
  //
  // A registrable domain that is on the allowlist can never be a lookalike.
  const officialMatch = findOwningBrandForHostname(lower, registrableDomain);
  if (officialMatch) {
    return {
      ...base,
      detectedBrand: officialMatch.brand.id,
      matchedOfficialDomain: officialMatch.officialDomain,
      relationship:
        lower === officialMatch.officialDomain ? "official" : "trusted-subdomain",
    };
  }

  const decodedHostname = decodeIdnHostname(lower);
  // Confusable normalization must preserve punctuation: brand boundaries are
  // what keep "purchase" from being read as Chase and "appletree" from Apple.
  const skeletonHostname = normalizeConfusableText(decodedHostname);
  const brand = findBrandByName(skeletonHostname);

  // §7 — lookalike evaluation on the registrable domain's first label and
  // every attacker-controlled subdomain label.
  //
  // Runs even when no brand name appears literally in the hostname, so
  // homoglyph domains like g00gle.example and hyphenated typos like
  // micros0ft-login.example are caught (§1.3). IDN labels are decoded first:
  // `xn--pple-43d` is Cyrillic-а "apple", not an unrelated ASCII string.
  const regLower = registrableDomain.toLowerCase();
  const skeletonRegistrable = normalizeConfusableText(decodeIdnHostname(regLower));
  const firstLabel = decodeIdnHostname(regLower.split(".")[0] ?? "");
  const primaryMatch = bestBrandMatchForLabel(firstLabel);

  const registrableLabelCount = skeletonRegistrable.split(".").length;
  const hostnameLabels = skeletonHostname.split(".");
  const subdomainLabels = hostnameLabels.slice(
    0,
    Math.max(0, hostnameLabels.length - registrableLabelCount),
  );
  let subdomainMatch: LabelBrandMatch | null = null;
  for (const label of subdomainLabels) {
    const match = bestBrandMatchForLabel(label);
    if (
      match &&
      match.score >= LOOKALIKE_MODERATE_SIMILARITY &&
      (!subdomainMatch || match.score > subdomainMatch.score)
    ) {
      subdomainMatch = match;
    }
  }

  // §6 step 5 — brand appears in an attacker-controlled subdomain
  // (e.g. google.login.attacker.example).
  const matchedSubdomainName =
    brand?.names.find(
      (name) => !skeletonRegistrable.includes(name) && skeletonHostname.includes(name),
    ) ?? "";
  const brandInSubdomainOnly = matchedSubdomainName !== "";

  if (brandInSubdomainOnly) {
    return { ...base, detectedBrand: brand!.id, relationship: "brand-in-subdomain" };
  }

  if (subdomainMatch) {
    return {
      ...base,
      detectedBrand: subdomainMatch.brand.id,
      matchedOfficialDomain: subdomainMatch.domain,
      relationship: "brand-in-subdomain",
      normalizedRegistrableDomain: normalizeDomainLabel(
        subdomainMatch.officialFirstLabel,
      ),
      similarity: subdomainMatch.score,
    };
  }

  if (primaryMatch) {
    // A generic English word used as an exact brand label on an unlisted TLD
    // is inherently ambiguous: proton.com belongs to a car company, apple.co
    // may be a fruit business, max.io may be unrelated. It needs page
    // evidence. Distinctive brands keep the stronger lookalike treatment.
    if (
      primaryMatch.exactRawLabel &&
      GENERIC_BRAND_NAMES.has(primaryMatch.officialFirstLabel)
    ) {
      return {
        ...base,
        detectedBrand: primaryMatch.brand.id,
        matchedOfficialDomain: primaryMatch.domain,
        relationship: "brand-on-unlisted-tld",
        normalizedRegistrableDomain: normalizeDomainLabel(firstLabel),
        similarity: primaryMatch.score,
      };
    }

    return {
      ...base,
      detectedBrand: primaryMatch.brand.id,
      matchedOfficialDomain: primaryMatch.domain,
      relationship: "lookalike",
      normalizedRegistrableDomain: normalizeDomainLabel(firstLabel),
      similarity: primaryMatch.score,
    };
  }

  // Brand keyword embedded in the registrable domain itself on a
  // non-official domain (e.g. paypal-support.com, google-login.net).
  // This is the classic "brand + phishing keyword" registration pattern.
  const primaryName = brand?.names[0] ?? "";
  const normalizedRegistrable = normalizeDomainLabel(registrableDomain);
  const brandNamePresent =
    brand?.names.some((name) =>
      normalizedRegistrable.includes(normalizeDomainLabel(name)),
    ) ?? false;
  const keywordIsDecisive =
    brandNamePresent &&
    (GENERIC_BRAND_NAMES.has(primaryName)
      ? hasStrongCompoundKeyword(skeletonRegistrable)
      : hasPhishingKeyword(skeletonRegistrable));
  if (brand && brandNamePresent && keywordIsDecisive) {
    return {
      ...base,
      detectedBrand: brand.id,
      relationship: "lookalike",
      matchedOfficialDomain: brand.officialDomains[0],
      similarity: LOOKALIKE_MODERATE_SIMILARITY,
    };
  }

  // Compound brand + phishing keyword without a separator
  // (paypalverify.com, securepaypalverify.com). This is a genuinely
  // impersonating construction, but a bare domain name alone is not enough
  // to call it decisive — the URL rule and the credential-form correlation
  // handle that. Reporting it as `brand-keyword` keeps it distinct from a
  // near-identical typo, which escalates even without page analysis.
  const firstLabelSkeleton = skeletonRegistrable.split(".")[0] ?? "";
  if (!brand) {
    const compoundBrand = findCompoundBrand(firstLabelSkeleton);
    if (compoundBrand && hasPhishingKeyword(firstLabelSkeleton)) {
      return {
        ...base,
        detectedBrand: compoundBrand.id,
        matchedOfficialDomain: compoundBrand.officialDomains[0],
        relationship: "brand-keyword",
        normalizedRegistrableDomain: normalizeDomainLabel(firstLabel),
      };
    }

    // The same compound can sit in an attacker-controlled subdomain
    // (`paypalverify.attacker.example`) where the registrable label is clean.
    // Keep it as `brand-keyword`, not `brand-in-subdomain`, so the page must
    // actually collect credentials before it escalates.
    const registrableLabelCount = skeletonRegistrable.split(".").length;
    const hostnameLabels = skeletonHostname.split(".");
    const subdomainLabels = hostnameLabels.slice(
      0,
      Math.max(0, hostnameLabels.length - registrableLabelCount),
    );
    for (const label of subdomainLabels) {
      if (!hasPhishingKeyword(label)) continue;
      const subdomainBrand = findCompoundBrand(label);
      if (subdomainBrand) {
        return {
          ...base,
          detectedBrand: subdomainBrand.id,
          matchedOfficialDomain: subdomainBrand.officialDomains[0],
          relationship: "brand-keyword",
        };
      }
    }
  }

  // A brand in the path is weak supporting evidence only. It is deliberately
  // kept separate from hostname impersonation and never creates a strong
  // identity verdict on its own.
  let pathBrand: BrandDefinition | null = null;
  let decodedPath = pathname;
  try {
    decodedPath = decodeURIComponent(pathname);
  } catch {
    decodedPath = pathname;
  }
  const normalizedPath = normalizeConfusableText(decodedPath);
  pathBrand = findBrandByName(normalizedPath);
  if (!pathBrand) {
    // Also catch a no-separator compound in a path segment
    // (`/paypalverify/login`), which findBrandByName cannot see because the
    // brand has no word boundary before the keyword.
    for (const segment of normalizedPath.split("/")) {
      const compound = findCompoundBrandInLabel(segment);
      if (compound) {
        pathBrand = compound;
        break;
      }
    }
  }
  if (pathBrand) {
    return {
      ...base,
      detectedBrand: pathBrand.id,
      relationship: "brand-in-path",
    };
  }

  return base;
}
