import { logger } from "../lib/logger.js";

/**
 * OpenPhish feed integration (free community feed).
 *
 * Downloads https://openphish.com/feed.txt (one URL per line) on an interval
 * and serves lookups from memory. URLs are stored both full (host+path) and
 * by registrable host so a navigation to any path on a known-bad host matches.
 *
 * Licensing: OpenPhish Community Feed is free for non-commercial use.
 * For commercial deployment, obtain an OpenPhish Premium license or swap in
 * another provider — this module is the single integration point.
 */

const DEFAULT_FEED_URL = "https://openphish.com/feed.txt";
const DEFAULT_URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/text_online/";
const REFRESH_INTERVAL_MS = 30 * 60 * 1000; // 30 min
const MAX_FEED_ENTRIES = 500_000;

interface FeedData {
  /** host + path + query, lowercased, no scheme/fragment/trailing slash. */
  exact: Set<string>;
  /** host + path for entries that had no query string. */
  paths: Set<string>;
  /** Hostnames extracted from feed entries. */
  hosts: Set<string>;
  lastUpdated: number;
  entryCount: number;
}

function emptyFeed(): FeedData {
  return {
    exact: new Set(),
    paths: new Set(),
    hosts: new Set(),
    lastUpdated: 0,
    entryCount: 0,
  };
}

let feed: FeedData = emptyFeed();
let urlhaus: FeedData = emptyFeed();
let refreshTimer: NodeJS.Timeout | null = null;

/**
 * Multi-tenant platforms where the attacker controls a PATH, not the host:
 * one Google Form, Dropbox file, or SendGrid click link in a feed must never
 * flag every page on docs.google.com or dropbox.com. On these hosts only an
 * exact URL / path match counts.
 */
const SHARED_HOST_DOMAINS = [
  "google.com",
  "googleapis.com",
  "googleusercontent.com",
  "forms.gle",
  "goo.gl",
  "g.page",
  "microsoft.com",
  "live.com",
  "office.com",
  "office365.com",
  "outlook.com",
  "sharepoint.com",
  "onedrive.com",
  "1drv.ms",
  "microsoftonline.com",
  "dropbox.com",
  "dropboxusercontent.com",
  "box.com",
  "github.com",
  "githubusercontent.com",
  "gitlab.com",
  "bitbucket.org",
  "notion.so",
  "canva.com",
  "figma.com",
  "adobe.com",
  "typeform.com",
  "jotform.com",
  "surveymonkey.com",
  "wix.com",
  "ipfs.io",
  "dweb.link",
  "cloudflare-ipfs.com",
  "bit.ly",
  "t.co",
  "tinyurl.com",
  "linktr.ee",
  "telegra.ph",
  "medium.com",
  "mega.nz",
  "mediafire.com",
  "wetransfer.com",
  "discord.com",
  "discordapp.com",
  "discord.gg",
  "t.me",
  "whatsapp.com",
  "wa.me",
  "facebook.com",
  "fb.com",
  "instagram.com",
  "linkedin.com",
  "twitter.com",
  "x.com",
  "youtube.com",
  "apple.com",
  "icloud.com",
  "amazon.com",
  "amazonaws.com",
  "archive.org",
  "zoho.com",
  "force.com",
  "my.site.com",
  "sendgrid.net",
  "list-manage.com",
  "mandrillapp.com",
  "rs6.net",
  "yandex.ru",
];

export function isSharedHost(host: string): boolean {
  const lower = host.toLowerCase();
  return SHARED_HOST_DOMAINS.some((d) => lower === d || lower.endsWith(`.${d}`));
}

interface FeedKeys {
  host: string;
  path: string;
  full: string;
  hasQuery: boolean;
}

/** Same normalisation for feed entries and lookups, so case/scheme/fragment never cause a miss. */
export function feedKeys(raw: string): FeedKeys | null {
  const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${raw}`;
  try {
    const url = new URL(candidate);
    if (!url.hostname) return null;
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    let pathname = url.pathname.toLowerCase();
    if (pathname.length > 1) pathname = pathname.replace(/\/+$/, "");
    if (pathname === "/") pathname = "";
    const path = `${host}${pathname}`;
    const query = url.search.toLowerCase();
    return { host, path, full: `${path}${query}`, hasQuery: query.length > 1 };
  } catch {
    return null;
  }
}

/** A feed older than this is treated as stale coverage, not a clean bill of health. */
const FEED_STALE_AFTER_MS = 6 * 60 * 60 * 1000; // 6h (2x refresh interval)

export function getFeed(): FeedData {
  return feed;
}

/**
 * Feed health (spec §2: unknown is not safe).
 *
 * An unloaded or stale feed must NOT be reported as "checked, nothing found",
 * otherwise a provider outage silently degrades into a false negative.
 */
export function getFeedStatus(): {
  loaded: boolean;
  stale: boolean;
  entryCount: number;
  lastUpdated: number;
} {
  const loaded = feed.entryCount > 0;
  const stale = loaded && Date.now() - feed.lastUpdated > FEED_STALE_AFTER_MS;
  return { loaded, stale, entryCount: feed.entryCount, lastUpdated: feed.lastUpdated };
}

export async function refreshFeed(feedUrl?: string): Promise<boolean> {
  // `||` (not `??`): the tracked server/.env.example ships THREAT_FEED_URL
  // empty, and "empty" must mean "use the default feed", not "fetch `""`".
  const url = feedUrl || process.env["THREAT_FEED_URL"] || DEFAULT_FEED_URL;
  const loaded = await downloadFeed(url, "openphish");
  if (!loaded) return false;
  feed = loaded;
  return true;
}

/** URLhaus (abuse.ch) malware-distribution URLs. `URLHAUS_FEED_URL=off` disables it. */
export async function refreshUrlhausFeed(): Promise<boolean> {
  const configured = process.env["URLHAUS_FEED_URL"];
  if (configured === "off") return false;
  const loaded = await downloadFeed(configured || DEFAULT_URLHAUS_URL, "urlhaus");
  if (!loaded) return false;
  urlhaus = loaded;
  return true;
}

function parseFeed(text: string): FeedData {
  const data = emptyFeed();
  for (const line of text.split("\n")) {
    const entry = line.trim();
    if (!entry || entry.startsWith("#")) continue;
    if (data.entryCount >= MAX_FEED_ENTRIES) break;
    const keys = feedKeys(entry);
    if (!keys) continue;
    data.exact.add(keys.full);
    if (!keys.hasQuery) data.paths.add(keys.path);
    data.hosts.add(keys.host);
    data.entryCount += 1;
  }
  data.lastUpdated = Date.now();
  return data;
}

/** Test hook: load a feed body without the network. */
export function loadFeedForTest(
  text: string,
  which: "openphish" | "urlhaus" = "openphish",
): void {
  if (which === "openphish") feed = parseFeed(text);
  else urlhaus = parseFeed(text);
}

async function downloadFeed(url: string, name: string): Promise<FeedData | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort();
  }, 30_000);
  try {
    const response = await fetch(url, { signal: controller.signal });
    if (!response.ok) {
      logger.warn(
        { status: response.status, feed: name },
        "threat feed download failed",
      );
      return null;
    }
    const data = parseFeed(await response.text());
    logger.info({ entries: data.entryCount, feed: name }, "threat feed refreshed");
    return data;
  } catch (error) {
    logger.warn({ error, feed: name }, "threat feed refresh failed");
    return null;
  } finally {
    // Must clear on every path — the early `return null` above would
    // otherwise keep a 30s handle alive per failed refresh.
    clearTimeout(timer);
  }
}

export function startFeedRefresh(): void {
  // Initial load (non-blocking so server starts immediately).
  const refreshAll = (): void => {
    void refreshFeed();
    void refreshUrlhausFeed();
  };
  refreshAll();
  if (refreshTimer) clearInterval(refreshTimer);
  refreshTimer = setInterval(refreshAll, REFRESH_INTERVAL_MS);
  // Do not hold the event loop open on shutdown.
  refreshTimer.unref?.();
}

export function stopFeedRefresh(): void {
  if (refreshTimer) clearInterval(refreshTimer);
  refreshTimer = null;
}

export interface FeedLookupResult {
  matched: boolean;
  threatType?: string;
  confidence: "confirmed" | "high" | "medium";
  source: "openphish" | "urlhaus";
}

function lookupIn(
  data: FeedData,
  keys: FeedKeys,
): "confirmed" | "high" | "medium" | null {
  if (data.entryCount === 0) return null;
  if (data.exact.has(keys.full) || data.paths.has(keys.path)) return "confirmed";

  // A listed directory covers pages beneath it (sites.google.com/view/evil/home).
  const shared = isSharedHost(keys.host);
  const segments = keys.path.slice(keys.host.length).split("/").filter(Boolean);
  const minDepth = shared ? 2 : 1;
  for (let depth = segments.length - 1; depth >= minDepth; depth -= 1) {
    if (data.paths.has(`${keys.host}/${segments.slice(0, depth).join("/")}`))
      return "high";
  }
  if (!shared && data.paths.has(keys.host)) return "high";

  // Same host, different page: the host may be a compromised legitimate site,
  // so this warns (HIGH_RISK) without the full-tab block reserved for exact hits.
  if (!shared && data.hosts.has(keys.host)) return "medium";
  return null;
}

/** Exact URL/path → confirmed; listed parent path → high; same (non-shared) host → medium. */
export function lookupFeed(url: string): FeedLookupResult | null {
  if (feed.entryCount === 0 && urlhaus.entryCount === 0) return null;
  const keys = feedKeys(url);
  if (!keys) return null;

  const phish = lookupIn(feed, keys);
  if (phish)
    return {
      matched: true,
      threatType: "phishing",
      confidence: phish,
      source: "openphish",
    };
  const malware = lookupIn(urlhaus, keys);
  if (malware) {
    return {
      matched: true,
      threatType: "malware",
      confidence: malware,
      source: "urlhaus",
    };
  }
  return null;
}
