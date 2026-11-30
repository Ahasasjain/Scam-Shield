import { afterEach, describe, expect, it, vi } from "vitest";
import {
  isSharedHost,
  loadFeedForTest,
  lookupFeed,
  refreshFeed,
} from "./openPhishFeed.js";

/**
 * The tracked server/.env.example ships `THREAT_FEED_URL=` (empty), so an empty
 * value must mean "use the default OpenPhish feed" — `??` would otherwise pass
 * "" to fetch() and leave the feed permanently unloaded in every deployment
 * that copied the example file.
 */
describe("lookupFeed precision", () => {
  afterEach(() => {
    loadFeedForTest("", "openphish");
    loadFeedForTest("", "urlhaus");
  });

  it("matches regardless of case, scheme, query, fragment and trailing slash", () => {
    loadFeedForTest("https://docs.google.com/forms/d/e/1FAIpQLSdAbC/viewform\n");
    const hit = lookupFeed(
      "http://docs.google.com/forms/d/e/1FAIpQLSdAbC/viewform/?usp=sf_link#x",
    );
    expect(hit?.confidence).toBe("confirmed");
  });

  it("never flags a whole shared platform because one path on it is listed", () => {
    loadFeedForTest(
      "https://docs.google.com/forms/d/e/1FAIpQLSdAbC/viewform\nhttps://www.dropbox.com/s/abc/invoice.html\n",
    );
    expect(lookupFeed("https://docs.google.com/document/d/mine/edit")).toBeNull();
    expect(lookupFeed("https://www.dropbox.com/home")).toBeNull();
  });

  it("does not let a listed open-redirect query flag other redirects", () => {
    loadFeedForTest("https://www.google.com/url?q=https://evil.example\n");
    expect(lookupFeed("https://www.google.com/url?q=https://news.example")).toBeNull();
  });

  it("downgrades a same-host match on a non-shared host to medium", () => {
    loadFeedForTest("https://hacked-blog.example/wp-content/x/login.php\n");
    expect(lookupFeed("https://hacked-blog.example/about")?.confidence).toBe("medium");
    expect(
      lookupFeed("https://hacked-blog.example/wp-content/x/login.php")?.confidence,
    ).toBe("confirmed");
  });

  it("covers pages below a listed directory", () => {
    loadFeedForTest("https://sites.google.com/view/evil-login\n");
    expect(
      lookupFeed("https://sites.google.com/view/evil-login/verify")?.confidence,
    ).toBe("high");
  });

  it("reports URLhaus matches as malware", () => {
    loadFeedForTest("http://203.0.113.5:8080/bins/payload.exe\n", "urlhaus");
    const hit = lookupFeed("http://203.0.113.5:8080/bins/payload.exe");
    expect(hit).toMatchObject({
      threatType: "malware",
      source: "urlhaus",
      confidence: "confirmed",
    });
  });

  it("isSharedHost matches subdomains only on label boundaries", () => {
    expect(isSharedHost("sites.google.com")).toBe(true);
    expect(isSharedHost("notgoogle.com")).toBe(false);
  });
});

describe("refreshFeed feed URL resolution", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    delete process.env["THREAT_FEED_URL"];
  });

  function stubFetch(): ReturnType<typeof vi.fn> {
    // No parameters: the server tsconfig has no DOM lib, so RequestInfo is not
    // in scope. A zero-arg async fn is assignable to typeof fetch for stubbing.
    const fetchMock = vi.fn(
      async () => new Response("https://phishing.example/login\n", { status: 200 }),
    );
    vi.stubGlobal("fetch", fetchMock);
    return fetchMock;
  }

  it("uses the default feed when THREAT_FEED_URL is empty", async () => {
    process.env["THREAT_FEED_URL"] = "";
    const fetchMock = stubFetch();

    await refreshFeed();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[0]).toBe("https://openphish.com/feed.txt");
  });

  it("uses THREAT_FEED_URL when one is configured", async () => {
    process.env["THREAT_FEED_URL"] = "https://feeds.example/list.txt";
    const fetchMock = stubFetch();

    await refreshFeed();

    expect(fetchMock.mock.calls[0]?.[0]).toBe("https://feeds.example/list.txt");
  });
});
