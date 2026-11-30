import { beforeEach, describe, expect, it } from "vitest";
import {
  addHistoryEntry,
  clearHistory,
  consumeAiQuota,
  getHistory,
  getSettings,
  getTrustedSites,
  resetSettings,
  saveSettings,
  setSiteTrusted,
} from "@/utils/storage";
import { mockChrome } from "../../tests/mocks/chrome";

describe("storage utils", () => {
  beforeEach(() => {
    mockChrome.storage.local.get.mockClear();
    mockChrome.storage.local.set.mockClear();
  });

  it("enforces the daily AI quota", async () => {
    await mockChrome.storage.local.set({ aiUsage: undefined });
    expect(await consumeAiQuota(2)).toBe(true);
    expect(await consumeAiQuota(2)).toBe(true);
    expect(await consumeAiQuota(2)).toBe(false);
  });

  it("adds, de-duplicates and removes trusted sites", async () => {
    await setSiteTrusted("Example.com", true);
    await setSiteTrusted("example.com", true);
    expect(await getTrustedSites()).toEqual(["example.com"]);
    await setSiteTrusted("example.com", false);
    expect(await getTrustedSites()).toEqual([]);
  });

  it("returns default settings when nothing stored", async () => {
    const settings = await getSettings();
    expect(settings).toEqual({
      autoScan: true, // user request: automatic scanning ON by default
      theme: "system",
    });
  });

  it("saves and reads back settings", async () => {
    await saveSettings({ autoScan: false });
    const settings = await getSettings();
    expect(settings.autoScan).toBe(false);
  });

  it("ignores corrupt stored settings", async () => {
    mockChrome.storage.local.get.mockResolvedValueOnce({
      settings: { autoScan: "yes", theme: "rainbow" },
    });
    const settings = await getSettings();
    expect(settings.autoScan).toBe(true);
    expect(settings.theme).toBe("system");
  });

  it("resets to defaults", async () => {
    await saveSettings({ autoScan: false, theme: "dark" });
    const after = await resetSettings();
    expect(after.autoScan).toBe(true);
    expect(after.theme).toBe("system");
  });

  it("caps history at 50 entries with newest first", async () => {
    for (let i = 0; i < 55; i++) {
      await addHistoryEntry({
        hostname: `site-${i}.com`,
        score: 90,
        riskLevel: "safe",
        scannedAt: i,
      });
    }
    const history = await getHistory();
    expect(history).toHaveLength(50);
    expect(history[0]?.hostname).toBe("site-54.com");
  });

  it("clears history", async () => {
    await addHistoryEntry({
      hostname: "a.com",
      score: 50,
      riskLevel: "medium",
      scannedAt: 1,
    });
    await clearHistory();
    expect(await getHistory()).toHaveLength(0);
  });
});
