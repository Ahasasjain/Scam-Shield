import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import type { RiskVerdict } from "@shared/index";
import { scanOffline } from "@/services/scanner/offlineScan";

/**
 * Accuracy evaluation of the deterministic engine (URL + domain only; no
 * network, no page content, no AI). Real-world accuracy is higher because
 * threat feeds, page analysis and AI add evidence, so treat these numbers as
 * a floor for detection and the main guard for false positives.
 *
 *   pnpm --filter @scamshield/extension eval
 *   EVAL_DATASET=./my-urls.csv pnpm --filter @scamshield/extension eval
 *
 * CSV format: `label,url` with label `benign` or `phishing`.
 */

const WARNING: ReadonlySet<RiskVerdict> = new Set([
  "SUSPICIOUS",
  "HIGH_RISK",
  "DANGEROUS",
]);

interface Row {
  label: "benign" | "phishing";
  url: string;
}

function loadCsv(path: string): Row[] {
  return readFileSync(path, "utf8")
    .split(/\r?\n/)
    .slice(1)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const comma = line.indexOf(",");
      const label = line.slice(0, comma).trim();
      if (label !== "benign" && label !== "phishing") {
        throw new Error(`Bad label in ${path}: ${line}`);
      }
      return { label, url: line.slice(comma + 1).trim() };
    });
}

interface Report {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  falsePositives: string[];
  misses: string[];
}

function evaluate(rows: Row[]): Report {
  const report: Report = { tp: 0, fp: 0, tn: 0, fn: 0, falsePositives: [], misses: [] };
  for (const row of rows) {
    const result = scanOffline(row.url);
    const flagged = result !== null && WARNING.has(result.verdict);
    const detail = `${row.url} -> ${result?.verdict ?? "invalid"} [${result?.factorIds.join(", ") ?? ""}]`;
    if (row.label === "phishing") {
      if (flagged) report.tp += 1;
      else {
        report.fn += 1;
        report.misses.push(detail);
      }
    } else if (flagged) {
      report.fp += 1;
      report.falsePositives.push(detail);
    } else {
      report.tn += 1;
    }
  }
  return report;
}

function print(name: string, r: Report): void {
  const precision = r.tp + r.fp === 0 ? 1 : r.tp / (r.tp + r.fp);
  const recall = r.tp + r.fn === 0 ? 1 : r.tp / (r.tp + r.fn);
  const fpr = r.fp + r.tn === 0 ? 0 : r.fp / (r.fp + r.tn);
  console.log(
    [
      `\n=== ${name} ===`,
      `TP ${r.tp}  FP ${r.fp}  TN ${r.tn}  FN ${r.fn}`,
      `precision ${(precision * 100).toFixed(1)}%  recall ${(recall * 100).toFixed(1)}%  false-positive rate ${(fpr * 100).toFixed(2)}%`,
      ...(r.falsePositives.length
        ? ["False positives:", ...r.falsePositives.map((d) => `  ${d}`)]
        : []),
      ...(r.misses.length
        ? ["Missed (URL-only):", ...r.misses.map((d) => `  ${d}`)]
        : []),
    ].join("\n"),
  );
}

describe("detection accuracy (URL-only)", () => {
  it("baseline dataset: zero false positives and a recall floor", () => {
    const report = evaluate(loadCsv(resolve(__dirname, "datasets/baseline.csv")));
    print("baseline", report);
    expect(report.falsePositives).toEqual([]);
    expect(report.tp / (report.tp + report.fn)).toBeGreaterThanOrEqual(RECALL_FLOOR);
  });

  const external = process.env["EVAL_DATASET"];
  it.runIf(Boolean(external))("external dataset (report only)", () => {
    print(
      external ?? "external",
      evaluate(loadCsv(resolve(process.cwd(), external ?? ""))),
    );
  });
});

/** Raise when detection improves; lowering it needs a written reason. */
const RECALL_FLOOR = 0.9;

type PageSignals = NonNullable<Parameters<typeof scanOffline>[1]>;

function page(overrides: Partial<PageSignals>): PageSignals {
  return {
    hasLoginForm: false,
    hasPasswordFieldsOnHttp: false,
    hasPaymentForm: false,
    urgencyLanguageCount: 0,
    giveawayPatterns: 0,
    fakeSecurityWarnings: 0,
    externalScriptOrigins: [],
    ...overrides,
  };
}

const LOGIN = { hasLoginForm: true, sensitiveKinds: ["password"] };

/** URL + page-signal scenarios: the page checks the URL-only CSV cannot reach. */
const PAGE_SCENARIOS: Array<{
  name: string;
  url: string;
  signals: PageSignals;
  expect: "warn" | "high" | "clean";
}> = [
  {
    name: "account-locked pretext + password form (docs/test-pages/backend-trigger.html)",
    url: "http://127.0.0.1:5500/docs/test-pages/backend-trigger.html",
    signals: page({ ...LOGIN, urgencyLanguageCount: 5, accountThreatPatterns: 4 }),
    expect: "high",
  },
  {
    name: "account-suspended pretext on an unknown HTTPS domain",
    url: "https://account-review-center.example/signin",
    signals: page({ ...LOGIN, accountThreatPatterns: 2 }),
    expect: "high",
  },
  {
    name: "prize + urgency + card form",
    url: "https://claim-now.example/winner",
    signals: page({
      hasPaymentForm: true,
      sensitiveKinds: ["card"],
      giveawayPatterns: 2,
      urgencyLanguageCount: 2,
    }),
    expect: "high",
  },
  {
    name: "prize + password form without corroboration",
    url: "https://contest-portal.example/login",
    signals: page({ ...LOGIN, giveawayPatterns: 1 }),
    expect: "warn",
  },
  {
    name: "shop sale urgency + checkout on an unknown store",
    url: "https://small-store.example/checkout",
    signals: page({ hasPaymentForm: true, sensitiveKinds: ["card"], urgencyLanguageCount: 3 }),
    expect: "clean",
  },
  {
    name: "ordinary login on an unknown SaaS",
    url: "https://app.tinysaas.example/login",
    signals: page({ ...LOGIN }),
    expect: "clean",
  },
  {
    name: "established site login with urgency copy",
    url: "https://chatgpt.com/auth/login",
    signals: page({ ...LOGIN, urgencyLanguageCount: 2, accountThreatPatterns: 1 }),
    expect: "clean",
  },
  {
    name: "card form over plain HTTP on a public site",
    url: "http://cheap-deals.example/checkout",
    signals: page({ hasPaymentForm: true, sensitiveKinds: ["card"] }),
    expect: "high",
  },
  {
    name: "login on a hyphen-stuffed punycode host",
    url: "https://xn--secure-lgin-4ve.account-help-center-now.example/signin",
    signals: page({ ...LOGIN }),
    expect: "warn",
  },
  {
    name: "card form over HTTP on a local dev server",
    url: "http://localhost:3000/checkout",
    signals: page({ hasPaymentForm: true, sensitiveKinds: ["card"] }),
    expect: "clean",
  },
  {
    name: "security article quoting a phishing pretext",
    url: "https://news.example/blog/how-to-spot-account-locked-scams",
    signals: page({ ...LOGIN, accountThreatPatterns: 3 }),
    expect: "clean",
  },
];

describe("detection accuracy (page scenarios)", () => {
  it.each(PAGE_SCENARIOS)("$name", ({ url, signals, expect: expected }) => {
    const result = scanOffline(url, signals);
    const verdict = result?.verdict ?? "UNKNOWN";
    const detail = `${verdict} score=${result?.score} [${result?.factorIds.join(", ")}]`;
    if (expected === "high") {
      expect(["HIGH_RISK", "DANGEROUS"], detail).toContain(verdict);
      expect(result?.score ?? 100, detail).toBeLessThanOrEqual(49);
    } else if (expected === "warn") {
      expect(WARNING.has(verdict), detail).toBe(true);
    } else {
      expect(WARNING.has(verdict), detail).toBe(false);
    }
  });
});
