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
