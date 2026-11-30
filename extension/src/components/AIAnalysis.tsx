import { useState } from "react";
import type { AiAnalysisResult } from "@shared/index";

interface AIAnalysisProps {
  ai:
    | { status: "enabled"; result: unknown }
    | { status: "unavailable"; reason: string }
    | { status: "pending" }
    | { status: "disabled" };
}

function isAiResult(value: unknown): value is AiAnalysisResult {
  if (typeof value !== "object" || value === null) return false;
  const result = value as Record<string, unknown>;
  return (
    typeof result["summary"] === "string" &&
    typeof result["recommendation"] === "string" &&
    typeof result["confidence"] === "number" &&
    Number.isFinite(result["confidence"]) &&
    Array.isArray(result["indicators"])
  );
}

/**
 * AI analysis card (spec §14–§18). Renders validated AI results, the
 * graceful-unavailable message, or nothing when AI is off.
 */
export function AIAnalysis({ ai }: AIAnalysisProps) {
  const [expanded, setExpanded] = useState(false);

  if (ai.status === "disabled") return null;

  if (ai.status === "pending") {
    return (
      <section
        aria-label="AI analysis in progress"
        aria-busy="true"
        className="flex items-center gap-2 rounded-2xl border border-violet-500/20 bg-violet-500/[0.05] p-3.5 text-xs text-violet-800 shadow-sm dark:text-violet-300"
      >
        <span
          aria-hidden="true"
          className="h-3.5 w-3.5 shrink-0 animate-spin rounded-full border-2 border-violet-400/40 border-t-violet-600"
        />
        <span>
          AI review in progress — the rule-based result above is already complete.
        </span>
      </section>
    );
  }

  if (ai.status === "unavailable") {
    return (
      <section
        aria-label="AI analysis unavailable"
        className="rounded-2xl border border-slate-200/80 bg-white p-3.5 text-xs text-slate-500 shadow-sm dark:border-white/10 dark:bg-white/5 dark:text-slate-400"
      >
        <p className="font-semibold text-slate-800 dark:text-slate-200">
          AI analysis unavailable.
        </p>
        <p className="mt-1">{ai.reason}</p>
        <p className="mt-1">Your rule-based security scan is still available.</p>
      </section>
    );
  }

  const result = ai.result as AiAnalysisResult;

  // Defensive: the result crosses a trust boundary (AI provider → server →
  // worker → UI). A malformed payload must degrade to the unavailable card,
  // never crash the whole dashboard (there is no second chance to render).
  if (!isAiResult(result)) {
    return (
      <section
        aria-label="AI analysis unavailable"
        className="rounded-2xl border border-slate-200/80 bg-white p-3.5 text-xs text-slate-500 shadow-sm dark:border-white/10 dark:bg-white/5 dark:text-slate-400"
      >
        <p className="font-semibold text-slate-800 dark:text-slate-200">
          AI analysis unavailable.
        </p>
        <p className="mt-1">The AI service returned an unexpected response.</p>
        <p className="mt-1">Your rule-based security scan is still available.</p>
      </section>
    );
  }

  const opinion = AI_OPINION[result.riskLevel];

  return (
    <section
      aria-label="AI assessment"
      className="rounded-2xl border border-violet-500/25 bg-violet-500/[0.05] p-3.5 shadow-sm dark:border-violet-400/20"
    >
      <button
        type="button"
        onClick={() => setExpanded((e) => !e)}
        aria-expanded={expanded}
        className="flex w-full items-center justify-between gap-2 text-left"
      >
        <span className="min-w-0">
          <span className="block text-[10px] font-bold uppercase tracking-widest text-violet-600 dark:text-violet-300">
            AI assessment
          </span>
          <span className={`mt-0.5 block text-sm font-semibold ${opinion.tone}`}>
            {opinion.label}
          </span>
        </span>
        <span className="flex shrink-0 items-center gap-2 text-xs text-violet-700 dark:text-violet-400">
          <span className="tabular-nums">{Math.round(result.confidence)}% sure</span>
          <span aria-hidden="true">{expanded ? "▾" : "▸"}</span>
        </span>
      </button>

      {expanded && (
        <div className="mt-2 space-y-2">
          <p className="text-xs leading-relaxed text-slate-700 dark:text-slate-300">
            {result.summary}
          </p>
          {result.indicators.length > 0 && (
            <ul className="list-disc space-y-1 pl-4 text-xs text-slate-600 dark:text-slate-400">
              {result.indicators.map((indicator) => (
                <li key={indicator.id}>
                  <span className="font-medium text-slate-800 dark:text-slate-200">
                    {indicator.title}
                  </span>
                  {" — "}
                  {indicator.description}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}

const AI_OPINION: Record<AiAnalysisResult["riskLevel"], { label: string; tone: string }> = {
  safe: { label: "No scam tactics found", tone: "text-emerald-700 dark:text-emerald-300" },
  low: { label: "Minor concerns", tone: "text-slate-800 dark:text-slate-200" },
  medium: { label: "Looks suspicious", tone: "text-amber-700 dark:text-amber-300" },
  high: { label: "Likely a scam", tone: "text-red-700 dark:text-red-300" },
  critical: { label: "Very likely a scam", tone: "text-red-700 dark:text-red-300" },
};
