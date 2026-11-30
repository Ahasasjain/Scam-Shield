import type { RiskFactor } from "@shared/index";

const SEVERITY_ICON: Record<RiskFactor["severity"], string> = {
  low: "·",
  medium: "!",
  high: "!",
  critical: "!!",
};

interface RiskFactorCardProps {
  factor: RiskFactor;
}

/** Explainable finding (spec §21): what was found and why it matters. */
export function RiskFactorCard({ factor }: RiskFactorCardProps) {
  const critical = factor.severity === "critical" || factor.severity === "high";
  return (
    <li className="rounded-xl border border-slate-200/80 bg-white p-3 shadow-sm dark:border-white/10 dark:bg-white/5">
      <div className="flex min-w-0 items-start gap-2.5">
        <span
          aria-hidden="true"
          className={`mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-lg text-[13px] font-bold ${
            critical
              ? "bg-red-500/10 text-red-600 dark:text-red-400"
              : factor.severity === "medium"
                ? "bg-amber-500/10 text-amber-600 dark:text-amber-400"
                : "bg-slate-500/10 text-slate-500 dark:text-slate-400"
          }`}
        >
          {SEVERITY_ICON[factor.severity]}
        </span>
        <div className="min-w-0">
          <p className="text-[13px] font-semibold text-slate-900 dark:text-white">
            {factor.title}
            <span className="sr-only"> ({factor.severity} severity)</span>
          </p>
          <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
            {factor.description}
          </p>
        </div>
      </div>
    </li>
  );
}
