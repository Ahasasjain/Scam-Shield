import type { PageOverview as PageOverviewData } from "@/utils/pageProfile";

/**
 * "What you're visiting" — one plain-language description of the page. The
 * AI summary replaces the rule-based description when available; the two are
 * never shown together.
 */
export function PageOverview({ page }: { page: PageOverviewData }) {
  const heading = page.siteName ?? page.title;
  const summary = page.aiSummary ?? page.summary;

  return (
    <section
      aria-label="What you're visiting"
      className="ss-animate-in rounded-2xl border border-slate-200/80 bg-white p-4 shadow-sm dark:border-white/10 dark:bg-white/5"
    >
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold tracking-tight">What you're visiting</h2>
        <span className="shrink-0 rounded-full bg-sky-500/10 px-2 py-0.5 text-[10px] font-bold uppercase tracking-widest text-sky-700 ring-1 ring-inset ring-sky-500/25 dark:text-sky-300">
          {page.aiCategory ?? page.categoryLabel}
        </span>
      </div>

      {heading && (
        <p className="mt-2 line-clamp-2 text-[13px] font-semibold text-slate-900 dark:text-white">
          {heading}
        </p>
      )}

      <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
        {summary}
      </p>

      {page.claimedBrand && (
        <p
          role="alert"
          className="mt-2 rounded-xl border border-red-500/25 bg-red-500/[0.07] px-3 py-2 text-xs font-medium leading-relaxed text-red-800 dark:text-red-200"
        >
          This page uses the {page.claimedBrand} name, but it is not hosted on a{" "}
          {page.claimedBrand} website. Do not sign in or pay here.
        </p>
      )}

      {page.asksFor.length > 0 && (
        <div className="mt-2.5 flex flex-wrap gap-1.5" aria-label="Information requested">
          {page.asksFor.map((item) => (
            <span
              key={item}
              className="rounded-full bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-800 ring-1 ring-inset ring-amber-500/25 dark:text-amber-200"
            >
              Asks for {item}
            </span>
          ))}
        </div>
      )}
    </section>
  );
}
