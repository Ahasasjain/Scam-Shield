import type { PageOverview as PageOverviewData } from "@/utils/pageProfile";

/**
 * "What you're visiting" — a plain-language description of the current page
 * built from its public metadata and the domain classifier. The page's own
 * title and description are claims made by the site, so they are labelled as
 * such and never presented as verified facts.
 */
export function PageOverview({ page }: { page: PageOverviewData }) {
  const heading = page.siteName ?? page.title;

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

      {page.aiSummary && (
        <div className="mt-2 rounded-xl border border-violet-500/20 bg-violet-500/[0.06] px-3 py-2">
          <p className="text-[10px] font-bold uppercase tracking-widest text-violet-600 dark:text-violet-300">
            AI summary
          </p>
          <p className="mt-1 text-xs leading-relaxed text-slate-700 dark:text-slate-200">
            {page.aiSummary}
          </p>
        </div>
      )}

      <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
        {page.summary}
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

      {page.description && (
        <div className="mt-2.5 rounded-xl bg-slate-500/[0.06] px-3 py-2 dark:bg-white/5">
          <p className="text-[10px] font-bold uppercase tracking-widest text-slate-400 dark:text-slate-500">
            How the page describes itself (not verified)
          </p>
          <p className="mt-1 line-clamp-4 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
            {page.description}
          </p>
        </div>
      )}

      {page.asksFor.length > 0 && (
        <div
          className="mt-2.5 flex flex-wrap gap-1.5"
          aria-label="Information requested"
        >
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
