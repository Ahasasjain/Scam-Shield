import { useState } from "react";
import type { RiskVerdict } from "@shared/index";
import { setSiteTrusted } from "@/utils/storage";

const SUPPORT_EMAIL = "ahasasjain053@gmail.com";

function reportLink(url: string, verdict: RiskVerdict | undefined): string {
  let page = url;
  try {
    const parsed = new URL(url);
    // Query strings and fragments can hold tokens; the report needs the page, not them.
    page = `${parsed.origin}${parsed.pathname}`;
  } catch {
    // keep as-is
  }
  const subject = `ScamShield: incorrect result (${verdict ?? "unknown"})`;
  const body = `Page: ${page}\nScamShield verdict: ${verdict ?? "unknown"}\nWhat should it have said?\n`;
  return `mailto:${SUPPORT_EMAIL}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
}

const WARNING_VERDICTS = new Set<RiskVerdict>(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]);

/**
 * Lets the user override a heuristic warning for a site they know, and report
 * wrong results. Threat-list matches cannot be overridden.
 */
export function TrustControl({
  trustKey,
  userTrusted,
  verdict,
  threatListed,
  scannedUrl,
  onChanged,
}: {
  trustKey: string;
  userTrusted: boolean;
  verdict: RiskVerdict | undefined;
  threatListed: boolean;
  scannedUrl: string;
  onChanged: () => void;
}) {
  const [busy, setBusy] = useState(false);

  const toggle = async (trusted: boolean): Promise<void> => {
    setBusy(true);
    try {
      await setSiteTrusted(trustKey, trusted);
      onChanged();
    } finally {
      setBusy(false);
    }
  };

  if (userTrusted) {
    return (
      <section className="rounded-2xl border border-sky-500/25 bg-sky-500/[0.06] p-3 text-xs leading-relaxed text-sky-900 dark:text-sky-200">
        <p>
          You marked <span className="font-semibold">{trustKey}</span> as trusted.
          ScamShield won't warn you here unless the site appears on a threat list.
        </p>
        <button
          type="button"
          disabled={busy}
          onClick={() => void toggle(false)}
          className="mt-2 rounded-lg px-2 py-1 font-bold text-sky-700 hover:bg-sky-500/10 disabled:opacity-50 dark:text-sky-300"
        >
          Stop trusting this site
        </button>
      </section>
    );
  }

  const canTrust =
    !threatListed && verdict !== undefined && WARNING_VERDICTS.has(verdict);

  return (
    <div className="flex flex-wrap items-center justify-between gap-2 px-1 text-xs text-slate-500 dark:text-slate-400">
      <a
        href={reportLink(scannedUrl, verdict)}
        target="_blank"
        rel="noreferrer"
        className="font-semibold text-slate-600 underline-offset-2 hover:underline dark:text-slate-300"
      >
        Report an incorrect result
      </a>
      {canTrust && (
        <button
          type="button"
          disabled={busy}
          onClick={() => {
            if (
              window.confirm(
                `Trust ${trustKey}? ScamShield will stop warning you on this site unless it appears on a known threat list. Only do this for sites you are sure about.`,
              )
            ) {
              void toggle(true);
            }
          }}
          className="rounded-lg px-2 py-1 font-bold text-slate-700 hover:bg-slate-500/10 disabled:opacity-50 dark:text-slate-200"
        >
          I trust this site
        </button>
      )}
    </div>
  );
}
