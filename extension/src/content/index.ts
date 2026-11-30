/**
 * ScamShield content script — injected ON DEMAND via chrome.scripting
 * (spec §31: no unnecessary content scripts running on every page).
 *
 * Collects ONLY aggregate structural metadata (spec §3, §16):
 * - which CATEGORIES of sensitive field exist (never their values)
 * - where credential/payment forms submit (origins only)
 * - counts of urgency / giveaway / fake-warning phrases
 *
 * It NEVER reads input values, cookies, tokens, or full page text beyond a
 * bounded pattern scan of already-rendered text.
 *
 * PHASE 3 (§3): dangerous-action detection for OTPs, CVV, UPI, banking
 * credentials and PII, not just passwords and cards.
 *
 * PHASE 4 (§7): before-submit protection with an explicit
 * [ Cancel ] / [ Proceed anyway ] choice. The user stays in control — we never
 * silently block everything (spec §7).
 */

export type SensitiveKind =
  | "password"
  | "otp"
  | "card"
  | "cvv"
  | "upi"
  | "banking"
  | "personal"
  | "contact";

/** §3 sensitive categories we can detect structurally. */
export const SENSITIVE_KINDS: readonly SensitiveKind[] = [
  "password",
  "otp",
  "card",
  "cvv",
  "upi",
  "banking",
  "personal",
  "contact",
];

export interface FormActionSignal {
  actionOrigin: string | null;
  isCrossOrigin: boolean;
  /** Which sensitive categories this form collects. Empty = not sensitive. */
  kinds: SensitiveKind[];
  containsPassword: boolean;
  containsPaymentFields: boolean;
}

// ---------------------------------------------------------------------------
// Injection-safe state (spec §31 + §19)
// ---------------------------------------------------------------------------

/**
 * State lives on `globalThis`, NOT in module scope.
 *
 * The background re-injects this script on every scan (via
 * `chrome.scripting.executeScript`), and scans are triggered by navigation,
 * tab activation, and SPA route changes — so the same document can receive
 * this file many times. Module-scoped `let` bindings are re-initialised on
 * each injection, which would silently reset `scanVerdict` to null and
 * disable before-submit protection mid-visit.
 *
 * Persisting state on the global object makes re-injection idempotent: the
 * verdict survives, and the event listeners are not stacked.
 */
interface ContentState {
  installed: boolean;
  scanVerdict: string | null;
  warningOverlay: HTMLDivElement | null;
  pageBanner: HTMLElement | null;
  /** Verdict a visit-time banner was already shown for (per document). */
  warnedVerdict: string | null;
  proceedAnyway: boolean;
  /** Re-dispatches the user action blocked by the submit guard. */
  pendingRetry: (() => void) | null;
}

const STATE_KEY = "__scamshieldContentState";

const host = globalThis as typeof globalThis & {
  [STATE_KEY]?: ContentState;
};

const state: ContentState = (host[STATE_KEY] ??= {
  installed: false,
  scanVerdict: null,
  warningOverlay: null,
  pageBanner: null,
  warnedVerdict: null,
  proceedAnyway: false,
  pendingRetry: null,
});

export interface CollectedPageSignals {
  hasLoginForm: boolean;
  hasPasswordFieldsOnHttp: boolean;
  hasPaymentForm: boolean;
  urgencyLanguageCount: number;
  giveawayPatterns: number;
  fakeSecurityWarnings: number;
  /** §6: fake KYC / refund / verification-pressure language. */
  fakeVerificationPatterns: number;
  /** "Your account has been locked — verify now" pretexts. */
  accountThreatPatterns: number;
  externalScriptOrigins: string[];
  formActions: FormActionSignal[];
  /** §3: union of sensitive categories present anywhere on the page. */
  sensitiveKinds: SensitiveKind[];
  /** §6: credential/payment forms that submit to a different origin. */
  crossOriginSensitiveForms: number;
  /** §6: credential/payment forms submitting to an unrelated registrable domain. */
  offDomainSensitiveForms: number;
  /** §6: suspicious download links (executables / archives). */
  suspiciousDownloadCount: number;
  /** Email/username-only sign-in steps (no password yet), e.g. "Enter your email to continue". */
  emailCredentialForms: number;
}

const HIGH_RISK_VERDICTS = new Set(["SUSPICIOUS", "HIGH_RISK", "DANGEROUS"]);

// ---------------------------------------------------------------------------
// Structural selectors — attribute patterns only, never values.
// ---------------------------------------------------------------------------

/** OTP / one-time-code fields. */
const OTP_SELECTORS = [
  'input[autocomplete="one-time-code"]',
  'input[name*="otp" i]',
  'input[id*="otp" i]',
  'input[placeholder*="otp" i]',
  'input[name*="one-time" i]',
  'input[name*="verification code" i]',
  'input[placeholder*="verification code" i]',
  'input[name*="secure code" i]',
];

/** Non-payment "card" fields: gift/loyalty/ID cards, greeting messages, holder names. */
const CARD_EXCLUDES = [
  "gift",
  "loyal",
  "member",
  "reward",
  "discount",
  "message",
  "holder",
  "business",
  "library",
  "idcard",
  "id_card",
  "postcard",
  "scorecard",
  "flashcard",
  "greeting",
];
const notCard = (attr: string): string =>
  CARD_EXCLUDES.map((word) => `:not([${attr}*="${word}" i])`).join("");

/** Payment card number fields. */
const CARD_SELECTORS = [
  'input[autocomplete="cc-number"]',
  `input[name*="card" i]${notCard("name")}`,
  `input[id*="card" i]${notCard("id")}`,
  'input[placeholder*="card number" i]',
];

/** CVV / CVC / security-code fields. */
const CVV_SELECTORS = [
  'input[autocomplete="cc-csc"]',
  'input[name*="cvv" i]',
  'input[id*="cvv" i]',
  'input[name*="cvc" i]',
  'input[name*="security code" i]',
  'input[placeholder*="cvv" i]',
];

/** UPI / Indian payment identifiers. */
const UPI_SELECTORS = [
  'input[name*="upi" i]',
  'input[id*="upi" i]',
  'input[placeholder*="upi" i]',
  'input[autocomplete="off"][name*="vpa" i]',
  'input[name*="virtual payment address" i]',
];

/** Banking credentials: net-banking id / PIN / account+routing. */
const BANKING_SELECTORS = [
  'input[name*="pin" i][type="password"]',
  'input[name*="netbanking" i]',
  'input[name*="net_banking" i]',
  'input[name*="routing" i]',
  'input[name*="account number" i]',
  'input[name*="accountnumber" i]',
  'input[name*="iban" i]',
];

/** Sensitive personal information: national IDs and dates of birth. */
const PERSONAL_SELECTORS = [
  'input[name*="aadhaar" i]',
  'input[id*="aadhaar" i]',
  'input[name*="ssn" i]',
  'input[name*="social security" i]',
  'input[name*="passport" i]',
  // Real sites spell this several ways: "date of birth", "dateOfBirth",
  // "date_of_birth", "dob", "dateOfBirthDay". Cover the common shapes.
  'input[name*="date of birth" i]',
  'input[name*="dateofbirth" i]',
  'input[name*="date_of_birth" i]',
  'input[id*="dateofbirth" i]',
  'input[name*="dob" i]:not([name*="adobe" i])',
  'input[name*="birthdate" i]',
  'input[name*="birth date" i]',
];

/**
 * Contact details. Collected so the extension can report the category, but
 * deliberately kept out of both `HIGH_IMPACT_KINDS` and the scored
 * `page-sensitive-personal-data` rule: nearly every legitimate checkout and
 * signup form asks for a phone number. Scoring it as sensitive personal data
 * put ordinary checkouts 14 points closer to a false SUSPICIOUS verdict.
 */
const CONTACT_SELECTORS = [
  'input[type="tel"]',
  'input[name*="mobile" i]',
  'input[name*="phone" i]',
];

/** §6: executable / archive downloads are a classic malware lure. */
const DOWNLOAD_EXTENSIONS =
  /\.(exe|msi|apk|scr|bat|cmd|jar|vbs|ps1|dmg|pkg|hta|iso|img|zip|rar|7z)$/i;

const KIND_SELECTORS: Array<[SensitiveKind, string[]]> = [
  ["password", ['input[type="password"]']],
  ["otp", OTP_SELECTORS],
  ["card", CARD_SELECTORS],
  ["cvv", CVV_SELECTORS],
  ["upi", UPI_SELECTORS],
  ["banking", BANKING_SELECTORS],
  ["personal", PERSONAL_SELECTORS],
  ["contact", CONTACT_SELECTORS],
];

/**
 * Categories that make a form high-impact enough to interrupt submission.
 *
 * `personal` and `contact` are intentionally excluded: dates of birth,
 * government IDs, and phone numbers are reported as evidence, but they are
 * requested by the majority of legitimate sites. Treating them as a stop
 * condition would train users to dismiss the warning (spec §3: minimise false
 * positives). Only the high-impact kinds below interrupt a submission.
 *
 * `banking` is also excluded. Account / routing / IBAN-style fields appear on
 * legitimate bank logins AND on retailer checkout and billing pages, and the
 * selectors match attribute SUBSTRINGS — so an unrelated `name` containing
 * "pin" or "routing" trips it. Real banking phishing is caught by correlation
 * (unknown domain + credential collection + these fields), not by blocking
 * every form that looks financial.
 */
const HIGH_IMPACT_KINDS = new Set<SensitiveKind>([
  "password",
  "otp",
  "card",
  "cvv",
  "upi",
]);

const NON_INPUT_TYPES = new Set(["hidden", "submit", "button", "reset", "image"]);

/**
 * A field can only be "requested" from the user if it is an editable input.
 *
 * Hidden inputs are commonly used for CSRF tokens, analytics, and the
 * framework's own state. Matching `name="otp"` on a hidden input used to make
 * an ordinary course or checkout page look like it was asking for an OTP.
 */
function isUserEditableInput(element: Element): boolean {
  if (!(element instanceof HTMLInputElement)) return false;
  const type = (element.getAttribute("type") ?? "text").toLowerCase();
  if (NON_INPUT_TYPES.has(type)) return false;
  if (element.disabled || element.readOnly) return false;
  if (element.closest("fieldset[disabled]")) return false;
  if (element.closest("[hidden], [aria-hidden='true']")) return false;
  return true;
}

/**
 * Structural detection of sensitive field CATEGORIES.
 *
 * Exported for tests. Reads only attributes and element types — never
 * `value`, never `textContent` of an input.
 */
export function kindsIn(root: ParentNode): SensitiveKind[] {
  const found: SensitiveKind[] = [];
  for (const [kind, selectors] of KIND_SELECTORS) {
    const matched = selectors.some((selector) =>
      Array.from(root.querySelectorAll(selector)).some(isUserEditableInput),
    );
    if (matched) found.push(kind);
  }
  return found;
}

export function containsSensitiveFormFields(form: HTMLFormElement): boolean {
  return kindsIn(form).some((kind) => HIGH_IMPACT_KINDS.has(kind));
}

// ---------------------------------------------------------------------------
// Before-submit protection (§7)
// ---------------------------------------------------------------------------

// NOTE: `scanVerdict`, `warningOverlay`, `pageBanner`, `warnedVerdict`,
// `proceedAnyway` and `pendingRetry` live on the persisted `state` object
// scope, so a re-injection cannot reset them mid-visit.

const WARNING_STYLE_ID = "scamshield-warning-style";

function ensureStyles(): void {
  if (document.getElementById(WARNING_STYLE_ID)) return;
  const style = document.createElement("style");
  style.id = WARNING_STYLE_ID;
  // Host pages can style `button`, `div`, or `*` aggressively, so every rule
  // below is explicit and the containers reset inherited styles. No external
  // assets — the shield badge is pure CSS.
  style.textContent = `
    .scamshield-warning-overlay, .scamshield-page-banner,
    .scamshield-warning-overlay *, .scamshield-page-banner * {
      box-sizing: border-box;
    }
    .scamshield-warning-overlay {
      all: initial;
      position: fixed;
      z-index: 2147483646;
      left: 50%;
      top: 16px;
      transform: translateX(-50%);
      width: min(560px, calc(100vw - 24px));
      background: #ffffff;
      color: #1e293b;
      border: 1px solid #fecaca;
      border-top: 4px solid #dc2626;
      border-radius: 14px;
      box-shadow: 0 24px 80px rgba(0, 0, 0, 0.35);
      padding: 16px;
      font-family: -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
      font-size: 14px;
      line-height: 1.5;
    }
    .scamshield-warning-overlay .scamshield-row {
      display: flex;
      gap: 12px;
      align-items: flex-start;
    }
    .scamshield-warning-overlay .scamshield-badge {
      flex: none;
      width: 36px;
      height: 36px;
      border-radius: 10px;
      background: linear-gradient(135deg, #ef4444, #b91c1c);
      color: #fff;
      font-weight: 700;
      font-size: 20px;
      line-height: 36px;
      text-align: center;
    }
    .scamshield-warning-overlay .scamshield-title {
      font-weight: 700;
      font-size: 16px;
      color: #7f1d1d;
      margin: 0 0 4px;
    }
    .scamshield-warning-overlay .scamshield-body {
      color: #475569;
      margin: 0;
    }
    .scamshield-warning-overlay .scamshield-reasons {
      margin: 8px 0 0;
      padding-left: 18px;
      color: #475569;
    }
    .scamshield-warning-overlay .scamshield-actions {
      display: flex;
      gap: 8px;
      margin-top: 12px;
    }
    .scamshield-warning-overlay button {
      font-family: inherit;
      font-size: 13px;
      font-weight: 700;
      padding: 8px 16px;
      border-radius: 8px;
      border: 1px solid #e2e8f0;
      background: #f8fafc;
      color: #334155;
      cursor: pointer;
    }
    .scamshield-warning-overlay button[data-scamshield="proceed"] {
      background: linear-gradient(to bottom, #ef4444, #b91c1c);
      border-color: transparent;
      color: #fff;
    }
    .scamshield-page-banner {
      all: initial;
      position: fixed;
      z-index: 2147483646;
      top: 0;
      left: 0;
      right: 0;
      background: #fff7f7;
      border-bottom: 2px solid #dc2626;
      box-shadow: 0 8px 30px rgba(0, 0, 0, 0.25);
      font-family: -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
      font-size: 14px;
      line-height: 1.5;
      color: #1e293b;
    }
    .scamshield-page-banner .scamshield-banner-inner {
      display: flex;
      gap: 12px;
      align-items: center;
      max-width: 900px;
      margin: 0 auto;
      padding: 12px 16px;
    }
    .scamshield-page-banner .scamshield-badge {
      flex: none;
      width: 36px;
      height: 36px;
      border-radius: 10px;
      background: linear-gradient(135deg, #ef4444, #b91c1c);
      color: #fff;
      font-weight: 700;
      font-size: 20px;
      line-height: 36px;
      text-align: center;
    }
    .scamshield-page-banner .scamshield-title {
      font-weight: 700;
      font-size: 15px;
      color: #7f1d1d;
      margin: 0;
    }
    .scamshield-page-banner .scamshield-body {
      color: #475569;
      margin: 2px 0 0;
      font-size: 13px;
    }
    .scamshield-page-banner .scamshield-banner-actions {
      flex: none;
      display: flex;
      gap: 8px;
      margin-left: auto;
    }
    .scamshield-page-banner button {
      font-family: inherit;
      font-size: 13px;
      font-weight: 700;
      padding: 8px 16px;
      border-radius: 8px;
      border: 1px solid #e2e8f0;
      background: #fff;
      color: #334155;
      cursor: pointer;
      white-space: nowrap;
    }
    .scamshield-page-banner button[data-scamshield="leave"] {
      background: linear-gradient(to bottom, #ef4444, #b91c1c);
      border-color: transparent;
      color: #fff;
    }
  `;
  (document.head ?? document.documentElement).append(style);
}

/**
 * Visit-time banner (spec §8): shown once per document whenever a scan
 * reports a dangerous or suspicious verdict — with or without a form on the
 * page. Dismissal is remembered per verdict so re-injections never stack it.
 */
function showPageBanner(verdict: string): void {
  destroyPageBanner();
  ensureStyles();

  const copy: Record<string, { title: string; body: string }> = {
    DANGEROUS: {
      title: "This site looks dangerous",
      body: "ScamShield found strong signs of phishing or malware. Leave now — do not enter any information.",
    },
    HIGH_RISK: {
      title: "This site looks risky",
      body: "ScamShield found serious risk indicators. Avoid entering passwords, payments, or personal details.",
    },
    SUSPICIOUS: {
      title: "Be careful on this site",
      body: "ScamShield found suspicious indicators. Do not submit sensitive information unless you trust it.",
    },
  };
  const text = copy[verdict] ?? copy["SUSPICIOUS"]!;

  const banner = document.createElement("div");
  banner.className = "scamshield-page-banner";
  banner.setAttribute("role", "alert");

  const inner = document.createElement("div");
  inner.className = "scamshield-banner-inner";

  const badge = document.createElement("div");
  badge.className = "scamshield-badge";
  badge.setAttribute("aria-hidden", "true");
  badge.textContent = "!";

  const textWrap = document.createElement("div");
  const title = document.createElement("p");
  title.className = "scamshield-title";
  title.textContent = text.title;
  const body = document.createElement("p");
  body.className = "scamshield-body";
  body.textContent = text.body;
  textWrap.append(title, body);

  const actions = document.createElement("div");
  actions.className = "scamshield-banner-actions";

  const leave = document.createElement("button");
  leave.type = "button";
  leave.dataset.scamshield = "leave";
  leave.textContent = "Back to safety";
  leave.addEventListener("click", () => {
    // In-page banner (unlike blocked.html) adds no history entry, so
    // history.back() returns to the previous page — not this one. Still,
    // never strand the user: fall back to a guaranteed-safe blank page.
    destroyPageBanner();
    try {
      if (window.history.length > 1) window.history.back();
      else globalThis.location.href = "about:blank";
    } catch {
      try {
        globalThis.location.href = "about:blank";
      } catch {
        // Nowhere safe to go — the dismissed banner is the fallback.
      }
    }
  });

  const stay = document.createElement("button");
  stay.type = "button";
  stay.dataset.scamshield = "stay";
  stay.textContent = "Continue anyway";
  stay.addEventListener("click", () => {
    destroyPageBanner();
  });

  actions.append(leave, stay);
  inner.append(badge, textWrap, actions);
  banner.append(inner);
  (document.body ?? document.documentElement).append(banner);
  state.pageBanner = banner;
}

function destroyPageBanner(): void {
  if (state.pageBanner) {
    state.pageBanner.remove();
    state.pageBanner = null;
  }
}

/**
 * Submit-time modal (spec §7): shown ONLY when an actual submission of
 * sensitive data is intercepted — never on verdict receipt. Explains what
 * happened, why, and offers a real choice: Cancel keeps blocking, while
 * "Submit anyway" re-dispatches the exact action that was stopped.
 */
function showSubmitModal(message: string, reasons: string[] = []): void {
  destroySubmitModal();
  ensureStyles();

  const overlay = document.createElement("div");
  overlay.className = "scamshield-warning-overlay";
  overlay.setAttribute("role", "alertdialog");
  overlay.setAttribute("aria-live", "assertive");

  const row = document.createElement("div");
  row.className = "scamshield-row";

  const badge = document.createElement("div");
  badge.className = "scamshield-badge";
  badge.setAttribute("aria-hidden", "true");
  badge.textContent = "!";

  const textWrap = document.createElement("div");
  const title = document.createElement("div");
  title.className = "scamshield-title";
  title.textContent = "Do not fill this form";
  const what = document.createElement("p");
  what.className = "scamshield-body";
  what.textContent = message;
  textWrap.append(title, what);

  if (reasons.length > 0) {
    const list = document.createElement("ul");
    list.className = "scamshield-reasons";
    for (const reason of reasons) {
      const item = document.createElement("li");
      item.textContent = reason;
      list.append(item);
    }
    textWrap.append(list);
  }

  row.append(badge, textWrap);

  const actions = document.createElement("div");
  actions.className = "scamshield-actions";

  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.dataset.scamshield = "cancel";
  cancel.textContent = "Cancel";
  cancel.addEventListener("click", () => {
    // Keep blocking future submissions; just dismiss this one.
    state.proceedAnyway = false;
    state.pendingRetry = null;
    destroySubmitModal();
  });

  const proceed = document.createElement("button");
  proceed.type = "button";
  proceed.dataset.scamshield = "proceed";
  proceed.textContent = "Submit anyway";
  proceed.addEventListener("click", () => {
    // The user stays in control (spec §7): stop interfering AND carry out
    // the action that was stopped — otherwise "Submit anyway" is a lie that
    // merely closes the dialog.
    state.proceedAnyway = true;
    const retry = state.pendingRetry;
    state.pendingRetry = null;
    destroySubmitModal();
    try {
      retry?.();
    } catch {
      // The form is gone (page changed under us) — nothing left to submit.
    }
  });

  actions.append(cancel, proceed);
  overlay.append(row, actions);
  (document.body ?? document.documentElement).append(overlay);
  state.warningOverlay = overlay;
}

function destroySubmitModal(): void {
  if (state.warningOverlay) {
    state.warningOverlay.remove();
    state.warningOverlay = null;
  }
}

function kindLabels(kinds: SensitiveKind[]): string {
  const readable: Record<SensitiveKind, string> = {
    password: "a password",
    otp: "a one-time password (OTP)",
    card: "card details",
    cvv: "a card security code (CVV)",
    upi: "UPI payment information",
    banking: "banking credentials",
    personal: "sensitive personal information",
    contact: "contact information",
  };
  return kinds.map((kind) => readable[kind]).join(", ");
}

function installSubmitGuard(): void {
  const guard = (form: HTMLFormElement, retry: () => void): boolean => {
    if (!state.scanVerdict || !HIGH_RISK_VERDICTS.has(state.scanVerdict)) return false;
    // §7: an explicit "Submit anyway" ends our interference.
    if (state.proceedAnyway) return false;
    const kinds = kindsIn(form).filter((kind) => HIGH_IMPACT_KINDS.has(kind));
    if (kinds.length === 0) return false;

    const reasons: string[] = [];
    if (state.scanVerdict === "DANGEROUS") {
      reasons.push("This website matches a known phishing or malware listing.");
    }
    if (kinds.includes("otp")) {
      reasons.push("This high-risk page is asking for a one-time password.");
    }
    if (kinds.includes("cvv")) {
      reasons.push("This high-risk page is asking for card security details.");
    }

    // Remember how to carry out the stopped action if the user chooses
    // "Submit anyway" — without this, that button merely closes the dialog.
    state.pendingRetry = retry;
    showSubmitModal(
      `This website is asking for ${kindLabels(kinds)}. Do not fill this form with passwords, OTPs, card details, or personal information unless you fully trust this site.`,
      reasons,
    );
    return true;
  };

  document.addEventListener(
    "submit",
    (event) => {
      const target = event.target;
      if (!(target instanceof HTMLFormElement)) return;
      const form = target;
      const submitted = (event as SubmitEvent).submitter ?? undefined;
      if (
        !guard(form, () => {
          try {
            form.requestSubmit(submitted);
          } catch {
            // Detached form or unsupported submitter — nothing to retry.
          }
        })
      ) {
        return;
      }
      event.preventDefault();
      event.stopPropagation();
    },
    true,
  );

  // Capture clicks before page handlers so a submit button cannot be used to
  // bypass the native submit event with custom JavaScript.
  document.addEventListener(
    "click",
    (event) => {
      if (!state.scanVerdict || !HIGH_RISK_VERDICTS.has(state.scanVerdict)) return;
      if (state.proceedAnyway) return;
      const target = event.target;
      if (!(target instanceof Element)) return;
      const control = target.closest("button, input");
      if (
        !(control instanceof HTMLButtonElement || control instanceof HTMLInputElement)
      )
        return;
      const type = control.getAttribute("type")?.toLowerCase() ?? "submit";
      if (type !== "submit") return;
      const form = control.form;
      if (
        !form ||
        !guard(form, () => {
          try {
            control.click();
          } catch {
            // Control detached mid-flow — nothing to retry.
          }
        })
      ) {
        return;
      }

      event.preventDefault();
      event.stopImmediatePropagation();
    },
    true,
  );
}

function installNavigationObserver(): void {
  const state = globalThis as typeof globalThis & {
    __scamShieldContentInitialized?: boolean;
  };
  if (state.__scamShieldContentInitialized) return;
  state.__scamShieldContentInitialized = true;

  let lastUrl = globalThis.location.href;
  let contextAlive = true;

  /**
   * Tell the background worker the URL changed.
   *
   * `chrome.runtime.sendMessage` is unguarded here, which matters: `void`
   * discards the returned value but does NOT catch a synchronous throw or a
   * rejected promise. When the worker is asleep, unreachable, or the extension
   * context was invalidated by a reload, that surfaced as repeated uncaught
   * errors on SPA sites.
   *
   * Both the synchronous throw and the async rejection are handled, and a dead
   * context disables the observer instead of throwing on every tick.
   */
  const notify = (): void => {
    if (!contextAlive) return;
    const url = globalThis.location.href;
    if (url === lastUrl) return; // de-duplicate storms
    lastUrl = url;
    try {
      const result = chrome.runtime.sendMessage({
        type: "PAGE_NAVIGATED",
        url,
      });
      void Promise.resolve(result).catch(() => {
        // Worker unreachable or context invalidated — stop retrying rather
        // than flooding the host page's console on every navigation.
        contextAlive = false;
      });
    } catch {
      contextAlive = false;
    }
  };

  /**
   * SPA route-change detection by polling `location.href`.
   *
   * This deliberately does NOT monkey-patch history.pushState/replaceState.
   * Heavy SPAs call pushState continuously (chatgpt.com does so on every route
   * change and conversation switch), and patching a page-owned API both floods
   * the console and counts as invasive collection (spec §6, §16). The poll
   * below already observes every route change with no side effects on the host
   * page.
   */
  const POLL_INTERVAL_MS = 1_000;
  window.setInterval(() => {
    if (globalThis.location.href !== lastUrl) notify();
  }, POLL_INTERVAL_MS);

  globalThis.addEventListener("popstate", notify);
}

// ---------------------------------------------------------------------------
// Text / resource signal patterns (§6)
// ---------------------------------------------------------------------------

const URGENCY_PATTERNS = [
  /act\s+now/i,
  /limited\s+time/i,
  /account\s+(will\s+be\s+)?suspended/i,
  /verify\s+your\s+account\s+immediately/i,
  /urgent/i,
  /immediate\s+action\s+required/i,
  /your\s+account\s+has\s+been\s+(locked|compromised)/i,
  /expires?\s+today/i,
];

const GIVEAWAY_PATTERNS = [
  /you\s+(have\s+)?won/i,
  /congratulations[!,]?\s+you/i,
  /claim\s+your\s+(free\s+)?(prize|reward|gift|bonus)/i,
  /free\s+(iphone|gift\s+card|money)/i,
  /lottery\s+winner/i,
  /\$\d+(,\d{3})*\s+(prize|reward|cash)/i,
];

/**
 * The classic phishing pretext: the user's account is in trouble and must be
 * "verified" now. Unlike sales urgency ("limited time"), legitimate sign-in
 * pages do not threaten the visitor's account in their own copy.
 */
const ACCOUNT_THREAT_PATTERNS = [
  /your\s+account\s+(has\s+been|is|was|will\s+be)\s+(temporarily\s+)?(locked|suspended|disabled|restricted|deactivated|compromised|limited|blocked|on\s+hold)/i,
  /(unusual|suspicious)\s+(sign[\s-]?in|login|activity)\s+(was\s+|has\s+been\s+)?detected/i,
  /verify\s+your\s+(account|identity)\s+(immediately|now|within|today)/i,
  /immediate\s+action\s+(is\s+)?required/i,
  /restore\s+(full\s+)?access\s+to\s+your\s+account|act\s+now\s+to\s+restore/i,
  /fail(ure)?\s+to\s+(verify|comply|confirm)\s+(will|may)\s+result/i,
  /within\s+(12|24|48|72)\s+hours?[^.]{0,60}(suspend|lock|clos|terminat|delet|disabl)/i,
];

const FAKE_WARNING_PATTERNS = [
  /your\s+computer\s+has\s+(a\s+)?virus/i,
  /system\s+scan\s+detected/i,
  /(browser|chrome)\s+has\s+been\s+blocked/i,
  // Monitoring dashboards and status pages say "Critical alert:" legitimately;
  // scareware pairs it with an infection claim or a call-now demand.
  /critical\s+(security\s+)?(error|alert)\s*[:!][^\n]{0,120}(virus|infect|malware|hacked|call|toll.?free|helpline)/i,
  /call\s+(support|tech( nical)? support)\s+now/i,
  /windows\s+defender\s*[:]\s*(threat|virus)/i,
];

/** §6: fake KYC / verification lures common in payment scams. */
const FAKE_VERIFICATION_PATTERNS = [
  /kyc\s+(verification|update)\s+(is\s+)?(required|mandatory)/i,
  /verify\s+your\s+upi\s+id/i,
  /update\s+your\s+kyc\s+or\s+(your\s+)?account\s+will\s+be\s+(blocked|closed)/i,
  /complete\s+kyc\s+to\s+receive\s+(your\s+)?(refund|prize|reward)/i,
];

function countMatches(text: string, patterns: RegExp[]): number {
  return patterns.reduce(
    (count, pattern) => (pattern.test(text) ? count + 1 : count),
    0,
  );
}

const MAX_TEXT_BYTES = 50_000;

/**
 * Bounded read of rendered page text.
 *
 * Returns "" rather than throwing: pattern counts are supporting evidence, so
 * losing them must never abort the whole collection.
 */
function readVisibleText(): string {
  try {
    return (document.body?.innerText ?? "").slice(0, MAX_TEXT_BYTES);
  } catch {
    return "";
  }
}

/**
 * Approximate registrable domain for the legacy aggregate counters.
 *
 * The content script is a single self-contained chunk (no imports), so it
 * cannot use the PSL-backed `getRegistrableDomain` in domainIdentity.ts. The
 * rule engine and trusted-destination helper use that real PSL comparison for
 * verdicts; this counter only has to avoid the obvious `chase.co.uk` vs
 * `evil.co.uk` mistake.
 */
const MULTI_PART_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.jp",
  "ne.jp",
  "or.jp",
  "co.in",
  "net.in",
  "org.in",
  "com.br",
  "com.mx",
  "com.ar",
  "co.nz",
  "co.za",
  "com.sg",
  "com.tr",
  "com.cn",
  "com.hk",
  "com.tw",
  "co.kr",
  "co.id",
  "com.my",
  "com.ph",
  "com.vn",
  "com.pk",
  "com.bd",
  "com.sa",
  "com.ae",
  "co.il",
  "com.eg",
  "com.ng",
  "co.ke",
  "com.ua",
]);

function baseDomain(hostname: string): string {
  const parts = hostname.toLowerCase().split(".");
  const lastTwo = parts.slice(-2).join(".");
  if (parts.length >= 3 && MULTI_PART_SUFFIXES.has(lastTwo)) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

/**
 * Descriptive metadata for the "What you're visiting" card. Public page
 * metadata only (title, meta description, headings, structural counts) —
 * never input values. Kept local: the background does not forward it to the
 * AI backend or into history.
 */
export interface CollectedPageProfile {
  title: string | null;
  description: string | null;
  siteName: string | null;
  heading: string | null;
  language: string | null;
  ogType: string | null;
  structuredTypes: string[];
  wordCount: number;
  formCount: number;
  linkCount: number;
  imageCount: number;
  hasVideo: boolean;
  hasArticle: boolean;
  hasSearchInput: boolean;
  priceMentions: number;
  /** First ~1500 chars of visible text, emails and long numbers redacted. */
  textExcerpt: string | null;
  /** Hostnames of cross-origin images, icons, stylesheets and scripts. */
  resourceHosts: string[];
}

const EMAIL_PATTERN = /[^\s@<>()"']+@[^\s@<>()"']+\.[a-z]{2,}/gi;
const LONG_NUMBER_PATTERN = /\+?\d(?:[\s.-]?\d){6,}/g;

function cleanText(value: string | null | undefined, max: number): string | null {
  if (!value) return null;
  const text = value.replace(/\s+/g, " ").trim().replace(EMAIL_PATTERN, "[email]");
  if (!text) return null;
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function metaContent(selector: string): string | null {
  return document.querySelector(selector)?.getAttribute("content") ?? null;
}

function structuredDataTypes(): string[] {
  const types = new Set<string>();
  const visit = (node: unknown, depth: number): void => {
    if (depth > 3 || types.size >= 8 || node === null || typeof node !== "object")
      return;
    if (Array.isArray(node)) {
      for (const item of node.slice(0, 20)) visit(item, depth + 1);
      return;
    }
    const record = node as Record<string, unknown>;
    const type = record["@type"];
    for (const value of Array.isArray(type) ? type : [type]) {
      if (typeof value === "string" && value.length <= 40) types.add(value);
    }
    if (record["@graph"]) visit(record["@graph"], depth + 1);
  };
  for (const script of Array.from(
    document.querySelectorAll('script[type="application/ld+json"]'),
  ).slice(0, 5)) {
    const raw = script.textContent ?? "";
    if (raw.length > 100_000) continue;
    try {
      visit(JSON.parse(raw), 0);
    } catch {
      // Malformed JSON-LD is common; it is optional metadata.
    }
  }
  return Array.from(types);
}

function collectProfile(bodyText: string): CollectedPageProfile {
  const words = bodyText.trim() ? bodyText.trim().split(/\s+/).length : 0;
  return {
    title: cleanText(document.title, 160),
    description: cleanText(
      metaContent('meta[name="description" i]') ??
        metaContent('meta[property="og:description" i]'),
      300,
    ),
    siteName: cleanText(
      metaContent('meta[property="og:site_name" i]') ??
        metaContent('meta[name="application-name" i]'),
      60,
    ),
    heading: cleanText(document.querySelector("h1")?.textContent, 160),
    language: cleanText(document.documentElement.getAttribute("lang"), 16),
    ogType: cleanText(metaContent('meta[property="og:type" i]'), 40),
    structuredTypes: structuredDataTypes(),
    wordCount: words,
    formCount: document.forms.length,
    linkCount: document.links.length,
    imageCount: document.images.length,
    hasVideo: document.querySelector("video") !== null,
    hasArticle: document.querySelector("article") !== null,
    hasSearchInput:
      document.querySelector('input[type="search"], input[name="q"]') !== null,
    priceMentions: Math.min(
      (bodyText.match(/(?:[$€£₹¥]\s?\d|\b(?:usd|eur|inr|rs\.?)\s?\d)/gi) ?? []).length,
      100,
    ),
    textExcerpt:
      cleanText(bodyText.slice(0, 4000), 1500)?.replace(
        LONG_NUMBER_PATTERN,
        "[number]",
      ) ?? null,
    resourceHosts: crossOriginResourceHosts(),
  };
}

function crossOriginResourceHosts(): string[] {
  const hosts = new Set<string>();
  const own = globalThis.location.hostname.toLowerCase();
  const elements = document.querySelectorAll(
    'img[src], link[rel~="icon" i][href], link[rel~="stylesheet" i][href], script[src]',
  );
  for (const element of Array.from(elements).slice(0, 300)) {
    const raw = element.getAttribute("src") ?? element.getAttribute("href");
    if (!raw) continue;
    try {
      const host = new URL(raw, globalThis.location.href).hostname.toLowerCase();
      if (host && host !== own) hosts.add(host);
    } catch {
      // Unparseable attribute — not a resource origin.
    }
    if (hosts.size >= 50) break;
  }
  return Array.from(hosts);
}

function collectSignals(bodyText: string): CollectedPageSignals {
  const isHttps = globalThis.location.protocol === "https:";

  const pageKinds = kindsIn(document);
  const hasLoginForm = pageKinds.includes("password");

  const externalScriptOrigins = Array.from(
    new Set(
      Array.from(document.querySelectorAll("script[src]"))
        .map((s) => (s as HTMLScriptElement).src)
        .filter((src) => {
          try {
            return new URL(src).origin !== globalThis.location.origin;
          } catch {
            return false;
          }
        })
        .map((src) => new URL(src).hostname),
    ),
  ).slice(0, 50);

  // §6: count risky download lures (structure only, never fetch them).
  const suspiciousDownloadCount = Array.from(
    document.querySelectorAll("a[href]"),
  ).filter((a) => DOWNLOAD_EXTENSIONS.test(a.getAttribute("href") ?? "")).length;

  // §22–§23: form-action origin analysis. Structural attributes only —
  // never reads input values.
  const pageOrigin = globalThis.location.origin;
  const pageBase = baseDomain(globalThis.location.hostname);
  const formActions: FormActionSignal[] = [];
  let crossOriginSensitiveForms = 0;
  let offDomainSensitiveForms = 0;

  for (const form of Array.from(document.querySelectorAll("form")).slice(0, 20)) {
    const kinds = kindsIn(form).filter((kind) => HIGH_IMPACT_KINDS.has(kind));
    if (kinds.length === 0) continue;

    let actionOrigin: string | null = null;
    const rawAction = form.getAttribute("action");
    if (rawAction) {
      try {
        actionOrigin = new URL(rawAction, globalThis.location.href).origin;
      } catch {
        actionOrigin = null;
      }
    } else {
      actionOrigin = pageOrigin; // submits to current URL
    }

    const isCrossOrigin = actionOrigin !== null && actionOrigin !== pageOrigin;

    // A sibling subdomain is common on legitimate sites (accounts.google.com
    // for a page on google.com); an unrelated registrable domain is not.
    // Count the stronger signal separately so rules can weight it.
    let isOffDomain = false;
    if (actionOrigin) {
      try {
        isOffDomain = baseDomain(new URL(actionOrigin).hostname) !== pageBase;
      } catch {
        isOffDomain = false;
      }
    }

    formActions.push({
      actionOrigin,
      isCrossOrigin,
      kinds,
      containsPassword: kinds.includes("password"),
      containsPaymentFields: kinds.some(
        (kind) => kind === "card" || kind === "cvv" || kind === "upi",
      ),
    });

    if (isCrossOrigin) crossOriginSensitiveForms += 1;
    if (isOffDomain) offDomainSensitiveForms += 1;
  }

  return {
    hasLoginForm,
    hasPasswordFieldsOnHttp: !isHttps && hasLoginForm,
    hasPaymentForm: pageKinds.some(
      (kind) => kind === "card" || kind === "cvv" || kind === "upi",
    ),
    urgencyLanguageCount: countMatches(bodyText, URGENCY_PATTERNS),
    // §14: fake KYC / refund lures count with the deceptive-content signal.
    giveawayPatterns: countMatches(bodyText, GIVEAWAY_PATTERNS),
    fakeSecurityWarnings: countMatches(bodyText, FAKE_WARNING_PATTERNS),
    fakeVerificationPatterns: countMatches(bodyText, FAKE_VERIFICATION_PATTERNS),
    accountThreatPatterns: countMatches(bodyText, ACCOUNT_THREAT_PATTERNS),
    externalScriptOrigins,
    formActions,
    sensitiveKinds: pageKinds,
    crossOriginSensitiveForms,
    offDomainSensitiveForms,
    suspiciousDownloadCount,
    emailCredentialForms: countEmailCredentialSteps(),
  };
}

const IDENTIFIER_SELECTOR = [
  'input[type="email"]',
  'input[autocomplete~="username" i]',
  'input[autocomplete~="email" i]',
  'input[name="loginfmt" i]',
  'input[name*="email" i]',
  'input[name*="username" i]',
  'input[name*="userid" i]',
  'input[name="login" i]',
  'input[id*="email" i]',
  'input[id*="username" i]',
].join(", ");

const NOT_A_SIGN_IN =
  /subscribe|newsletter|sign up for|join (our|the) (list|community)|get updates|contact us|search/i;

function editableInputs(root: ParentNode): HTMLInputElement[] {
  return Array.from(root.querySelectorAll("input")).filter(isUserEditableInput);
}

/**
 * The first step of a two-step sign-in collects only an email/username. Kept
 * deliberately narrow: newsletter, contact and signup forms also ask for an
 * email, so long forms, textareas and subscribe wording are excluded.
 */
function countEmailCredentialSteps(): number {
  const isIdentifierStep = (root: ParentNode, text: string): boolean => {
    const inputs = editableInputs(root);
    if (inputs.length === 0 || inputs.length > 3) return false;
    if (
      inputs.some(
        (input) => (input.getAttribute("type") ?? "").toLowerCase() === "password",
      )
    ) {
      return false;
    }
    if (root.querySelector("textarea, select")) return false;
    if (!inputs.some((input) => input.matches(IDENTIFIER_SELECTOR))) return false;
    return !NOT_A_SIGN_IN.test(text.slice(0, 600));
  };

  let count = 0;
  for (const form of Array.from(document.querySelectorAll("form")).slice(0, 20)) {
    if (isIdentifierStep(form, form.textContent ?? "")) count += 1;
  }
  if (count > 0) return count;

  // Phishing kits often skip <form> and wire a lone field to JavaScript.
  const formless = editableInputs(document).filter((input) => !input.form);
  const allEditable = editableInputs(document);
  if (
    formless.length > 0 &&
    allEditable.length <= 3 &&
    formless.some((input) => input.matches(IDENTIFIER_SELECTOR)) &&
    !allEditable.some(
      (input) => (input.getAttribute("type") ?? "").toLowerCase() === "password",
    ) &&
    !document.querySelector("textarea") &&
    !NOT_A_SIGN_IN.test(document.title)
  ) {
    return 1;
  }
  return 0;
}

// Re-injected on every scan, so installation MUST be idempotent. Registering
// the listener and guards again would double every submit/click interception
// and, worse, would leave the persisted verdict in place but stack handlers on
// top of it. `state.installed` is stored on globalThis, so it survives the
// re-initialisation that a fresh module evaluation performs.
if (!state.installed) {
  state.installed = true;

  // Answers signal-collection and risk-state requests over the extension
  // messaging channel.
  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (typeof message !== "object" || message === null) return false;
    const type = (message as { type?: string }).type;

    // Liveness probe: lets the background worker confirm the listener exists
    // before delivering a verdict, instead of firing into the void.
    if (type === "PING") {
      try {
        sendResponse({ ok: true });
      } catch {
        // Receiver gone mid-reply — the worker treats this as absent.
      }
      return false;
    }

    if (type === "COLLECT_PAGE_SIGNALS") {
      try {
        // `innerText` forces a synchronous layout, so read it once for both.
        const bodyText = readVisibleText();
        const signals = collectSignals(bodyText);
        let profile: CollectedPageProfile | null = null;
        try {
          profile = collectProfile(bodyText);
        } catch {
          // The description card is optional; detection must not depend on it.
        }
        sendResponse({ ok: true, signals, profile });
      } catch {
        sendResponse({ ok: false, reason: "Signal collection failed" });
      }
      return false;
    }

    if (type === "SET_SCAN_RISK_STATE") {
      const payload = message as {
        type: string;
        verdict?: string;
        showWarning?: boolean;
      };
      state.scanVerdict = payload.verdict ?? null;
      // A new verdict resets the user's previous choices.
      state.proceedAnyway = false;
      state.pendingRetry = null;
      if (!state.scanVerdict || !HIGH_RISK_VERDICTS.has(state.scanVerdict)) {
        destroySubmitModal();
        destroyPageBanner();
        state.warnedVerdict = null;
        return false;
      }
      // Visit-time banner: fires for dangerous/suspicious verdicts whether or
      // not the page has a form. Shown once per verdict per document — submit
      // interceptions get their own modal, so this never doubles up.
      if (payload.showWarning && state.warnedVerdict !== state.scanVerdict) {
        state.warnedVerdict = state.scanVerdict;
        showPageBanner(state.scanVerdict);
      }
      return false;
    }

    // Return true only when responding asynchronously — here it's synchronous.
    return false;
  });

  installSubmitGuard();
  installNavigationObserver();
}
