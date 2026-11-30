import { getRegistrableDomain } from "@/utils/domainIdentity";
import { isPopularDomain } from "@/utils/popularSites";

/**
 * Destinations that legitimately receive credentials or payment data from a
 * different website.
 *
 * A "different origin" is not the same as "different website":
 *   - www.example.com -> accounts.example.com is the same registrable domain.
 *   - shop.example   -> checkout.stripe.com is a hosted payment processor.
 *   - app.example    -> acme.okta.com is a hosted identity provider.
 *
 * Treating those as credential theft was a deterministic false-positive path:
 * both off-domain rules are hard escalators in deriveVerdict(). The lists below
 * are deliberately narrow — only well-known providers, matched on the
 * registrable domain. An attacker-controlled lookalike is not covered merely
 * because it contains the provider's name.
 *
 * These are exemptions from the "unrelated destination" signal, not a claim
 * that the provider or the merchant is trustworthy. Threat intelligence,
 * domain identity, and page-content evidence still apply normally.
 */

const AUTH_PROVIDER_DOMAINS = new Set([
  "okta.com",
  "oktapreview.com",
  "auth0.com",
  "onelogin.com",
  "pingidentity.com",
  "pingone.com",
  "duosecurity.com",
  "microsoftonline.com",
  "live.com",
  "microsoft.com",
  "b2clogin.com",
  "ciamlogin.com",
  "amazoncognito.com",
  "workos.com",
  "stytch.com",
  "jumpcloud.com",
  "cloudflareaccess.com",
  "duo.com",
  "github.com",
  "login.gov",
  "id.me",
  "google.com",
  "apple.com",
  "facebook.com",
  "amazon.com",
  "salesforce.com",
]);

const PAYMENT_PROCESSOR_DOMAINS = new Set([
  "stripe.com",
  "paypal.com",
  "razorpay.com",
  "squareup.com",
  "square.com",
  "adyen.com",
  "braintreepayments.com",
  "braintreegateway.com",
  "paddle.com",
  "fastspring.com",
  "chargebee.com",
  "recurly.com",
  "paystack.com",
  "flutterwave.com",
  "mercadopago.com",
  "cybersource.com",
  "globalpayments.com",
  "gocardless.com",
  "paysafe.com",
  "skrill.com",
  "xendit.co",
  "midtrans.com",
  "juspay.in",
  "easebuzz.in",
  "checkout.com",
  "worldpay.com",
  "authorize.net",
  "2checkout.com",
  "mollie.com",
  "klarna.com",
  "afterpay.com",
  "cashfree.com",
  "payu.com",
  "payumoney.com",
  "ccavenue.com",
  "instamojo.com",
  "billdesk.com",
  "paytm.com",
  "phonepe.com",
  "shop.app",
  "shopify.com",
  "google.com",
  "apple.com",
  "amazon.com",
]);

function registrableDomainOfOrigin(origin: string | null): string | null {
  if (!origin) return null;
  try {
    return getRegistrableDomain(new URL(origin).hostname.toLowerCase());
  } catch {
    return null;
  }
}

export function isTrustedAuthDestination(origin: string | null): boolean {
  const domain = registrableDomainOfOrigin(origin);
  return domain !== null && AUTH_PROVIDER_DOMAINS.has(domain);
}

export function isTrustedPaymentDestination(origin: string | null): boolean {
  const domain = registrableDomainOfOrigin(origin);
  return domain !== null && PAYMENT_PROCESSOR_DOMAINS.has(domain);
}

/**
 * True when the action leaves the page's registrable domain entirely.
 * Sibling subdomains (accounts.example.com from www.example.com) are NOT
 * off-domain; an unrelated registrable domain is.
 */
export function isOffDomainFormAction(
  actionOrigin: string | null,
  pageHostname: string,
): boolean {
  if (!actionOrigin) return false;
  let actionHostname: string;
  try {
    actionHostname = new URL(actionOrigin).hostname.toLowerCase();
  } catch {
    return false;
  }
  const pageDomain = getRegistrableDomain(pageHostname.toLowerCase());
  const actionDomain = getRegistrableDomain(actionHostname);
  if (!pageDomain || !actionDomain) {
    return actionHostname !== pageHostname.toLowerCase();
  }
  // Established sites post logins across their own domains (x.com -> twitter.com).
  if (isPopularDomain(pageDomain) && isPopularDomain(actionDomain)) return false;
  return actionDomain !== pageDomain;
}

export interface SensitiveActionLike {
  actionOrigin: string | null;
  containsPassword: boolean;
  containsPaymentFields: boolean;
}

/**
 * A form is exempt only when every sensitive category it carries is going to
 * an explicitly known destination. A form containing both a password and card
 * fields does not become safe just because one of the destinations is known.
 */
export function isTrustedSensitiveDestination(form: SensitiveActionLike): boolean {
  const passwordSafe =
    !form.containsPassword || isTrustedAuthDestination(form.actionOrigin);
  const paymentSafe =
    !form.containsPaymentFields || isTrustedPaymentDestination(form.actionOrigin);
  return passwordSafe && paymentSafe;
}
