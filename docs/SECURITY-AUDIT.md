# Security audit and hardening — 2026-09-11

## Scope and constraints

Reviewed the public licensing API, D1 schema, admin API/browser application, payment adapters, copyable Android/iOS/Capacitor integrations, diagnostic scripts, and npm dependency tree. This is a source audit with local regression tests, not a production penetration test or a guarantee against all abuse.

The public API remains usable without `Origin` and from arbitrary browser origins. CORS is `*`, without credentials; license keys and signed, device-bound tokens authorize operations. Only the administrative browser surface enforces same-origin requests. No KV, paid rate-limiting service, cron, or new Cloudflare binding was added.

## Fixed findings

| Finding | Risk | Remediation |
| --- | --- | --- |
| Device reactivation bypassed the INSERT-only activation limit | High | D1 UPDATE trigger enforces the final slot atomically; conflict becomes HTTP 409. |
| An old token worked again after the same device reactivated | High | Activation generations bind refresh/deactivation to the current device lifecycle. |
| Rate-limit read/modify/write races, per-minute row growth, missing deactivation/admin/webhook limits | High | Conditional atomic UPSERTs, fixed-size hashed buckets, all relevant ingress scopes, daily per-license activation-churn cap. |
| Webhook/admin bodies and upstream responses were unbounded | High | Byte-counted streamed reads; do not trust Content-Length alone. Providers have response limits/timeouts and no redirects. |
| Unpaid Stripe Checkout could issue a license | High | Fulfill paid Checkout only; accept delayed payment success, skip subscription Checkout to avoid double-issuing with invoices. |
| Payment receipt could commit before license creation; different event IDs could fulfill one payment twice | High | Transactional D1 batches and a provider/payment settlement ledger; tested rollback and racing deliveries. |
| Refunds only logged activity; cancellation could enter the issuance branch | High | Revoke the associated settlement/license, retain reversal tombstones, never issue for a reversal. |
| No server-side payment price guard | High | Production requires a mapping price floor and currency; underpayment/wrong-currency/missing-amount events cannot issue licenses. Decimal-provider amounts respect currency precision. |
| Only the first Adyen/GoCardless batch entry was examined | High | Every supported entry is verified/processed; oversized batches fail explicitly rather than silently acknowledge lost events. See limitations below. |
| Admin accepted authorization without the Bearer scheme and lacked browser isolation | Medium | Strict Bearer parsing, fail-closed missing configuration, same-origin browser checks, rate limiting, no-store, frame denial, nonce CSP, no executable inline handlers. |
| Admin master token persisted in sessionStorage | Medium | Memory-only token; clear the password input and clear authorization on rejection. Reload/sign-out requires reauthentication. |
| Client examples conflated product slug and product UUID | Medium | Separate `product` and pinned `productId`; preserve issuer/audience/device/signature checks. |
| Invalid/fractional Swift dates; permissive token claim decoding | Medium | Parse server millisecond timestamps, reject malformed dates and claims, constrain token lengths, reject future issuance. |
| Redirect-following transports and retained access after explicit server revocation | Medium | No redirects, bounded responses, HTTPS, timeouts; clear cached tokens on authoritative rejection, not on network outages. |
| Excess writes/PII retention | Medium | No repeated activation/denial audit writes; validation timestamp updates at most hourly per device; retain minimal payment metadata; anonymization also clears related legacy metadata. |
| Diagnostic scripts could send admin tokens over HTTP or retain full license keys | Medium | HTTPS except loopback development, no redirects, timeout, no saved activation keys; backups and environment variants ignored by Git. |
| Vulnerable transitive local tooling dependency | High (development tooling) | Pin Miniflare's `sharp` override to 0.35.4; npm audit clean. No deployed runtime dependency upgrade was needed. |

## Abuse controls and free-tier budget

| Scope | Limit |
| --- | --- |
| Activate, validate, deactivate | 20/minute each per client network |
| Admin | 120/minute per client network |
| Webhooks | 60/minute per client network |
| New/reactivated devices | 100/day per license (including failed slot attempts) |

Client network comes only from the edge-set `CF-Connecting-IP`; IPv6 addresses are grouped by /64. `Origin`, `X-Forwarded-For`, and client device IDs cannot select the IP bucket. Missing edge IP uses a shared bucket, not an unrestricted bypass. Do not expose this Worker behind a proxy that lets clients control the trusted header.

Each scope maps identities through a secret HMAC into 65,536 reusable slots. Six scopes mean at most 393,216 limiter rows, independent of elapsed time or attacker-supplied identity count. Collisions conservatively share limits; they never grant extra attempts. Shared NATs, provider infrastructure, and rare hash collisions can cause collateral 429s. These fixed-window limits can admit twice the limit around a boundary; they are not sliding-window guarantees.

Steady-state accepted ingress costs one limiter row update and two indexed point operations (precheck + conditional upsert). A newly allocated slot also writes its primary-key index. Rejected requests normally cost only a point read and no writes. Device lifecycle changes incur an additional daily-license limiter update; repeat refreshes skip the last-validated write until an hour has passed. HTTP 429 includes the remaining window in `Retry-After`.

For orientation, 1,000 normal validations/day incur roughly 1,000–3,000 row writes including new buckets and hourly device timestamps, plus issuance/admin/audit activity; this is comfortably below D1's 100,000 daily free writes. Actual reads include joins and entitlement rows: measure D1 `meta.rows_read/rows_written` and dashboard metrics rather than treating request count as row count. Free includes 5 million daily reads and 100,000 daily writes; indexes also contribute writes. [Cloudflare D1 pricing](https://developers.cloudflare.com/d1/platform/pricing/).

There is **no guarantee of availability under a distributed quota-exhaustion attack**. Every request reaching a Worker can consume request quota; enough distinct networks can exhaust D1's daily allowance. Retain the README's edge/WAF controls and monitor quotas. Do not add browser challenges to native API calls. Plan retention for business records/audit logs: the limiter is bounded, but legitimate transaction and license history still grows. [Workers limits](https://developers.cloudflare.com/workers/platform/limits/).

Body limits are 16 KiB for licensing, 32 KiB for admin, 256 KiB for webhooks. Upstream provider responses are capped at 512 KiB; copyable client responses at 64 KiB. New/edited plans accept at most 16 entitlement codes to stay within the free per-invocation D1 query budget.

## Required rollout

1. Back up D1 securely and inspect `migrations/0002_security.sql`. Apply it before deploying the changed Worker. It adds activation generations, the UPDATE slot trigger, settlement associations, and mapping price columns; it clears only disposable rate-limit counters. No remote migration or deployment was performed during this audit.
2. Configure every production mapping with a positive **minor-unit** `minimum_amount` and uppercase ISO `currency`. Existing mappings initially have NULLs and production issuance deliberately fails closed until configured. The mapping CLI accepts `--minimum-amount=1000 --currency=EUR` (example floor: EUR 10). For an existing mapping, use a reviewed UPDATE targeting that mapping's exact ID. Price floors must reflect permitted discounts/tax treatment and the actual item sold, not an arbitrary example value.
3. Audit historical fulfillment before launch. The migration backfills one settlement association from existing license metadata. It cannot reconstruct missing metadata, provider IDs that changed semantics, already-refunded historical purchases, or correctly resolve multiple old licenses tied to one payment. Reconcile those against provider records and revoke erroneous licenses explicitly. Do not delete reversal tombstones/event receipts merely to save space, since doing so reopens replay.
4. Keep test/live secrets separate; production Stripe/Mollie events must be live and PayPal must use live mode. Rotate any credentials previously copied into apps, logs, or shared local diagnostic files. Existing ignored files were not deleted or rewritten.
5. Update mobile configuration to include `productId` (UUID) separately from `product` (slug). Existing token generation 1 remains accepted until the device is reactivated; older tokens then fail online. The examples' native minimums are now Android API 33 and iOS 15/macOS 12, matching built-in Ed25519/streaming APIs. Test native builds before shipping them. [Android Signature algorithms](https://developer.android.com/reference/java/security/Signature).
6. Test real signed sandbox payment, duplicate delivery, refund, wrong currency, delayed payment, activation, reactivation, and expiry for **your provider API version and checkout flow**, then repeat with live configuration before enabling sales.

## Payment integration boundaries and remaining work

- **Trusted checkout is mandatory.** A provider signature proves message authenticity, not that customer-editable metadata represents the item purchased. Set product/plan references and prices on your trusted storefront backend. The price floor is defense in depth, not a substitute for order/SKU verification or user ownership checks.
- **Stripe:** delayed Checkout uses `checkout.session.async_payment_succeeded`. Subscription Checkout is not separately fulfilled; invoice fulfillment needs a stable PaymentIntent either in the legacy field or a single paid entry in `payments.data`. Missing/ambiguous payment linkage fails closed. New API versions may require retrieving/expanding invoice payments in a provider-specific integration. Refund linkage uses PaymentIntent. Zero-cost/trial and multi-payment invoice workflows need an explicit policy. [Stripe fulfillment](https://docs.stripe.com/checkout/fulfillment), [Invoice Payment object](https://docs.stripe.com/api/invoice-payment/object).
- **Adyen:** use successful `CAPTURE` notifications, not authorization alone. Configure manual/delayed capture notifications; automatic capture does not normally send this event. Refund/cancellation/chargeback/capture-failure events revoke conservatively using the original payment reference. Do not auto-restore a reversed settlement on a later success without reconciliation. Standard-webhook signature fields follow the official format; unsigned ancillary metadata is not an entitlement authority. [Adyen capture](https://docs.adyen.com/online-payments/capture/), [HMAC verification](https://docs.adyen.com/development-resources/webhooks/secure-webhooks/verify-hmac-signatures).
- **Mollie:** use classic payment callbacks; the Worker retrieves the canonical payment from Mollie. Next-gen signatures are verified, but event envelopes are not treated as paid Payment resources. Partial refunds conservatively revoke the associated license. [Mollie Next-gen guidance](https://docs.mollie.com/reference/webhooks-new).
- **GoCardless:** confirmed/paid-out events deduplicate by payment, current fetched status must still allow fulfillment, and paid refunds/chargebacks/failures revoke by original payment. Reversal recovery/retries require explicit operator reconciliation. [Payment events](https://docs.gocardless.com/docs/api-reference/events/payment), [Refund events](https://docs.gocardless.com/docs/api-reference/events/refund).
- **Batch ceiling:** this synchronous free-tier adapter accepts at most **4 Adyen or GoCardless entries per request**, so processing cannot exceed the free per-request D1 query allowance. Larger deliveries return 400 without acknowledging partial success. If your provider sends larger batches, implement durable queued/batch-cursor processing and test its budget before relying on this adapter; monitor and manually reconcile rejected deliveries. A provider retry does not make an oversized batch smaller. No events beyond this ceiling are silently discarded as successful.
- Refunds are conservatively license-wide, including partial refunds. Subscription renewals still issue a new dated license per distinct paid settlement; extending an existing license, cancellation-at-period-end, proration, dispute reversal, and recovery are storefront policies, not implemented subscription management.
- The webhook route intentionally does not expose the returned full license key publicly. A trusted fulfillment/delivery integration is still required to deliver a newly issued key exactly once. Only the hash persists; loss of the in-memory key requires a controlled replacement flow. This audit did not add encrypted key escrow or email delivery.

## Residual client/admin risks

- A full admin bearer token remains all-powerful and shared, without per-user roles/MFA. Put only `/admin*` behind Cloudflare Access where available; preserve the native public API. Browser extensions or a compromised administrator device remain out of scope.
- Offline licensing cannot stop a patched client, clock rollback, device/token copying, or immediately revoke an already-issued token while disconnected. Use short grace windows and server-side entitlement checks for protected server resources. Do not promise DRM guarantees.
- Secure storage must be app/product-scoped. Serialize lifecycle mutations so a refresh cannot race local sign-out. Zero-grace plans require an online authorization UX; the supplied offline-oriented clients fail closed instead of bypassing expiration.
- Diagnostic scripts are administrator tools, not a production app SDK: their state file still holds a token. POSIX mode 0600 is not a Windows ACL guarantee. Keep those files private and use the platform secure-store integrations in real apps.

## Verification

- `npm run check`: generated binding types, TypeScript, ESLint, and Workers-runtime tests passed (51 tests).
- `npm run prod:deploy:check`: local production packaging dry run passed; no deployment.
- `npm audit`: zero known vulnerabilities after the narrow sharp override.
- Native Swift/Android builds were **not run**: their toolchains are absent on this Windows host. Their source changes and platform minimums were reviewed, not represented as runtime-tested.
- The Windows Workers test pool timed out with concurrent isolates; tests run one worker/file at a time and pass. The UI tests cover rendering, safe delegated-action markup, sign-in, and token storage behavior, not a full real-browser end-to-end test.

## Key Learnings

1. D1 abuse controls need atomic admission and bounded identity storage, not just a numeric rate threshold.
2. Public licensing cannot use browser origin as its identity or authentication boundary.
3. Device lifecycle and payment settlement identities must survive retries and out-of-order events.
